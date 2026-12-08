"""Rule-based behaviour checks per actor, on every log (not only errors).

Watched actors have an `actor_type` in AGENT_BEHAVIOUR_ACTOR_TYPES (default `agent`).
Each actor's first AGENT_LEARN_EVENTS events with an `action` are its learning period.
After it, each rule raises its own incident kind through triage:

- agent_new_action: an action the actor has never performed before (once per action).
- agent_no_session: an action without a `session_id`, from an actor that always sent
  one while learning (at most once per AGENT_NO_SESSION_COOLDOWN_SECONDS per actor).
- agent_rate_spike: the actor's events in a fixed AGENT_RATE_WINDOW_SECONDS window reach
  AGENT_RATE_FACTOR x its own average (spark.baseline.SpikeBaseline, keyed by actor),
  after AGENT_RATE_WARMUP windows. This rule counts all events, with or without an action.

State is in memory only: a restart relearns every actor.
"""
from __future__ import annotations

import asyncio
import logging
import math
import os
import time
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from core.event_bus import EventBus
from core.triage import MAX_SESSION_IDS, MAX_TRACE_IDS, TriageService
from spark.baseline import SpikeBaseline

logger = logging.getLogger(__name__)

MAX_ACTIONS_PER_ACTOR = 1000
Hit = Tuple[str, str, Dict[str, Any]]


@dataclass
class _ActorState:
    seen: int = 0                      # events with an action
    actions: Set[str] = field(default_factory=set)
    sessionless: bool = False          # acted without a session while learning
    window_start: float = -1.0
    window_count: int = 0
    window_sources: Counter = field(default_factory=Counter)
    last_no_session_at: float = -math.inf


def _source(e: Dict[str, Any]) -> str:
    return str(e.get("source") or "unknown")


def _clip(name: Any, limit: int = 60) -> str:
    """Actor ids and action names come from logs; keep them short in incident messages."""
    text = str(name)
    return text if len(text) <= limit else text[:limit] + "..."


def _names(names: List[str], shown: int = 3) -> str:
    names = sorted(names)
    extra = f" (+{len(names) - shown} more)" if len(names) > shown else ""
    return ", ".join(_clip(n) for n in names[:shown]) + extra


class AgentBehaviourDetector:
    def __init__(self, bus: EventBus, triage: TriageService, incident_bus: Optional[EventBus] = None):
        self._bus = bus
        self._triage = triage
        self._incident_bus = incident_bus
        self._task: Optional[asyncio.Task] = None
        self._running = False
        self._queue: Optional[asyncio.Queue] = None

        types = os.getenv("AGENT_BEHAVIOUR_ACTOR_TYPES", "agent")
        self._types = {t.strip().lower() for t in types.split(",") if t.strip()}
        self._learn = int(os.getenv("AGENT_LEARN_EVENTS", "50"))
        self._window = int(os.getenv("AGENT_RATE_WINDOW_SECONDS", "60"))
        self._cooldown = int(os.getenv("AGENT_NO_SESSION_COOLDOWN_SECONDS", "300"))
        self._max_actors = int(os.getenv("AGENT_BEHAVIOUR_MAX_ACTORS", "10000"))
        # threshold=inf: no fixed limit before warmup, so only the actor's own baseline fires.
        self._rate = SpikeBaseline(threshold=math.inf,
                                   factor=float(os.getenv("AGENT_RATE_FACTOR", "3")),
                                   min_count=int(os.getenv("AGENT_RATE_MIN_COUNT", "20")),
                                   warmup=int(os.getenv("AGENT_RATE_WARMUP", "5")))
        self._actors: "OrderedDict[Tuple[str, str], _ActorState]" = OrderedDict()

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        if self._queue is None:
            self._queue = self._bus.subscribe()
        self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        self._running = False
        if self._task is not None:
            self._task.cancel()

    async def _run(self) -> None:
        q = self._queue
        while self._running:
            batch: List[Dict[str, Any]] = [await q.get()]
            while not q.empty():
                batch.append(q.get_nowait())
            try:
                for kind, message, details in self.check(batch, time.time()):
                    await self._raise(kind, message, details)
            except Exception:
                logger.exception("agent_behaviour detector failed to handle events")

    async def _raise(self, kind: str, message: str, details: Dict[str, Any]) -> None:
        inc, is_new = await asyncio.to_thread(self._triage.raise_incident, kind=kind, message=message,
                                              details=details)
        if is_new and self._incident_bus is not None:
            try:
                await self._incident_bus.publish({"incident_id": inc.id, "incident": inc.to_dict()})
            except Exception:
                logger.exception("failed to publish incident %s", inc.id)

    def _state(self, key: Tuple[str, str]) -> _ActorState:
        if key in self._actors:
            self._actors.move_to_end(key)
            return self._actors[key]
        st = self._actors[key] = _ActorState()
        while len(self._actors) > self._max_actors:
            old, _ = self._actors.popitem(last=False)
            self._rate.forget(f"{old[1]}:{old[0]}")
        return st

    def check(self, events: List[Dict[str, Any]], now: float) -> List[Hit]:
        """Updates per-actor state with a batch of logs; returns (kind, message, details) hits."""
        by_actor: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        for e in events:
            actor_type = str(e.get("actor_type") or "").lower()
            if e.get("actor_id") and actor_type in self._types:
                by_actor.setdefault((str(e["actor_id"]), actor_type), []).append(e)
        hits: List[Hit] = []
        for key, evs in by_actor.items():
            hits.extend(self._check_actor(key, self._state(key), evs, now))
        return hits

    def _check_actor(self, key: Tuple[str, str], st: _ActorState, events: List[Dict[str, Any]],
                     now: float) -> List[Hit]:
        actor_id, actor_type = key
        who = f"{actor_type} {_clip(actor_id)}"
        new: Dict[str, List[Dict[str, Any]]] = {}
        no_session: List[Dict[str, Any]] = []
        for e in events:
            if not e.get("action"):
                continue
            action = str(e["action"])
            if st.seen >= self._learn:
                if action not in st.actions:
                    new.setdefault(action, []).append(e)
                if not e.get("session_id") and not st.sessionless:
                    no_session.append(e)
            elif not e.get("session_id"):
                st.sessionless = True
            if len(st.actions) < MAX_ACTIONS_PER_ACTOR:
                st.actions.add(action)
            st.seen += 1

        hits: List[Hit] = []
        if new:
            evs = [e for group in new.values() for e in group]
            hits.append(("agent_new_action", f"{who} performed new action(s): {_names(list(new))}",
                         self._details("new_action", key, evs, actions=sorted(new),
                                       known_actions=len(st.actions) - len(new))))
        if no_session and now - st.last_no_session_at >= self._cooldown:
            st.last_no_session_at = now
            hits.append(("agent_no_session", f"{who} acted outside a session on {_clip(_source(no_session[0]))}",
                         self._details("no_session", key, no_session,
                                       actions=sorted({str(e["action"]) for e in no_session}))))

        start = now - now % self._window
        if start != st.window_start:
            st.window_start, st.window_count, st.window_sources = start, 0, Counter()
        st.window_count += len(events)
        st.window_sources.update(_source(e) for e in events)
        for spike in self._rate.evaluate([{"source": f"{actor_type}:{actor_id}", "start": start,
                                           "end": start + self._window, "count": st.window_count}]):
            hits.append(("agent_rate_spike",
                         f"{who} sent {st.window_count} events in {self._window}s (threshold {spike['threshold']:g})",
                         self._details("rate_spike", key, events, count=st.window_count,
                                       source_counts=dict(st.window_sources), threshold=spike["threshold"],
                                       baseline=spike["baseline"], window_seconds=self._window)))
        return hits

    @staticmethod
    def _details(rule: str, key: Tuple[str, str], events: List[Dict[str, Any]],
                 count: Optional[int] = None, source_counts: Optional[Dict[str, int]] = None,
                 **extra: Any) -> Dict[str, Any]:
        source_counts = source_counts or dict(Counter(_source(e) for e in events))
        count = len(events) if count is None else count
        return {
            "behaviour_rule": rule,
            "count": count,
            "sources": sorted(source_counts),
            "source_counts": source_counts,
            "samples": [str(e.get("message", ""))[:200] for e in events[-5:]],
            "trace_ids": list(dict.fromkeys(str(e["trace_id"]) for e in events if e.get("trace_id")))[:MAX_TRACE_IDS],
            "session_ids": list(dict.fromkeys(str(e["session_id"]) for e in events
                                              if e.get("session_id")))[:MAX_SESSION_IDS],
            "actors": [{"actor_id": key[0], "actor_type": key[1], "count": count}],
            "contains_pii": any(bool(e.get("contains_pii")) for e in events),
            **extra,
        }
