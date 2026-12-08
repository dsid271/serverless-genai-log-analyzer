from __future__ import annotations

import asyncio
from typing import Any, Dict, List


class EventBus:
    """In-process fan-out: every subscriber gets each event on its own queue.
    Events published before the first subscription are kept for that subscriber."""

    def __init__(self) -> None:
        self._pending: asyncio.Queue[Dict[str, Any]] = asyncio.Queue()
        self._subscribers: List[asyncio.Queue[Dict[str, Any]]] = []

    async def publish(self, event: Dict[str, Any]) -> None:
        for q in self._subscribers or [self._pending]:
            await q.put(event)

    def subscribe(self) -> asyncio.Queue[Dict[str, Any]]:
        q = self._pending if not self._subscribers else asyncio.Queue()
        self._subscribers.append(q)
        return q
