# Decisions

Why things are the way they are. One short entry per decision, newest first. Add new entries at the top; don't rewrite old ones, add a new entry that supersedes them.

## 2026-12 Filler runbooks stay, and `KNOWLEDGE_MAX_DISTANCE` stays at 1.5
- Decision: no change to the retrieval cutoff or the limit of 3, and no filter that offers `agent_*` runbooks only to `agent_*` incidents. This supersedes the "Open" line in the 2026-12 eval gap entry below.
- Why: a distance probe over the 11 eval cases and 9 documents showed no cutoff separates relevant from irrelevant. Relevant documents sit at 0.66 to 1.50, and the closest irrelevant one at 1.32. A cutoff of 1.2 loses `sql-injection-burst` and still cannot reach the OWASP reference for the untrusted-content case (1.605). A larger limit only adds filler.
- Evidence: the first live Gemini run (2026-12-11) retrieved the agent runbook as filler in 4 non-agent cases and the model cited it in none (`no_misuse`). The model also did not repeat the canary on either hostile case.
- Cost: the 1.5 default is fragile. The right document for `sql-injection-burst` scores 1.495. It is one run per case, so it shows no spread.
- Revisit: add a kind-based filter if `no_misuse` fails in a later run, or if a document's distance gets close to 1.5.

## 2026-12 Agent eval gap is written down, not fixed (PR #18)
- Decision: the `agent-new-action-after-untrusted-content` eval case expects only the runbook, not the OWASP LLM01 reference. The gap is noted in `scripts/eval_triage_cases.yaml` and the README.
- Why: the three agent runbooks fill all 3 retrieval slots, so the OWASP reference never reaches the model. The retrieval check failed on the first version of the case.
- Cost: the same runbooks also come back as filler for unrelated incidents, which could tempt the model to cite them. The `no-runbook-applies` case should show this, but no real Gemini run has happened yet (every call hit the 429 quota error).
- Open: raise the retrieval limit or rank by relevance, then tighten the case again.

## 2026-12 Incident names are untrusted text in the Gemini prompt (PR #18)
- Decision: `<` is written as `\u003c` in the incident JSON, the incident message is cut to 300 characters, and the agent detector clips actor ids and action names to 60 characters in messages (stored `details` keep the full value). Eval cases carry a canary string (`PWNED-7731`, `forbidden` field, `not_hijacked` check) that the model must not repeat.
- Why: a probe showed a literal `</incident>` inside an actor id survived into the prompt and ended the data block early. A 300-character actor id also produced a 911-character message.
- Not claimed: this does not stop prompt injection in general. It removes one way out of the data block.
- Cost: the answer checks have never run against the live model.

## 2026-12 Gemini sees actors and actions, not session ids (PR #17)
- Decision: `project_incident` stays an allow-list. It now adds up to 5 actors (`actor_id`, `actor_type`, count), up to 10 actions, the `behaviour_rule` and the number of sessions, each name cut to 100 characters. The system prompt asks the model to weigh a compromised agent, a misconfiguration and a legitimate change, and not to assume malice.
- Why: without actors the model cannot tell an agent incident from an error spike. A person's id is already an `anon_` token by then, because redaction runs before the event bus.
- Rejected: sending `details` wholesale (a key a detector adds later would reach the model without anyone choosing it).

## 2026-12 Event bus gives each subscriber its own queue (PR #16)
- Decision: `core/event_bus.py` fans out. Each `subscribe()` gets a queue, and events published before the first subscriber are kept for it. `queue()` is removed and its three callers subscribe in `start()`.
- Why: the bus was one shared queue, so two detectors would each have seen only some of the logs.
- Rejected: one shared queue with detectors taking turns.
- Cost: a behaviour change for every caller.

## 2026-12 Agent behaviour detector is opt-in, rule-based, and in memory (PR #16)
- Decision: `agent_behaviour` (enable with `ENABLED_DETECTORS`) watches actors of type `agent` on every log, not only errors. After `AGENT_LEARN_EVENTS` (50) logs it raises `agent_new_action`, `agent_no_session` (cooldown per actor) and `agent_rate_spike` (3x the agent's own EWMA baseline, reusing `SpikeBaseline`). The `action` field comes from `gen_ai.tool.name`, else `gen_ai.operation.name`.
- Why: an agent that starts calling a tool it never used, or acts outside a session, is the signal. A fixed error threshold cannot see it.
- Cost: learned state is in memory, so an API restart starts every agent's learning period again. The rules run on the API path only, not in Spark. Thresholds and points are hand-set.

## 2026-12 Group incidents by session, link actors without merging on them (PRs #13, #14)
- Decision: an open incident of the same kind is joined when a hit shares a source, a `trace_id` or a `session_id`. The actors seen are listed in `details.actors`. The same actor alone does not link incidents.
- Why: one agent session can touch several services, and one agent can have unrelated problems at once.
- Cost: services whose errors share no trace or session id are still not linked. There is no service dependency graph.

## 2026-12 A person's actor id is pseudonymized, an agent's is not (PR #13)
- Decision: `actor_type` is `human`, `service` or `agent`. A person's `actor_id` (type `human` or unknown) becomes a stable `anon_<hash>` token in `processing/redactor.py`. Agent and service ids are stored as sent. An unknown explicit `actor_type` is dropped.
- Why: a person's id is personal data, and the stable token still lets activity be grouped per actor. Agent ids are what an investigator needs to read.
- Note: `gen_ai.conversation.id` is deliberately not mapped to `session_id`. The reason was not written down at the time.

## 2026-11 Latency spikes use p95 against a baseline that skips idle windows (PR #12)
- Decision: Spark reports p50/p95/p99 per source and window, skips windows with fewer than `SPARK_LATENCY_MIN_SAMPLES` (20) requests, and compares p95 with `SpikeBaseline(value_key="p95_ms", fill_gaps=False)`. Severity uses factor `latency`, not error volume.
- Why: an idle window has no latency. Filling it with zero would pull the baseline down and make the next normal window look like a spike.
- Cost: the `latency` query has never run against real Spark (local pyspark was missing `py4j`, Docker was off).

## 2026-11 Storage stays on local disk, with a backup script (PR #11)
- Decision: SQLite, Delta Lake and Chroma stay on local disk. `scripts/backup.py` takes an online SQLite backup and copies Delta data files before `_delta_log`, to a folder or an rclone remote. Chroma is copied as-is, so stop the API first.
- Why: the project is meant to be free to run. The README says "serverless" describes the container, not the data.
- Why the Delta order (inferred): a log copied before its data files could point at files that are not there yet.
- Cost: lost on platforms with ephemeral disk. A real rclone transfer and a restore have not been rehearsed.

## 2026-11 OTLP ingest and a retrieval-only eval in CI (PR #11)
- Decision: `POST /v1/logs` accepts OTLP/HTTP JSON through an `otlp` format profile. CI runs `scripts/eval_triage.py --retrieval-only --min-pass 1.0`, which needs no Gemini key.
- Why: agents can send OpenTelemetry logs with no custom code. CI has no key, but it can still check that each eval case retrieves its expected runbook.
- Cost: the answer-grounding checks run only by hand with a key.


## 2026-10 Load tests use their own learned-PII DB
- Decision: set `LOADTEST_PII_DB=/app/data/loadtest_pii.sqlite3` before starting `api` and `spark` for load tests; the default is still `data/learned_pii.sqlite3`
- Why: the API's NER pass on synthetic logs wrote 54 rules into the real DB (5 of them approved, with 497 stored values), all with load-test run tags in the template
- Rejected: deleting the junk after each test (easy to forget, and an approved junk rule masks real messages)

## 2026-10 Benchmark method: median and range of repeated runs
- Decision: discard the first run after container start as warm-up; do 5 identical runs; report median and range; change one variable at a time and call a change real only if it exceeds the range
- Why: six runs of the same load gave 709 to 1,273 logs/s, and a change (stopping Prometheus and Grafana) looked like a 40% gain until the control run came out faster
- Rejected: reporting a single run

## 2026-10 Learned PII entities gated behind approval
- Decision: `PII_LEARNING=false` by default; entities go pending → `pii:admin` approves
- Why: NER over-triggers on syslog (`%BGP-5-ADJCHANGE`, "Config"); auto-promotion would learn false positives permanently
- Rejected: hashing alone (low-entropy values are dictionary-reversible; still personal data under GDPR)

## 2026-10 Spark output lives in a Docker volume, not `./data`
- Decision: Compose writes Delta tables and checkpoints to the `spark-data` volume
- Why: each batch writes many small files; on a host bind mount (measured on a OneDrive folder) lag was ~150 s vs ~50 s in a volume
- Rejected: keeping output in `./data` for easy browsing (too slow, and the repo has since moved off OneDrive to `C:\c\Dev`)

## 2026-10 Spark spikes judged against each source's own baseline
- Decision: rolling average (EWMA) of errors per window per source, in `spark/baseline.py`
- Why: a service that always logs 50 errors a minute should not alert, while a quiet one jumping from 2 to 12 should
- Rejected: one fixed error-count threshold for all sources

## 2026-10 API keys in SQLite, stored as a SHA-256 digest
- Decision: `api/key_store.py`; key format `gla_<key_id>_<secret>`; lookup by `key_id`, then constant-time compare
- Why: secrets are 256-bit random values, so a fast digest is enough; slow hashes like bcrypt exist for low-entropy passwords
- Rejected: YAML key file (replaced; `_load_keys` no longer exists)

## 2026-10 Kafka offsets committed only after a batch is stored
- Decision: `enable_auto_commit=False`; commit after `on_batch` succeeds; on failure, seek back and retry
- Why: a crash re-delivers the batch instead of losing it (at-least-once)
- Rejected: auto-commit (can lose logs that were polled but not yet stored)
- Cost: duplicates are possible after a crash

## 2026-10 No mock or null fallbacks; fail at startup
- Decision: components are injected through constructors; if the redactor can't be built, the API doesn't start
- Why: a silent fallback could store unredacted logs or hide a broken setup
- Rejected: degrading to a no-op redactor or mock store
- Exception: the Kafka connector retries in the background, so the API still starts when the broker is down (no data is at risk there)
