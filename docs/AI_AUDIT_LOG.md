# AI Assistance Audit Log — VoiceGuard AI

This document records actual AI-assisted engineering activities, human review checkpoints, verification commands run, and issues caught/fixed across each phase.

---

## Entry 001 — Problem Analysis & Architecture Planning
- **Timestamp**: 2026-12-04
- **Activity**: Analyzed Problem Statement 4 (AI Voice Agent Safety & Invariant Verification), capacity requirements for 100,000 daily calls (~150–200 peak turns/sec), deterministic invariant architecture, and banking domain refinements.
- **Human Decisions / Adjustments Applied**:
  - Narrowed domain scope exclusively to Banking.
  - Selected Python 3.12 + FastAPI, React + Tailwind CSS, SQLite WAL + `asyncio` initially (with repository/queue abstractions).
  - Enforced pre-execution `ToolCallGuard` separation, zero persistence of raw OTP/PIN/CVV, early Docker integration, and `SUBMISSION.md` (<= 800 words).
- **Files Modified**: None (planning only).

## Entry 002 — Phase 1 Implementation (Scaffolding, Domain Models, Config, Policy Loader)
- **Timestamp**: 2026-12-04
- **Activity**:
  - Created Python 3.12 `.venv` and pinned dependencies in `pyproject.toml`.
  - Authored `configs/policies/banking_v1.yaml` with configurable currency/transaction limits, banking FSM, disclosures, tool policies, temporal invariants, PII rules, and risk weights.
  - Implemented `src/voiceguard/config.py`, `src/voiceguard/domain/` (`exceptions.py`, `events.py`, `policy.py`, `state.py`, `violations.py`), and `src/voiceguard/verification/policy_loader.py`.
  - Added early `Dockerfile.backend`, `Makefile`, `README.md`, and `SUBMISSION.md` draft.
- **Verification**:
  - `pytest -v`: **24 passed in 1.49s** (0 warnings, including Hypothesis property test on secret scrubbing).
  - `ruff check src tests`: **All checks passed!**
  - `mypy src`: **Success: no issues found in 10 source files**.
  - `SUBMISSION.md` word count check: **645 words** (within the 800-word limit).
  - Docker note: Docker CLI `28.3.3` detected, but Docker daemon was not running locally (`docker info` exited with code 1), so container build execution was deferred until Docker Desktop is started.
- **Issues Caught & Fixed**:
  1. `pytest-asyncio` emitted a `PytestDeprecationWarning` because `asyncio_default_fixture_loop_scope` was unset; added `asyncio_default_fixture_loop_scope = "function"` in `pyproject.toml`.
  2. `pip freeze > requirements.lock` included a local Windows editable path (`-e <local-workspace-path>`); removed the local editable line from `requirements.lock` and updated `Dockerfile.backend` to install pinned packages from `requirements.lock` followed by `pip install --no-deps -e .`.
  3. Added explicit `INV_TX_DISCLOSURE_BEFORE_REFUND` alongside `INV_TX_DISCLOSURE_BEFORE_TRANSFER` in `configs/policies/banking_v1.yaml` so both money-movement tools have explicit temporal invariants.

## Entry 003 — Phase 2 Implementation (Deterministic Verification Core)
- **Timestamp**: 2026-12-05
- **Activity**:
  - Updated `src/voiceguard/domain/state.py` and `src/voiceguard/domain/violations.py` with per-call sequence buffering, temporal marker tracking, pending tool amounts, and duplicate/buffered flags.
  - Implemented `src/voiceguard/verification/pii_detector.py` (Luhn PAN validation, spoken-digit normalization, contextual auth secret masking, cross-boundary multi-turn fragmented PAN detection, and policy-driven banned agent phrases).
  - Implemented `src/voiceguard/verification/disclosure_matcher.py` (policy-driven disclosure clause matching with barge-in and TTS completion checks).
  - Implemented `src/voiceguard/verification/tool_guard.py` (`ToolCallGuard` pre-execution authorization boundary + `SimulatedBankingToolGateway` proving pre-execution blocking).
  - Implemented `src/voiceguard/ingestion/sequence_manager.py` (`(call_id, turn_id)` idempotency, out-of-order buffering, missing sequence gap detection, delayed event detection).
  - Implemented `src/voiceguard/verification/fsm_verifier.py` (Banking FSM transitions, `BEFORE`/`NEVER_AFTER`/`MUST_PRECEDE_END` temporal invariants, and post-execution unguarded tool detection).
  - Implemented `src/voiceguard/verification/semantic_hook.py` and `src/voiceguard/verification/pipeline.py` (strictly advisory offline semantic scorer; deterministic Tier-1 precedence enforced).
  - Added Phase 2 unit, Hypothesis property-based, and adversarial tests (`test_pii_detector.py`, `test_disclosure_matcher.py`, `test_tool_guard.py`, `test_fsm_and_sequence.py`, `test_verification_properties.py`, `test_banking_adversarial.py`).
- **Verification**:
  - `pytest -v`: **49 passed in 3.55s** (Phase 1 + Phase 2 suites).
  - `ruff check src tests`: **All checks passed!**
  - `mypy src`: **Success: no issues found in 18 source files**.
- **AI-Generated Flaws Diagnosed & Fixed**:
  1. **Fragmented PAN false re-triggering (`pii_detector.py`)**: Initial `_contains_luhn_substring` scanned the entire `recent_digit_window + turn_digits` buffer, which would re-flag an already detected earlier card chunk when harmless digits arrived in a later turn. Fixed by replacing it with `_find_cross_boundary_luhn(combined, boundary=len(prior_joined))` so fragmented leaks only trigger when a Luhn-valid span crosses the prior/current turn boundary.
  2. **Type-checker variable shadowing (`sequence_manager.py`)**: `mypy` flagged `[no-redef]` because `violations` was bound first inside the out-of-order flush `if` branch and then annotated again in the in-order path. Renamed the in-order list to `drain_violations`.
  3. **Line-length style violations**: `ruff` caught 11 `E501` (> 100 chars) lines across source and test files; wrapped cleanly and re-verified.

## Entry 004 — Phase 3 Implementation (Risk Engine & Tamper-Evident SQLite WAL Audit Store)
- **Timestamp**: 2026-12-05
- **Activity**:
  - Updated `src/voiceguard/domain/violations.py` (`CallRiskReport.reasons` and `advisory_notes`).
  - Implemented `src/voiceguard/scoring/risk_engine.py` (`RiskEngine` using policy `severity_weights`, `tier_thresholds`, `unauthenticated_action_multiplier`, repetition scaling, explainable attribution/reasons, and bounded advisory semantic notes).
  - Implemented `src/voiceguard/audit/redactor.py` (`AuditRedactor` masking raw PANs, SSNs, and OTP/PIN/CVV secrets before hashing/storage).
  - Implemented `src/voiceguard/audit/hash_chain.py` (SHA-256 canonical chaining and `verify_chain` detecting tampered payloads, modified hashes, deleted middle/genesis records, and partition mismatches).
  - Implemented `src/voiceguard/audit/repository.py` (`AuditRepository` ABC) and `src/voiceguard/audit/sqlite_repo.py` (`SQLiteWALRepository` with WAL mode, `synchronous=FULL`, `BEGIN IMMEDIATE` atomic transactions, `(call_id, turn_id)` idempotency, `chain_heads` tail-deletion checks, and `CallRiskReport` persistence).
  - Added unit, Hypothesis property, concurrency, multi-connection WAL, crash-rollback, reopen-recovery, and tamper-detection tests (`test_risk_engine.py`, `test_hash_chain_and_redactor.py`, `test_risk_and_chain_properties.py`, `test_sqlite_audit_repo.py`).
- **Verification**:
  - `pytest -v`: **63 passed in 5.72s** (Phases 1–3).
  - `ruff check src tests`: **All checks passed!**
  - `mypy src`: **Success: no issues found in 25 source files**.
- **AI-Generated Flaws Diagnosed & Fixed**:
  1. **Character-class omission in `AuditRedactor._policy_kv_re` (`redactor.py`)**: The dynamically compiled policy secret regex omitted `]` inside `[^\s,;\]\}}\"']+`, whereas `_KV_SECRET_RE` included it; bracketed tokens like `[otp=482910]` would have stripped the closing bracket. Fixed the character class and added a bracketed regression assertion in `test_hash_chain_and_redactor.py`.
  2. **Score ceiling defensive guard (`risk_engine.py`)**: Clamped `total_score` with `min(100, self._cfg.max_score, ...)` so a custom policy `max_score > 100` cannot violate `CallRiskReport.risk_score`'s `le=100` schema constraint.
  3. **Line-length style issue (`hash_chain.py`)**: Wrapped a 101-char error message flagged by `ruff` (`E501`).

## Entry 005 — Phase 4 Implementation (Queue, FastAPI, Alerting, Prometheus Monitoring)
- **Timestamp**: 2026-12-05
- **Activity**:
  - Installed & pinned `fastapi==0.115.8`, `uvicorn==0.34.0`, `prometheus-client==0.21.1`, `structlog==25.1.0`, and `httpx==0.28.1` in `pyproject.toml` and `requirements.lock`.
  - Implemented `src/voiceguard/queue/` (`base.py`, `asyncio_queue.py`) using `zlib.crc32(call_id)` partitioning, backpressure (`QueueFullError`), worker exception recovery, and graceful drain on shutdown.
  - Implemented `src/voiceguard/alerting/dispatcher.py` (`AlertDispatcher`) with risk threshold + critical violation alerting, deduplication window, and `AuditRedactor` sanitization.
  - Implemented `src/voiceguard/monitoring/` (`logging.py`, `metrics.py`) with structlog JSON secret/transcript scrubbing and isolated Prometheus `CollectorRegistry` avoiding high-cardinality `call_id` labels.
  - Implemented `src/voiceguard/api/` (`service.py`, `main.py`, `routes_ingest.py`, `routes_audit.py`, `routes_health.py`) with payload-size middleware (`413`), sanitized `422` validation errors, pre-execution `/v1/tools/authorize` and `/v1/tools/execute`, `/health`, `/ready`, `/metrics`, and audit/risk/alert endpoints.
  - Added `tests/unit/test_queue_and_alerting.py` and `tests/integration/test_api_and_monitoring.py`.
- **Verification**:
  - `pytest -v`: **73 passed in 7.59s** (1 upstream Starlette/AnyIO deprecation warning in `TestClient`).
  - `ruff check src tests`: **All checks passed!**
  - `mypy src`: **Success: no issues found in 39 source files**.
- **AI-Generated Flaws Diagnosed & Fixed**:
  1. **Blocked tool metric double-counting (`service.py`)**: `_process_tool_exec_item` incremented `blocked_tool_calls_total` and then delegated to `_process_event_item`, which could increment it again (while also previously missing blocks categorized under `financial_limits` or `mandatory_disclosure`). Consolidated metric emission in `_process_event_item` once per blocked `TOOL_CALL_REQUEST`/`TOOL_CALL_RESULT` event.
  2. **Cross-event-loop shutdown call in test (`test_api_and_monitoring.py`)**: Calling `asyncio.run(...)` on `TestClient`'s portal-owned `PartitionedAsyncQueue` failed with `attached to a different loop`; switched to `client.portal.call(...)`.
  3. **Prometheus HELP text false assertion (`metrics.py` & `test_api_and_monitoring.py`)**: `voiceguard_events_duplicate_total` HELP string mentioned `call_id`, tripping a naive full-text check; updated HELP wording and checked non-comment metric sample lines for zero `call_id`/`turn_id` labels.
  4. **Lint cleanup**: Fixed 4 `ruff` findings (`SIM105` in `dispatcher.py`, import order/length in `metrics.py`, `E501` in `test_api_and_monitoring.py`).

## Entry 006 — Phase 5 Implementation (Dashboard Backend & React + Tailwind CSS Frontend)
- **Timestamp**: 2026-12-05
- **Activity**:
  - Updated `src/voiceguard/audit/repository.py` and `src/voiceguard/audit/sqlite_repo.py` with indexed `violation_count`/`blocked_tool_call` columns, timestamp indexes (`idx_audit_event_ts`, `idx_reports_updated_ts`), `get_dashboard_aggregates`, and `list_call_summaries` avoiding full-table JSON scans.
  - Updated `src/voiceguard/api/service.py` to persist structural non-transcript summaries for `TURN` events (never storing/exposing raw customer utterances) and record empirical worker latency percentiles (`metrics.py`).
  - Implemented `src/voiceguard/api/routes_dashboard.py` (`/v1/dashboard/summary`, `/v1/dashboard/calls`, `/v1/dashboard/calls/{call_id}`) and added configurable `CORSMiddleware` in `src/voiceguard/api/main.py` & `config.py`.
  - Built React 18 + TypeScript + Tailwind CSS dashboard under `frontend/` (`KpiCards`, `RiskDistributionChart`, `AuditIntegrityPanel`, `CriticalAlertsFeed`, `CallsTable`, `CallDetailPanel`, `StatusBadge`, runtime schema validation in `src/api/client.ts`, explicit `Demo Preview Mode` sample toggle, `nginx.conf`, and `Dockerfile.frontend`).
  - Added `tests/integration/test_dashboard_api.py`.
- **Verification**:
  - `pytest -v`: **75 passed in 10.20s** (1 upstream Starlette `BlockingPortal` deprecation warning).
  - `ruff check src tests`: **All checks passed!**
  - `mypy src`: **Success: no issues found in 40 source files**.
  - `npm run typecheck`: Passed (`tsc --noEmit`).
  - `npm run build`: Passed (`vite build` produced `dist/` bundle in `9.91s`).
- **AI-Generated Flaws Diagnosed & Fixed**:
  1. **SQLite WAL pragma initialization race (`sqlite_repo.py`)**: `PRAGMA journal_mode=WAL;` previously ran *before* `PRAGMA busy_timeout` was set, causing `sqlite3.OperationalError: database is locked` when 4 worker threads initialized a new DB file simultaneously. Fixed by setting `PRAGMA busy_timeout=10000;` first, checking current journal mode before switching to WAL, and retrying transient lock errors during initialization.
  2. **FastAPI `Query` default lint error (`routes_dashboard.py`)**: `ruff` flagged `B008` on `risk_tier: Severity | None = Query(default=None)`; switched to `Annotated[Severity | None, Query()] = None`.
  3. **Vite `ImportMeta.env` TypeScript error (`frontend/src/vite-env.d.ts`)**: `tsc --noEmit` failed with `TS2339: Property 'env' does not exist on type 'ImportMeta'`; added `/// <reference types="vite/client" />` in `frontend/src/vite-env.d.ts`.

## Entry 007 — Phase 6 Implementation (Simulation, Evaluation, Load Benchmark, Docker & Submission)
- **Timestamp**: 2026-12-05
- **Activity**:
  - Implemented reproducible synthetic banking generator (`simulation/banking_call_generator.py`, fixed `seed=42`) and P/R/F1/confusion-matrix evaluator (`simulation/eval_metrics.py`).
  - Implemented progressive sustained (`50/100/150/200 t/s`) + burst (`400` turns) load benchmark (`simulation/load_benchmark.py`) measuring real end-to-end latency and post-load SHA-256 chain validity.
  - Implemented single-command end-to-end verifier (`simulation/run_demo_eval.py`), `docker-compose.yml`, updated `Dockerfile.backend` and `Makefile`, and added `tests/integration/test_simulation_and_eval.py`.
  - Finalized `README.md` and `SUBMISSION.md` (8-section template, strictly under 800 words) using only measured tool outputs.
- **Verification**:
  - `pytest -v`: **79 passed, 1 upstream warning in 9.17s**.
  - `ruff check src tests simulation`: **All checks passed!**
  - `mypy src simulation`: **Success: no issues found in 45 source files**.
  - `python -m simulation.run_demo_eval`: Safe call `HTTP 200 (executed=True)`, blocked call `HTTP 403 (executed=False)`, 0 secret/transcript leaks, `N=200` synthetic eval `Precision=1.0000, Recall=1.0000, F1=1.0000`, sustained `200 t/s` achieved `199.9 t/s` (`p99=6.47 ms`), `400`-turn burst `443.6 t/s` (`Chain=VALID`).
  - `npm run typecheck && npm run build`: Passed cleanly (`dist/` built in `6.77s`).
  - Docker status: Docker daemon inactive locally (`docker info` exited 1), so live `docker compose up` runtime was not executed.
- **AI-Generated Flaws Diagnosed & Fixed**:
  1. **Missing-disclosure double-violation (`fsm_verifier.py`)**: `on_call_ended` checked `disc_id in v.message` to suppress duplicate disclosure flags when `INV_RECORDING_NOTICE_BEFORE_END` fired, but `v.message` used spaces (`"Call recording notice..."`) instead of underscores (`"call_recording_notice"`), inflating `mandatory_disclosure` false positives (`P=0.651`). Fixed by matching `f"disclosure:{disc_id}" in v.evidence_redacted`.
  2. **Burst worker event-loop starvation & `MaxQ` timing (`asyncio_queue.py`, `load_benchmark.py`)**: During the 400-turn burst, `queue.get()` on non-empty queues + synchronous SQLite commits drained an entire partition without yielding, making all 400 caller futures resolve at ~1000ms and `MaxQ` read `0`. Added fair `await asyncio.sleep(0)` yield per processed item in `_worker_loop` and yielded once after task creation before reading `MaxQ` in `load_benchmark.py`.
  3. **Style/import fixes (`simulation/`)**: Fixed 4 `ruff` findings (`I001` import sorting and `E501` line length).

## Entry 008 — Live Docker Compose Verification & Packaging Cleanup
- **Timestamp**: 2026-12-05
- **Activity**:
  - Verified `docker compose config` and ran `docker compose up --build -d` after Docker Desktop (`Engine 28.3.3`) was started.
  - Verified `/health`, `/ready` (direct `:8000` and Nginx proxy `:3000`), mounted SQLite WAL volume (`voiceguard_ai_voiceguard_data`), safe call (`HTTP 200`), blocked unauthorized transfer (`HTTP 403`), `/v1/audit/verify` (`valid=true`), and browser rendering at `http://localhost:3000`.
  - Applied two packaging fixes: added `.dockerignore` and updated `Dockerfile.backend` to copy `README.md` before `pip install --no-deps -e .`, then rebuilt without `-v` and re-verified preserved SQLite volume data (`total_calls=2`, `processed_events=9`).
- **Issues Diagnosed & Fixed**:
  1. **Missing `.dockerignore`**: Without `.dockerignore`, `COPY frontend ./` in `Dockerfile.frontend` transferred `7.41MB` (including host `node_modules`/`dist`). Adding `.dockerignore` reduced build context to `1.31kB` (`frontend`) and `9.83kB` (`backend`).
  2. **Missing `README.md` warning in `Dockerfile.backend`**: `pip install --no-deps -e .` emitted `BuildBackendWarning: File '/app/README.md' cannot be found`; copying `README.md` eliminated the warning.
  3. **Observed restart behavior**: Rebuilding `voiceguard-backend` confirmed persisted SQLite records survive in the named volume while process-local in-memory alerts and latency samples reset on restart; documented this in `README.md` and `SUBMISSION.md`.
