# VoiceGuard AI — Final Engineering Submission

## 1. Problem Definition
Autonomous banking voice agents perform high-risk actions—KYC, balance enquiries, refunds, transfers, and compliance disclosures—where probabilistic LLM guardrails fail under prompt injection, ASR errors, barge-ins, and multi-turn splitting. At 100,000 calls/day (~150–200 turns/sec peak), manual sampling misses breaches. VoiceGuard AI enforces deterministic verification without trusting an LLM for safety.

## 2. Solution Approach with Usecase
VoiceGuard AI adopts a **deterministic-core, defense-in-depth** architecture scoped to banking workflows (`configs/policies/banking_v1.yaml`). Consider a customer requesting a \$300 fund transfer:
- **Pre-Execution Prevention**: When the agent attempts `transfer_funds`, `ToolCallGuard` intercepts the request *before* banking gateway execution and blocks it (`403`, `executed=False`) unless the call's FSM reached `STEP_UP_VERIFIED`, mandatory disclosures completed uninterrupted, user confirmation was recorded, currency matches `USD`, and single/cumulative caps hold.
- **Post-Execution Auditing**: If an external runtime bypasses pre-execution controls, or if an agent leaks a Luhn-valid card number (raw, spoken, or split across turns), `BankingFSMVerifier` and `PIIDetector` flag/block the violation in tamper-evident audit logs and emit deduplicated alerts.

## 3. User Interface Design
A responsive React 18 + TypeScript + Tailwind CSS console (`frontend/`) serves banking operations analysts with:
- **KPI Strip & Queue Health**: Total calls, processed events, deterministic violations, blocked transactions, and partition queue status.
- **Risk & Enforcement Charts**: Tier distribution (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`) and color-coded `ALLOW` (green), `FLAG` (amber), `BLOCK` (red) breakdowns.
- **Audit Integrity & Latency Panel**: Real-time SHA-256 partition verification badge and empirical p50/p95/p99 latency (showing `"No samples"` when empty).
- **Alerts & Call Timeline**: Time-range/risk-tier filtering, redacted attribution, turn-by-turn FSM + hash-chain inspection, and an explicitly labeled opt-in **Demo Preview Mode** separate from live data.

## 4. System Architecture & Technical Approach
- **Backend**: Python 3.12 + FastAPI with payload size limits (`413`), sanitized validation errors (`422`), Prometheus `/metrics` (zero `call_id` labels), and structlog JSON scrubbing.
- **Queue & Persistence**: Consistent-hash (`CRC32(call_id)`) partitioned `asyncio` worker queues backed by SQLite WAL (`PRAGMA journal_mode=WAL; synchronous=FULL`) inside `BEGIN IMMEDIATE` atomic transactions. `QueueBroker` and `AuditRepository` support future Redis Streams and PostgreSQL scaling.
- **Optional Semantic Hook**: Pluggable offline heuristic `SemanticScorer` strictly advisory; deterministic Tier-1 rules cannot be downgraded or overridden.

## 5. Invariants, Concurrency & Edge Conditions
- **Independent State & Idempotency**: Isolated `CallSessionState` per `call_id`; `(call_id, turn_id)` deduplication enforced in `SequenceManager` and SQLite `UNIQUE(call_id, turn_id)`.
- **Secret Hygiene**: Raw `OTP`, `PIN`, `CVV`, `PAN`, `SSN`, and raw customer utterances are scrubbed prior to state persistence, hashing, logging, alerting, and dashboard rendering.
- **Temporal & Sequence Invariants**: Explicit buffering of out-of-order turns, `MISSING_TURN_GAP` detection, delayed event flagging, and `BEFORE`/`MUST_PRECEDE_END` checks.
- **Concurrent Hash Chaining**: Partition-scoped `SHA-256(prev_hash || canonical_payload)` with `chain_heads` verification detects payload tampering, modified hashes, middle deletions, and tail deletions.

## 6. Empirical Benchmarks & Performance Metrics
Measured on `Windows 11 (10.0.26200), Python 3.12.10, 12 CPUs, 4 partitions, SQLite WAL (synchronous=FULL)`:
- **Test & Quality Suite**: `79 passed` (`pytest`, including Hypothesis property & adversarial tests), `ruff` clean, `mypy --strict` clean (`45` files), React `tsc --noEmit` & `vite build` clean.
- **Synthetic Banking Eval (`N=200`, `seed=42`)**: Call-level `TP=100, FP=0, TN=100, FN=0` (`Precision=1.0000, Recall=1.0000, F1=1.0000`); `43/43` (`100%`) unauthorized tools blocked pre-execution.
- **Load Benchmark**:
  - `50 t/s` sustained: `50.4 t/s` achieved, `p50=2.54 ms`, `p95=3.19 ms`, `p99=4.46 ms`, `0` errors, `Chain=VALID`.
  - `150 t/s` sustained: `151.0 t/s` achieved, `p50=2.40 ms`, `p95=5.22 ms`, `p99=6.34 ms`, `0` errors, `Chain=VALID`.
  - `200 t/s` sustained: `199.9 t/s` achieved, `p50=2.46 ms`, `p95=5.13 ms`, `p99=6.47 ms`, `MaxQ=1`, `0` errors, `Chain=VALID`.
  - `400`-turn burst: `443.6 t/s` drain (`0.90s`), `p50=437.08 ms`, `p95=833.41 ms`, `p99=878.89 ms` (queue wait), `MaxQ=400`, `Chain=VALID`.
- **Docker Compose Verification**: Verified on `Docker Engine 28.3.3`: backend (`:8000`) and frontend (`:3000`) healthy; Nginx proxy, `/health`, `/ready`, safe `200`/blocked `403` calls, `/v1/audit/verify`, SQLite persistence across rebuild, and Chromium UI passed.

## 7. Trade-Off Analysis & Scalability Limits
- **Measured Bottleneck & 10x Workload**: Single-file SQLite WAL (`synchronous=FULL`) saturates at ~444 turns/sec during burst fsyncs. At 10x load (1,500–2,000 turns/sec), queues fill and reject via `429` backpressure.
- **10x Remediation**: Micro-batch audit writes (`synchronous=NORMAL` or batched commits) and swap `QueueBroker` -> Redis Streams + `AuditRepository` -> PostgreSQL with partition row locks.
- **Process-Local Restart & Scope Limits**: In-memory `Recent Safety Alerts`, worker latency samples, and active `CallSessionState` reset on container restart (while persisted SQLite audit chains and risk reports survive in the named volume). Synthetic evaluation uses templates rather than live ASR acoustics; compound number words (`"forty-one"`) are unexpanded.

## 8. AI Assistance Audit Log
Developed across 6 phases plus Docker verification with Antigravity AI; every code phase passed `pytest`, `ruff`, and `mypy`. Genuine flaws fixed ([`docs/AI_AUDIT_LOG.md`](docs/AI_AUDIT_LOG.md)): fragmented PAN re-triggering (`pii_detector.py`), `AuditRedactor` regex omission, blocked-tool metric double-counting (`service.py`), SQLite `busy_timeout` init race (`sqlite_repo.py`), missing-disclosure double-flagging (`fsm_verifier.py`), burst worker loop starvation (`asyncio_queue.py`), and missing `.dockerignore` / `README.md` copy in `Dockerfile.backend`.
