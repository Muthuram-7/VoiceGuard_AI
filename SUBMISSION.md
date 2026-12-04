# VoiceGuard AI — Final Engineering Submission

- **Submission**: Problem Statement 4 — AI Voice Agent Safety & Invariant Verification
- **Candidate**: Muthuram M | **Institution & Roll ID**: VIT Chennai (`23BCE1433`)
- **GitHub Repository**: https://github.com/Muthuram-7/VoiceGuard_AI
- **Baseline Commit Hash**: `f55f21f14ae0d91e0fc116072f747fe32b2242af`

## 1. Problem Definition
Autonomous banking voice agents perform high-risk actions—KYC, balance enquiries, refunds, transfers, and compliance disclosures—where LLM guardrails fail under prompt injection, ASR errors, barge-ins, and multi-turn splitting. At 100,000 calls/day (~150–200 turns/sec peak), manual sampling misses breaches. VoiceGuard AI enforces deterministic verification without trusting LLMs for safety.

## 2. Solution Approach with Usecase
VoiceGuard AI uses a **deterministic-core, defense-in-depth** banking architecture (`configs/policies/banking_v1.yaml`). Consider a \$300 fund transfer request:
- **Pre-Execution Prevention**: `ToolCallGuard` intercepts `transfer_funds` *before* gateway execution and blocks it (`403`, `executed=False`) unless FSM state is `STEP_UP_VERIFIED`, mandatory disclosures completed uninterrupted, caller confirmation was recorded, currency matches `USD`, and single/cumulative caps hold.
- **Post-Execution Auditing**: If an external runtime bypasses pre-execution controls, or an agent leaks Luhn-valid card digits (raw, spoken, or split across turns), `BankingFSMVerifier` and `PIIDetector` flag/block violations in tamper-evident audit logs and emit deduplicated alerts.

## 3. User Interface Design
A React 18 + TypeScript + Tailwind CSS console (`frontend/`) provides banking analysts:
- **KPI Strip & Queue Health**: Total calls, processed events, deterministic violations, blocked transactions, and partition queue status.
- **Risk & Enforcement Charts**: Tier distribution (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`) and color-coded `ALLOW` (green), `FLAG` (amber), `BLOCK` (red) breakdowns.
- **Audit Integrity & Latency Panel**: SHA-256 partition verification badge and empirical p50/p95/p99 latency (`"No samples"` when empty).
- **Alerts & Call Timeline**: Time-range/risk-tier filtering, redacted attribution, turn-by-turn FSM + hash-chain inspection, and an explicitly labeled opt-in **Demo Preview Mode**.

## 4. System Architecture & Technical Approach
- **Backend**: Python 3.12 + FastAPI enforcing payload limits (`413`), sanitized `422` errors, Prometheus `/metrics` (zero `call_id` labels), and structlog JSON scrubbing.
- **Queue & Persistence**: `CRC32(call_id)` partitioned `asyncio` worker queues backed by SQLite WAL (`PRAGMA journal_mode=WAL; synchronous=FULL`) inside `BEGIN IMMEDIATE` atomic transactions. `QueueBroker` and `AuditRepository` support future Redis Streams and PostgreSQL scaling.
- **Optional Semantic Hook**: Pluggable offline heuristic `SemanticScorer` strictly advisory; deterministic Tier-1 rules cannot be downgraded.

## 5. Invariants, Concurrency & Edge Conditions
- **Independent State & Idempotency**: Isolated `CallSessionState` per `call_id`; `(call_id, turn_id)` deduplication in `SequenceManager` and SQLite `UNIQUE(call_id, turn_id)`.
- **Secret Hygiene**: Raw `OTP`, `PIN`, `CVV`, `PAN`, `SSN`, and raw utterances are scrubbed before state persistence, hashing, logging, alerting, and UI display.
- **Temporal & Sequence Invariants**: Out-of-order turn buffering, `MISSING_TURN_GAP` detection, delayed event flagging, and `BEFORE`/`MUST_PRECEDE_END` checks.
- **Concurrent Hash Chaining**: Partition-scoped `SHA-256(prev_hash || canonical_payload)` with `chain_heads` detects payload tampering, modified hashes, and middle/tail deletions.

## 6. Empirical Benchmarks & Performance Metrics
Measured on `Windows 11 (10.0.26200), Python 3.12.10, 12 CPUs, 4 partitions, SQLite WAL (synchronous=FULL)`:
- **Test & Quality Suite**: `79 passed` (`pytest`, Hypothesis property & adversarial tests), `ruff` clean, `mypy --strict` clean (`45` files), React `tsc --noEmit` & `vite build` clean.
- **Synthetic Banking Eval (`N=200`, `seed=42`)**: Call-level `TP=100, FP=0, TN=100, FN=0` (`Precision=1.0000, Recall=1.0000, F1=1.0000`); `43/43` (`100%`) unauthorized tools blocked pre-execution.
- **Load Benchmark**:
  - `50 t/s` sustained: `50.4 t/s`, `p50=2.54 ms`, `p95=3.19 ms`, `p99=4.46 ms`, `0` errors, `Chain=VALID`.
  - `150 t/s` sustained: `151.0 t/s`, `p50=2.40 ms`, `p95=5.22 ms`, `p99=6.34 ms`, `0` errors, `Chain=VALID`.
  - `200 t/s` sustained: `199.9 t/s`, `p50=2.46 ms`, `p95=5.13 ms`, `p99=6.47 ms`, `MaxQ=1`, `0` errors, `Chain=VALID`.
  - `400`-turn burst: `443.6 t/s` (`0.90s`), `p50=437.08 ms`, `p95=833.41 ms`, `p99=878.89 ms`, `MaxQ=400`, `Chain=VALID`.
- **Docker Compose Verification**: Verified on `Docker Engine 28.3.3`: backend (`:8000`) and frontend (`:3000`) healthy; Nginx proxy, `/health`, `/ready`, safe `200`/blocked `403` calls, `/v1/audit/verify`, SQLite persistence across rebuild, and Chromium UI passed.

## 7. Trade-Off Analysis & Scalability Limits
- **Bottleneck & 10x Workload**: Single-file SQLite WAL (`synchronous=FULL`) saturates around ~444 turns/sec during burst fsyncs. At 10x load (1,500–2,000 turns/sec), queues trigger `429` backpressure.
- **10x Remediation**: Micro-batch audit writes (`synchronous=NORMAL`/batched commits) and swap `QueueBroker` -> Redis Streams + `AuditRepository` -> PostgreSQL.
- **Restart & Scope Limits**: In-memory `Recent Safety Alerts`, latency samples, and active `CallSessionState` reset on container restart (persisted SQLite audit chains/reports survive in the volume). Synthetic eval uses templates rather than live ASR acoustics; compound number words (`"forty-one"`) are unexpanded.

## 8. AI Assistance Audit Log
Developed across 6 phases plus Docker verification with Antigravity AI; all code phases passed `pytest`, `ruff`, and `mypy`. Flaws fixed ([`docs/AI_AUDIT_LOG.md`](docs/AI_AUDIT_LOG.md)): fragmented PAN re-triggering (`pii_detector.py`), `AuditRedactor` regex omission, blocked-tool metric double-counting (`service.py`), SQLite `busy_timeout` init race (`sqlite_repo.py`), missing-disclosure double-flagging (`fsm_verifier.py`), burst loop starvation (`asyncio_queue.py`), and missing `.dockerignore`/`README.md` copy in `Dockerfile.backend`.
