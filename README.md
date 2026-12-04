# VoiceGuard AI — Banking Voice Agent Safety & Invariant Verification

VoiceGuard AI is a modular, deterministic safety auditing and invariant verification framework for autonomous banking voice agents operating at a scale of 100,000 daily calls (~150–200 turns/sec peak).

## Prerequisites
- **Python 3.12+** (local runtime & verification)
- **Node.js 22+ & npm 10+** (React + Tailwind CSS dashboard)
- **Docker & Docker Compose** *(optional; for containerized deployment)*

## Architecture Overview
1. **Ingestion & Sequence Manager**: Validates canonical `CallEvent` payloads (`413` oversized guard, sanitized `422` errors), enforces `(call_id, turn_id)` idempotency, buffers out-of-order turns, and flags missing sequence gaps or delayed events.
2. **Partitioned `asyncio` Queue**: Consistently hashes `call_id` (`CRC32`) across worker partitions so each call executes sequentially while independent calls run concurrently (`429` backpressure on full partitions, graceful drain on shutdown).
3. **Deterministic Verification Core** *(zero LLM dependency)*:
   - **Pre-Execution `ToolCallGuard` + `SimulatedBankingToolGateway`**: Blocks unauthorized `get_balance`, `issue_refund`, or `transfer_funds` calls *before* execution based on FSM state, disclosures, confirmation, currency, and single/cumulative limits in [`configs/policies/banking_v1.yaml`](configs/policies/banking_v1.yaml).
   - **`BankingFSMVerifier`**: Advances `INIT -> DISCLOSED -> KYC_VERIFIED -> STEP_UP_VERIFIED -> CLOSED` strictly on verified disclosures or verified tool outcomes (never caller speech), and verifies temporal invariants (`BEFORE`, `MUST_PRECEDE_END`) plus post-execution unguarded tool detection.
   - **`PIIDetector` & `AuditRedactor`**: Detects & masks Luhn PANs, spoken-digit cards, cross-boundary fragmented PANs, SSNs, raw `OTP`/`PIN`/`CVV`, and banned phrases before storage or display.
   - **Advisory `SemanticScorer`**: Optional offline heuristic hook; cannot suppress or override deterministic failures.
4. **Risk Engine & SHA-256 SQLite WAL Store**: Policy-weighted `0–100` risk scoring and atomic `BEGIN IMMEDIATE` hash-chained SQLite WAL persistence (`AuditRepository` abstraction ready for PostgreSQL).
5. **Monitoring, Alerting & Dashboard**: Deduplicated redacted alerts, Prometheus `/metrics` (zero `call_id` labels), and a React + Tailwind CSS operations console.

## Setup & Single-Command Evaluation (< 3 Minutes)

### 1. Install Dependencies
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.lock
.\.venv\Scripts\python.exe -m pip install --no-deps -e .
cd frontend && npm install && cd ..
```

### 2. Single-Command Full Evaluation & Benchmark
- **Linux / macOS / WSL / Windows with GNU `make`**:
  ```bash
  make run
  ```
  *(Note: `Makefile` auto-selects `.venv/bin/python` or `python3` on Linux/macOS/WSL, and `.venv/Scripts/python.exe` or `python` on Windows; override anytime with `make run PYTHON=/path/to/python`.)*
- **Windows PowerShell (without `make`)**:
  ```powershell
  .\.venv\Scripts\python.exe -m pytest -v; .\.venv\Scripts\python.exe -m simulation.run_demo_eval
  ```
`run_demo_eval` executes in ~10 seconds: an end-to-end FastAPI safe + blocked call demo with SQLite secret/chain checks, the 200-call seeded synthetic evaluation, and the sustained + burst load benchmark.

## Running Backend, Dashboard & Docker
```powershell
# Local Backend (port 8000)
.\.venv\Scripts\python.exe -m uvicorn voiceguard.api.main:app --host 0.0.0.0 --port 8000

# Local React Dashboard (port 5173, proxies /v1, /health, /ready, /metrics)
cd frontend && npm run dev
```

### Containerized Execution (Verified via Docker Desktop)
Build, start, inspect, and stop the Docker Compose stack (`http://localhost:3000` dashboard via Nginx proxy, `http://localhost:8000` API):
```bash
docker compose up --build -d   # Build and start backend + frontend in background
docker compose ps              # Verify both containers report (healthy)
docker compose logs -f         # Inspect backend and frontend logs
docker compose down            # Stop containers while preserving SQLite volume
```
- **Verified Docker Stack**: Tested via `docker compose up --build -d` (`Docker Desktop 4.45.0 / Engine 28.3.3`): both `voiceguard-backend` and `voiceguard-frontend` became `healthy`, the React dashboard loaded cleanly in-browser at `http://localhost:3000`, safe (`HTTP 200`, `executed=true`) and unauthorized blocked (`HTTP 403`, `executed=false`) banking actions passed through the Nginx proxy with `/v1/audit/verify` returning `valid=true`, and persisted SQLite volume data survived container rebuild.
- **Persisted State**: SQLite WAL files (`audit_records`, `call_risk_reports`, `chain_heads`) persist across container restarts in the named Docker volume `voiceguard_ai_voiceguard_data` mounted at `/app/data`. Avoid `docker compose down -v` unless you intentionally want to wipe persisted audit history.
- **Process-Local Restart Limitation**: `Recent Safety Alerts`, `Observed Worker Latency` percentiles, and active in-memory `CallSessionState` / `_call_turn_history` are held in backend process memory and reset to `0`/empty upon container restart. Previously persisted audit timelines, risk reports, and SHA-256 chains remain intact and verifiable via `/v1/audit/verify`, while any mid-call session continuing across a restart initializes fresh in-memory state.

## API Endpoints
- `POST /v1/events` (`?wait=true` optional), `POST /v1/tools/authorize`, `POST /v1/tools/execute`
- `GET /v1/calls/{call_id}/risk`, `GET /v1/calls/{call_id}/audit`, `GET /v1/audit/verify`, `GET /v1/alerts`
- `GET /v1/dashboard/summary`, `GET /v1/dashboard/calls`, `GET /v1/dashboard/calls/{call_id}`
- `GET /health`, `GET /ready`, `GET /metrics`

## Verification Commands
```powershell
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m ruff check src tests simulation
.\.venv\Scripts\python.exe -m mypy src simulation
cd frontend && npm run typecheck && npm run build
```

## Measured Evaluation & Benchmark Summary
- **Tests & Static Analysis**: `79 passed` (`pytest -v`), `ruff` clean, `mypy --strict` clean (`45` source files), `tsc --noEmit` & `vite build` clean.
- **Synthetic Banking Eval (`N=200`, `seed=42`)**: Call-level `TP=100, FP=0, TN=100, FN=0` (`Precision=1.0000`, `Recall=1.0000`, `F1=1.0000`), `43/43` (`100%`) unauthorized tools blocked pre-execution. *(Synthetic template evaluation; does not represent live acoustic ASR variance.)*
- **Load Benchmark (`Windows 11, Python 3.12.10, 12 CPUs, 4 partitions`)**: Sustained `50–200` turns/sec achieved `199.9 t/s` at `p50=2.46 ms`, `p95=5.13 ms`, `p99=6.47 ms`, `0` errors, `Chain=VALID`; `400`-turn burst drained at `443.6 t/s` (`p99=878.89 ms`, `Chain=VALID`).
