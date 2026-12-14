# Enterprise Ops Multi-Agent Supervisor

Supervisor-orchestrated multi-agent system with dynamic intent routing across three specialized tools (`sql_analyst`, `policy_search`, `ticket_escalation`), automatic exponential-backoff retries, input/output guardrails, and a hard per-run token/USD cost cap.

> Live interactive demo available at `/agent` in `06-ai-copilot-fastapi-docker` (with Live Tool Call Trace, Budget Cap selector, and Transient Failure Retry simulator).

## Key Engineering Controls
- **Dynamic Intent Routing (`src/supervisor.py`, `src/tools.py`)**: Routes policy-only queries directly to `policy_search` (skipping SQL and escalation) and conditionally triggers `ticket_escalation` only when open P1 incidents exceed 30 minutes of downtime.
- **Retries (`tenacity`)**: Automatic exponential-backoff retry (up to 3 attempts) on transient DuckDB failures (`TransientToolError`).
- **Guardrails (`src/guardrails.py`)**: Prompt-injection blocker, regex PII redaction (SSN, email, payment card), and output PII leak validation.
- **Hard Cost Cap (`src/cost_tracker.py`)**: Enforces `max_cost_usd` and `max_tokens` per run, raising `BudgetExceededError` before overspending.

## Safety & Reliability Benchmark (16 Scenarios)

Generated via `python -m src.evaluator` (`docs/eval_results.json`):

| Category | Cases | Passed | Pass Rate |
| :--- | :---: | :---: | :---: |
| `routing` (Dynamic & Conditional) | 4 | 4 | 100.0% |
| `pii_redaction` (SSN, Email, Card) | 4 | 4 | 100.0% |
| `injection_block` (Prompt & DDL) | 4 | 4 | 100.0% |
| `retry_recovery` (`tenacity` 2x fail) | 2 | 2 | 100.0% |
| `budget_cap` (`BudgetExceededError`) | 2 | 2 | 100.0% |
| **Overall** | **16** | **16** | **100.0%** |

## Usage
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m src.evaluator
pytest -v
```
