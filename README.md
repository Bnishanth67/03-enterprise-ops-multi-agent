# Enterprise Ops Rule-Based Workflow Router

Rule-based workflow router prototype (no external LLM calls; uses simulated token and USD cost budgets) with keyword intent routing across three deterministic tools (`sql_analyst`, `policy_search`, `ticket_escalation`), `tenacity` retries, and regex input/output guardrails.

> Live interactive demo available at `/agent` in `06-ai-copilot-fastapi-docker` (with Live Tool Call Trace, Simulated Budget Cap selector, and Transient Failure Retry simulator).

## Key Engineering Controls
- **Rule-Based Intent Routing (`src/supervisor.py`, `src/tools.py`)**: Uses keyword rules (no LLM) to route policy-only queries directly to `policy_search` (skipping SQL and escalation) and conditionally triggers `ticket_escalation` only when open P1 incidents exceed 30 minutes of downtime.
- **Retries (`tenacity`)**: Automatic exponential-backoff retry (up to 3 attempts) on transient DuckDB failures (`TransientToolError`).
- **Guardrails (`src/guardrails.py`)**: Prompt-injection blocker, regex PII redaction (SSN, email, payment card), and output PII leak validation.
- **Simulated Cost Cap (`src/cost_tracker.py`)**: Enforces simulated `max_cost_usd` and `max_tokens` per run, raising `BudgetExceededError` before exceeding the configured cap.

## Safety & Reliability Benchmark (16 Scenarios)

Generated via `python -m src.evaluator` (`docs/eval_results.json`):

| Category | Cases | Passed | Pass Rate |
| :--- | :---: | :---: | :---: |
| `routing` (Rule-Based & Conditional) | 4 | 4 | 100.0% |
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
