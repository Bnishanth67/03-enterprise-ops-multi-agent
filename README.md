# Enterprise Ops Multi-Agent Supervisor

Supervisor-orchestrated multi-agent system routing across three specialized tools (`sql_analyst`, `policy_search`, `ticket_escalation`) with automatic exponential-backoff retries, input/output guardrails, and a hard per-run token/USD cost cap.

## Key Engineering Controls
- **Supervisor + 3 Worker Tools (`src/supervisor.py`, `src/tools.py`)**: Orchestrates DuckDB SLA incident queries, policy lookups, and automated P1 escalations.
- **Retries (`tenacity`)**: Automatic exponential-backoff retry (up to 3 attempts) on transient tool failures (`TransientToolError`).
- **Guardrails (`src/guardrails.py`)**: Prompt-injection blocker, regex PII redaction (SSN, email, payment card), and output PII leak validation.
- **Hard Cost Cap (`src/cost_tracker.py`)**: Enforces `max_cost_usd` and `max_tokens` per run, raising `BudgetExceededError` before overspending.

## Usage
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest -v
```
