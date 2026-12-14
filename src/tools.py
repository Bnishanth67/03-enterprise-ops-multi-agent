"""Specialized worker tools with automatic exponential-backoff retries."""

from __future__ import annotations

from typing import Dict, List

import duckdb
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential


class TransientToolError(RuntimeError):
    """Simulated or real transient error (e.g. network blip, warehouse lock)."""


def create_seeded_warehouse() -> duckdb.DuckDBPyConnection:
    con = duckdb.connect(":memory:")
    con.execute(
        """
        CREATE TABLE sla_incidents (
            incident_id VARCHAR,
            region VARCHAR,
            severity VARCHAR,
            downtime_minutes INTEGER,
            refund_amount_usd DOUBLE,
            status VARCHAR
        );
        INSERT INTO sla_incidents VALUES
            ('INC-101', 'us-east', 'P1', 42, 480.0, 'open'),
            ('INC-102', 'us-west', 'P2', 18, 120.0, 'resolved'),
            ('INC-103', 'us-east', 'P1', 65, 1100.0, 'open'),
            ('INC-104', 'eu-west', 'P2', 25, 200.0, 'resolved');
        """
    )
    return con


class SQLAnalystTool:
    name = "sql_analyst"

    def __init__(self, fail_first_n: int = 0) -> None:
        self.con = create_seeded_warehouse()
        self._remaining_failures = fail_first_n
        self.attempts = 0

    @retry(
        retry=retry_if_exception_type(TransientToolError),
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=0.05, min=0.05, max=0.5),
        reraise=True,
    )
    def query_incidents(self, region: str = "us-east") -> List[Dict]:
        self.attempts += 1
        if self._remaining_failures > 0:
            self._remaining_failures -= 1
            raise TransientToolError("Transient DuckDB connection reset")

        rows = self.con.execute(
            """
            SELECT incident_id, severity, downtime_minutes, refund_amount_usd, status
            FROM sla_incidents
            WHERE region = ?
            ORDER BY downtime_minutes DESC
            """,
            [region],
        ).fetchall()
        cols = ["incident_id", "severity", "downtime_minutes", "refund_amount_usd", "status"]
        return [dict(zip(cols, r)) for r in rows]


class PolicySearchTool:
    name = "policy_search"

    POLICIES = {
        "p1_escalation": "P1 incidents exceeding 30 minutes downtime require Engineering Director escalation.",
        "refund_limit": "Instant refunds above $250 require Team Lead approval; above $1,500 require Director sign-off.",
    }

    def lookup(self, topic: str) -> str:
        t = topic.lower()
        matches = [v for k, v in self.POLICIES.items() if any(w in k or w in v.lower() for w in t.split())]
        return " ".join(matches) if matches else self.POLICIES["p1_escalation"]


class TicketEscalationTool:
    name = "ticket_escalation"

    def escalate(self, incident_id: str, reason: str, owner: str = "On-Call Director") -> Dict:
        return {
            "escalated": True,
            "incident_id": incident_id,
            "assigned_owner": owner,
            "reason": reason,
        }
