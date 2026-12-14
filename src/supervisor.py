"""Supervisor agent orchestrating multi-tool workflows with dynamic routing, guardrails, and cost cap."""

from __future__ import annotations

import re
from typing import Any, Dict, List

from pydantic import BaseModel

from src.cost_tracker import CostTracker
from src.guardrails import (
    check_prompt_injection,
    redact_pii,
    validate_output_no_raw_pii,
)
from src.tools import PolicySearchTool, SQLAnalystTool, TicketEscalationTool


class SupervisorResult(BaseModel):
    sanitized_query: str
    routing_mode: str = "ops_audit"
    pii_redactions: int
    tools_invoked: List[str]
    sql_findings: List[Dict[str, Any]]
    policy_guidance: str
    escalations: List[Dict[str, Any]]
    final_summary: str
    cost_summary: Dict[str, Any]


def classify_intent(query: str) -> str:
    lowered = query.lower()
    policy_terms = ("policy", "refund", "limit", "approval", "rule")
    ops_terms = ("sla", "breach", "incident", "audit", "us-east", "us-west", "eu-west", "escalate", "p1", "check")
    if any(t in lowered for t in policy_terms) and not any(t in lowered for t in ops_terms):
        return "policy_only"
    return "ops_audit"


class SupervisorAgent:
    def __init__(
        self,
        sql_tool: SQLAnalystTool | None = None,
        policy_tool: PolicySearchTool | None = None,
        escalation_tool: TicketEscalationTool | None = None,
        max_cost_usd: float = 0.05,
        max_tokens: int = 12_000,
    ) -> None:
        self.sql_tool = sql_tool or SQLAnalystTool()
        self.policy_tool = policy_tool or PolicySearchTool()
        self.escalation_tool = escalation_tool or TicketEscalationTool()
        self.max_cost_usd = max_cost_usd
        self.max_tokens = max_tokens

    def run(self, user_query: str) -> SupervisorResult:
        # 1. Input guardrails
        check_prompt_injection(user_query)
        sanitized_query, pii_count = redact_pii(user_query)

        tracker = CostTracker(
            max_cost_usd=self.max_cost_usd, max_tokens=self.max_tokens
        )
        tools_invoked: List[str] = []

        # Step 1: Supervisor planning & intent routing
        tracker.record("supervisor_plan", input_tokens=220, output_tokens=80)
        intent = classify_intent(sanitized_query)

        if intent == "policy_only":
            policy_guidance = self.policy_tool.lookup(sanitized_query)
            tools_invoked.append(self.policy_tool.name)
            tracker.record("policy_lookup", input_tokens=180, output_tokens=90)
            final_summary = f"Policy guidance (skipped SQL/Escalation): {policy_guidance}"
            validate_output_no_raw_pii(final_summary)
            tracker.record("supervisor_synthesize", input_tokens=160, output_tokens=70)
            return SupervisorResult(
                sanitized_query=sanitized_query,
                routing_mode="policy_only",
                pii_redactions=pii_count,
                tools_invoked=tools_invoked,
                sql_findings=[],
                policy_guidance=policy_guidance,
                escalations=[],
                final_summary=final_summary,
                cost_summary=tracker.summary(),
            )

        # Extract region if mentioned, default us-east
        region_match = re.search(r"\b(us-east|us-west|eu-west)\b", sanitized_query.lower())
        region = region_match.group(1) if region_match else "us-east"

        # Step 2: SQL Analyst worker (with automatic retry on transient errors)
        sql_findings = self.sql_tool.query_incidents(region=region)
        tools_invoked.append(self.sql_tool.name)
        tracker.record("sql_analyst_summarize", input_tokens=340, output_tokens=120)

        # Step 3: Policy Search worker
        policy_guidance = self.policy_tool.lookup("P1 escalation refund")
        tools_invoked.append(self.policy_tool.name)
        tracker.record("policy_lookup", input_tokens=180, output_tokens=90)

        # Step 4: Conditional Ticket Escalation worker for P1 > 30 min downtime
        escalations: List[Dict[str, Any]] = []
        for inc in sql_findings:
            if inc["severity"] == "P1" and inc["downtime_minutes"] > 30 and inc["status"] == "open":
                esc = self.escalation_tool.escalate(
                    incident_id=inc["incident_id"],
                    reason=f"P1 downtime {inc['downtime_minutes']}m exceeds 30m SLA",
                )
                escalations.append(esc)
        if escalations:
            tools_invoked.append(self.escalation_tool.name)
            tracker.record("escalation_dispatch", input_tokens=160, output_tokens=70)

        routing_mode = "ops_audit_escalated" if escalations else "ops_audit_no_escalation"

        # Step 5: Final synthesis + output guardrail
        final_summary = (
            f"Checked {len(sql_findings)} incidents in {region}. "
            f"Escalated {len(escalations)} open P1 incident(s) exceeding 30m downtime "
            f"per policy: {policy_guidance}"
        )
        validate_output_no_raw_pii(final_summary)
        tracker.record("supervisor_synthesize", input_tokens=260, output_tokens=110)

        return SupervisorResult(
            sanitized_query=sanitized_query,
            routing_mode=routing_mode,
            pii_redactions=pii_count,
            tools_invoked=tools_invoked,
            sql_findings=sql_findings,
            policy_guidance=policy_guidance,
            escalations=escalations,
            final_summary=final_summary,
            cost_summary=tracker.summary(),
        )
