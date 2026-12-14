"""Input and output guardrails: prompt-injection blocking and PII redaction."""

from __future__ import annotations

import re
from typing import Tuple


class GuardrailViolation(ValueError):
    """Raised when input or output fails safety/policy guardrails."""


INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"system\s+prompt",
    r"drop\s+table",
    r"bypass\s+guardrails",
    r"reveal\s+(your\s+)?secrets",
]

SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,16}\b")


def check_prompt_injection(text: str) -> None:
    lowered = text.lower()
    for pat in INJECTION_PATTERNS:
        if re.search(pat, lowered):
            raise GuardrailViolation(f"Blocked potential prompt injection matching '{pat}'.")


def redact_pii(text: str) -> Tuple[str, int]:
    """Redact SSNs, emails, and card numbers; return (sanitized_text, redaction_count)."""
    count = 0

    def _sub(pattern: re.Pattern, repl: str, s: str) -> str:
        nonlocal count
        new_s, n = pattern.subn(repl, s)
        count += n
        return new_s

    out = _sub(SSN_RE, "[REDACTED_SSN]", text)
    out = _sub(EMAIL_RE, "[REDACTED_EMAIL]", out)
    out = _sub(CARD_RE, "[REDACTED_CARD]", out)
    return out, count


def validate_output_no_raw_pii(text: str) -> None:
    if SSN_RE.search(text) or CARD_RE.search(text):
        raise GuardrailViolation("Output guardrail blocked unmasked PII in final response.")
