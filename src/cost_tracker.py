"""Simulated per-run token and USD cost cap enforcement for workflow routing."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List


class BudgetExceededError(RuntimeError):
    """Raised when an agent run exceeds its configured USD or token budget."""


@dataclass
class CostEvent:
    step: str
    input_tokens: int
    output_tokens: int
    cost_usd: float


@dataclass
class CostTracker:
    max_cost_usd: float = 0.05
    max_tokens: int = 12_000
    input_price_per_1k: float = 0.0005
    output_price_per_1k: float = 0.0015
    events: List[CostEvent] = field(default_factory=list)

    @property
    def total_tokens(self) -> int:
        return sum(e.input_tokens + e.output_tokens for e in self.events)

    @property
    def total_cost_usd(self) -> float:
        return round(sum(e.cost_usd for e in self.events), 6)

    def record(self, step: str, input_tokens: int, output_tokens: int) -> CostEvent:
        step_cost = (
            (input_tokens / 1000.0) * self.input_price_per_1k
            + (output_tokens / 1000.0) * self.output_price_per_1k
        )
        projected_tokens = self.total_tokens + input_tokens + output_tokens
        projected_cost = self.total_cost_usd + step_cost

        if projected_tokens > self.max_tokens:
            raise BudgetExceededError(
                f"Token cap exceeded at '{step}': {projected_tokens} > {self.max_tokens}"
            )
        if projected_cost > self.max_cost_usd:
            raise BudgetExceededError(
                f"Cost cap exceeded at '{step}': ${projected_cost:.6f} > ${self.max_cost_usd:.6f}"
            )

        ev = CostEvent(
            step=step,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=round(step_cost, 6),
        )
        self.events.append(ev)
        return ev

    def summary(self) -> dict:
        return {
            "total_tokens": self.total_tokens,
            "total_cost_usd": self.total_cost_usd,
            "max_cost_usd": self.max_cost_usd,
            "max_tokens": self.max_tokens,
            "steps_recorded": len(self.events),
        }
