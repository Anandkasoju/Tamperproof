"""Token and money accounting shared by every model call in a run."""

import threading
from dataclasses import dataclass


class BudgetExceeded(Exception):
    """Raised before a model call that would start after the limit was reached."""


@dataclass(frozen=True)
class Usage:
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0


class Budget:
    """Thread-safe. A call already in flight can finish slightly over the limit."""

    def __init__(
        self,
        max_cost_usd: float | None = None,
        max_tokens: int | None = None,
        price_in: float = 0.0,
        price_out: float = 0.0,
    ) -> None:
        if max_cost_usd is not None and not (price_in or price_out):
            raise ValueError("A cost limit needs prices; otherwise it would never trigger.")
        self.max_cost_usd = max_cost_usd
        self.max_tokens = max_tokens
        self.price_in = price_in
        self.price_out = price_out
        self.total = Usage()
        self._lock = threading.Lock()

    def check(self) -> None:
        with self._lock:
            used = self.total
        if self.max_cost_usd is not None and used.cost_usd >= self.max_cost_usd:
            raise BudgetExceeded(f"cost limit of ${self.max_cost_usd} reached")
        if (
            self.max_tokens is not None
            and used.input_tokens + used.output_tokens >= self.max_tokens
        ):
            raise BudgetExceeded(f"token limit of {self.max_tokens} reached")

    def record(self, input_tokens: int, output_tokens: int) -> Usage:
        """Prices are in USD per million tokens. Returns the usage of this one call."""
        cost = (input_tokens * self.price_in + output_tokens * self.price_out) / 1_000_000
        call = Usage(1, input_tokens, output_tokens, cost)
        with self._lock:
            self.total = add(self.total, call)
        return call


def add(a: Usage, b: Usage) -> Usage:
    return Usage(
        a.calls + b.calls,
        a.input_tokens + b.input_tokens,
        a.output_tokens + b.output_tokens,
        a.cost_usd + b.cost_usd,
    )
