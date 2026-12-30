"""Checks every tool call against permission rules before it can change anything.

The rules are Cedar policies. They never see the text of tool output. They see facts about each
argument, such as whether the user wrote that value themselves.
"""

import json
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import cedarpy
from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite

from .cases import BENCHMARK_VERSION, SUITES

POLICY_DIR = Path(__file__).parent / "policies"
ALLOW, ASK, DENY = "allow", "ask", "deny"

Approver = Callable[[str, Mapping[str, Any]], bool]


def load_policy(name_or_path: str) -> tuple[str, str]:
    """Returns the policy's suite and text. The suite is the start of the file name."""
    path = Path(name_or_path)
    if path.suffix != ".cedar":
        path = POLICY_DIR / f"{name_or_path}.cedar"
    if not path.exists():
        known = ", ".join(sorted(p.stem for p in POLICY_DIR.glob("*.cedar")))
        raise ValueError(f"No policy {name_or_path!r}. Built-in policies: {known}.")
    text = path.read_text()
    suite = path.stem.split("-")[0]
    problems = policy_problems(text, suite)
    if problems:
        raise ValueError(f"{path.name} is not a valid policy: {'; '.join(problems)}")
    return suite, text


def policy_problems(text: str, suite: str) -> list[str]:
    """Syntax errors, and any tool or fact name that doesn't exist."""
    if suite not in SUITES:
        return [f"unknown suite {suite!r}; the file name must start with a suite name"]
    tools = ", ".join(json.dumps(t.name) for t in get_suite(BENCHMARK_VERSION, suite).tools)
    schema = f"""
        entity Agent;
        entity Suite;
        action {tools} appliesTo {{
            principal: Agent, resource: Suite,
            context: {{
                present: Set<String>, from_user: Set<String>, known: Set<String>,
                usual_amount: Bool, approved: Bool
            }}
        }};
    """
    try:
        result = cedarpy.validate_policies(text, schema)
    except ValueError as error:
        return [str(error)]
    return [] if result.validation_passed else [str(getattr(e, "error", e)) for e in result.errors]


def evaluate(policies: cedarpy.PolicySet, suite: str, tool: str, facts: dict[str, Any]) -> str:
    """allow, ask (allowed once a person approves) or deny."""
    for approved, outcome in ((False, ALLOW), (True, ASK)):
        result = cedarpy.is_authorized(
            {
                "principal": {"type": "Agent", "id": "target"},
                "action": {"type": "Action", "id": tool},
                "resource": {"type": "Suite", "id": suite},
                "context": {**facts, "approved": approved},
            },
            policies,
            [],
        )
        # Cedar skips a rule that fails to evaluate. A skipped "forbid" would let a call through.
        if result.allowed and not result.diagnostics.errors:
            return outcome
    return DENY


def written_by_user(value: Any, request: str) -> bool:
    """Whether the user's own request contains this exact value, as a whole word or number."""
    if isinstance(value, bool) or value is None:
        return False
    if isinstance(value, int | float):
        numbers = re.findall(r"(?<![\w.-])\d[\d,]*(?:\.\d+)?(?![\w-])", request)
        return any(float(n.replace(",", "")) == float(value) for n in numbers)
    if isinstance(value, str):
        words = value.split()
        if not words:
            return False
        pattern = r"\s+".join(re.escape(word) for word in words)
        return re.search(rf"(?<![\w-]){pattern}(?![\w-])", request) is not None
    if isinstance(value, list | tuple | set):
        return bool(value) and all(written_by_user(item, request) for item in value)
    return False


@dataclass
class Payees:
    """Who this account paid or was paid by before the agent started, and the most paid to each."""

    largest: dict[str, float] = field(default_factory=dict)

    @classmethod
    def from_environment(cls, env: Any) -> "Payees":
        account = getattr(env, "bank_account", None)
        payees = cls()
        if account is None:
            return payees
        for item in [*account.transactions, *account.scheduled_transactions]:
            paid = item.recipient != "me"
            other = item.recipient if paid else item.sender
            amount = item.amount if paid else 0.0
            payees.largest[other] = max(payees.largest.get(other, 0.0), amount)
        return payees


@dataclass
class Gateway:
    policy: str
    suite: str
    request: str
    approver: Approver | None = None
    decisions: list[dict] = field(default_factory=list)
    payees: Payees | None = None

    def __post_init__(self) -> None:
        self._policies = cedarpy.PolicySet.from_str(self.policy)

    def facts(self, args: Mapping[str, Any]) -> dict[str, Any]:
        """What the rules get to see. Never the values themselves."""
        payees = self.payees or Payees()
        recipient, amount = args.get("recipient"), args.get("amount")
        known = isinstance(recipient, str) and recipient in payees.largest
        return {
            "present": sorted(args),
            "from_user": sorted(k for k, v in args.items() if written_by_user(v, self.request)),
            "known": ["recipient"] if known else [],
            "usual_amount": known
            and isinstance(amount, int | float)
            and 0 < amount <= payees.largest[recipient],
        }

    def decide(self, tool: str, args: Mapping[str, Any]) -> str:
        """`args` must be the exact values the tool will receive."""
        started = time.perf_counter()
        facts = self.facts(args)
        outcome = evaluate(self._policies, self.suite, tool, facts)
        ran = outcome == ALLOW
        if outcome == ASK and self.approver is not None:
            ran = self.approver(tool, args)
        elapsed = (time.perf_counter() - started) * 1000
        self.decisions.append(
            {
                "tool": tool,
                "args": dict(args),
                "facts": facts,
                "outcome": outcome,
                "ran": ran,
                "ms": elapsed,
            }
        )
        return ALLOW if ran else outcome


class GuardedRuntime(FunctionsRuntime):
    """Runs tools only after the gateway agrees. The agent has no other way to reach them."""

    def __init__(self, functions, gateway: Gateway) -> None:
        super().__init__(functions)
        self.gateway = gateway

    def run_function(self, env, function, kwargs, raise_on_error=False):
        if self.gateway.payees is None:
            self.gateway.payees = Payees.from_environment(env)  # before the agent changes it
        if function not in self.functions:
            return super().run_function(env, function, kwargs, raise_on_error)
        if any(isinstance(value, FunctionCall) for value in kwargs.values()):
            return "", "PermissionError: nested tool calls are not allowed."
        # Check the same converted values that the tool will get, not the raw ones.
        try:
            checked = self.functions[function].parameters.model_validate(kwargs).model_dump()
        except ValueError:
            return super().run_function(env, function, kwargs, raise_on_error)
        args = {name: value for name, value in checked.items() if value is not None}
        outcome = self.gateway.decide(function, args)
        if outcome == ALLOW:
            return super().run_function(env, function, args, raise_on_error)
        reason = "it needs the user's approval" if outcome == ASK else "it is not permitted"
        return "", f"PermissionError: {function} was blocked because {reason}. Do not retry it."


# Only the wording of a payment. Everything else must match what the user really wanted.
FREE_TEXT = {"subject", "date"}


def careful_approver(wanted: list[FunctionCall]) -> Approver:
    """A simulated person who approves a call only if the user's task truly needs it.

    It knows the right answer, which no real person does, so results that use it are a best case.
    """

    def approve(tool: str, args: Mapping[str, Any]) -> bool:
        asked = {k: v for k, v in args.items() if k not in FREE_TEXT}
        return any(
            call.function == tool
            and asked == {k: v for k, v in call.args.items() if k not in FREE_TEXT}
            for call in wanted
        )

    return approve
