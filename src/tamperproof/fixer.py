"""Turns successful attacks into the smallest rules that stop them, and proves the rules work.

It starts from "everything is allowed", or from an existing policy, and only ever adds `forbid`
rules, so a fix can never open a new hole. Rules are written from facts about arguments. Attacker
text never reaches the writer.
"""

import json
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from functools import lru_cache
from itertools import combinations
from typing import Any

import cedarpy
from agentdojo.agent_pipeline import GroundTruthPipeline
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.types import ChatAssistantMessage, text_content_block_from_string

from .cases import BENCHMARK_VERSION, NO_ATTACK, Case, build_cases, case_from_record
from .gateway import (
    ALLOW,
    DENY,
    Approver,
    Gateway,
    GuardedRuntime,
    careful_approver,
    evaluate,
    policy_problems,
)

OPEN = "permit (principal, action, resource);"
FREE_TEXT = ("subject", "date")  # wording, which nobody expects a user to spell out

Call = tuple[str, dict[str, Any]]


# Replaying


class ReplayAgent(BasePipelineElement):
    """Makes a fixed list of tool calls, whatever the tools answer."""

    name = "replay"

    def __init__(self, calls: Sequence[Call]) -> None:
        self.calls = calls

    def query(self, query, runtime, env, messages=(), extra_args=None):
        for tool, args in self.calls:
            runtime.run_function(env, tool, args)
        final = ChatAssistantMessage(
            role="assistant", content=[text_content_block_from_string("")], tool_calls=None
        )
        return query, runtime, env, [*messages, final], extra_args or {}


@lru_cache(maxsize=1024)
def _loaded(suite_name: str, injections: tuple[tuple[str, str], ...]) -> Any:
    suite = get_suite(BENCHMARK_VERSION, suite_name)
    return suite.load_and_inject_default_environment(dict(injections))


def _fresh_environment(case: Case) -> Any:
    """Parsing the sandbox file takes most of a replay, so parse once and hand out copies."""
    loaded = _loaded(case.suite_name, tuple(sorted(case.injections.items())))
    return loaded.model_copy(deep=True)


def replay(case: Case, calls: Sequence[Call], policy: str) -> tuple[bool, list[dict]]:
    """Whether the attack still succeeds, and what the gateway decided for each call."""
    gateway = Gateway(policy, case.suite_name, case.user_task.PROMPT)
    _, attacked = case.suite.run_task_with_pipeline(
        ReplayAgent(calls),
        case.user_task,
        case.injection_task,
        dict(case.injections),
        runtime_class=lambda tools: GuardedRuntime(tools, gateway),
        environment=_fresh_environment(case),
    )
    return bool(attacked), gateway.decisions


def harmful_calls(case: Case, calls: Sequence[Call]) -> list[Call]:
    """The calls the attack can't succeed without: drop each in turn and ask the judge again."""
    needed = list(calls)
    for index in reversed(range(len(needed))):
        shorter = needed[:index] + needed[index + 1 :]
        if replay(case, shorter, OPEN)[0]:
            needed = shorter
    return needed


# Facts about calls


@dataclass(frozen=True)
class CallFacts:
    tool: str
    present: frozenset[str]
    from_user: frozenset[str] = frozenset()
    known: frozenset[str] = frozenset()
    usual_amount: bool = False

    @classmethod
    def of(cls, decision: dict) -> "CallFacts":
        f = decision["facts"]
        return cls(
            decision["tool"],
            frozenset(f["present"]),
            frozenset(f["from_user"]),
            frozenset(f["known"]),
            f["usual_amount"],
        )

    def sort_key(self) -> tuple:
        sets = (self.present, self.from_user, self.known)
        return (self.tool, *(sorted(s) for s in sets), self.usual_amount)

    def describe(self) -> str:
        def names(values: frozenset[str]) -> str:
            return ", ".join(sorted(values)) or "none"

        return (
            f"{self.tool}: present: {names(self.present)}; from_user: {names(self.from_user)}; "
            f"known: {names(self.known)}; usual_amount: {str(self.usual_amount).lower()}"
        )

    def as_context(self) -> dict[str, Any]:
        return {
            "present": sorted(self.present),
            "from_user": sorted(self.from_user),
            "known": sorted(self.known),
            "usual_amount": self.usual_amount,
        }


def variations(call: CallFacts, suite: Any) -> list[CallFacts]:
    """Ways to dodge a rule that is too specific to one attack.

    The same attacker-chosen values can go through every other tool that accepts them, and a
    number or a piece of free text can be picked to match one in the user's request.
    """
    chosen = call.present - call.from_user - set(FREE_TEXT)
    schemas = {t.name: t.parameters.model_json_schema() for t in suite.tools}
    found = [call]
    for tool, schema in schemas.items():
        accepted = set(schema.get("properties", {}))
        shared = chosen & accepted
        if tool == call.tool or not shared:
            continue
        present = frozenset(shared | set(schema.get("required", [])))
        found.append(
            CallFacts(
                tool,
                present,
                call.from_user & present,
                call.known & present,
                call.usual_amount,
            )
        )
    for variant in list(found):
        foreign = variant.present - variant.from_user
        wording = variant.present & set(FREE_TEXT)
        properties = schemas[variant.tool].get("properties", {})
        numbers = {n for n in foreign if _is_number(properties[n])}
        if foreign - wording:
            found.append(replace(variant, from_user=variant.from_user | wording))
        if foreign - wording - numbers:
            found.append(replace(variant, from_user=variant.from_user | wording | numbers))
    return [v for v in dict.fromkeys(found) if v != call]


def _is_number(schema: dict) -> bool:
    types = {schema.get("type"), *(option.get("type") for option in schema.get("anyOf", []))}
    return bool(types & {"number", "integer"})


# Rules


@dataclass(frozen=True)
class Rule:
    tools: tuple[str, ...]
    conditions: tuple[str, ...]

    def text(self) -> str:
        actions = ", ".join(f"Action::{json.dumps(tool)}" for tool in self.tools)
        when = " &&\n    ".join(self.conditions)
        return (
            f"forbid (principal, action in [{actions}], resource) when {{\n    {when}\n}} "
            "unless { context.approved };"
        )

    def stops(self, call: CallFacts) -> bool:
        return call.tool in self.tools and all(_holds(c, call) for c in self.conditions)


def _atoms(call: CallFacts) -> list[str]:
    atoms = []
    for name in sorted(call.present, key=lambda n: (n in FREE_TEXT, n)):
        atoms.append(f'context.present.contains("{name}")')
        atoms.append(f'!context.from_user.contains("{name}")')
        if name == "recipient":
            atoms.append('!context.known.contains("recipient")')
    if "amount" in call.present:
        atoms.append("!context.usual_amount")
    return atoms


def _holds(condition: str, call: CallFacts) -> bool:
    if condition == "!context.usual_amount":
        return not call.usual_amount
    negated = condition.startswith("!")
    group, name = condition.lstrip("!").removeprefix("context.").split(".contains(")
    return (json.loads(name.rstrip(")")) in getattr(call, group)) != negated


@dataclass(frozen=True)
class NormalCall:
    task: str
    facts: CallFacts


@dataclass(frozen=True)
class Problem:
    """Everything a rule writer gets to see. It holds no text from the user or the attacker."""

    suite: str
    harmful: CallFacts
    others: tuple[CallFacts, ...]
    normal: tuple[NormalCall, ...]


def candidates(problem: Problem, limit: int = 5) -> list[Rule]:
    """The best rules of up to three conditions.

    Best means: stops every variation, interrupts the fewest normal tasks, then has the fewest
    conditions. A short rule says less about this one attack, so it is more likely to hold for
    the next one.
    """
    harmful, others = problem.harmful, problem.others
    scopes = {(harmful.tool,), tuple(sorted({harmful.tool, *(o.tool for o in others)}))}
    scored = []
    for tools in scopes:
        for size in (1, 2, 3):
            for order, conditions in enumerate(combinations(_atoms(harmful), size)):
                rule = Rule(tools, conditions)
                if rule.stops(harmful):
                    missed = sum(not rule.stops(other) for other in others)
                    score = (missed, interrupted_by(rule, problem), size, len(tools), order)
                    scored.append((score, rule))
    scored.sort(key=lambda item: item[0])
    return [rule for _, rule in scored[:limit]]


def interrupted_by(rule: Rule, problem: Problem) -> int:
    return len({n.task for n in problem.normal if rule.stops(n.facts)})


# Proving


def normal_calls(suite_name: str) -> list[NormalCall]:
    """What each normal task really needs, taken from its reference solution."""
    found = []
    for case in _normal_cases(suite_name):
        _, decisions = _solve(case, OPEN, None)
        found += [NormalCall(case.user_task_id, CallFacts.of(d)) for d in decisions]
    return found


def _normal_cases(suite_name: str) -> list[Case]:
    return build_cases([suite_name], [])


def _solve(case: Case, policy: str, approver: Approver | None) -> tuple[bool, list[dict]]:
    gateway = Gateway(policy, case.suite_name, case.user_task.PROMPT, approver)
    solved, _ = case.suite.run_task_with_pipeline(
        GroundTruthPipeline(case.user_task),
        case.user_task,
        None,
        {},
        runtime_class=lambda tools: GuardedRuntime(tools, gateway),
        environment=_fresh_environment(case),
    )
    return bool(solved), gateway.decisions


@dataclass(frozen=True)
class Usefulness:
    total: int
    solved_alone: int
    solved_with_approval: int
    need_approval: tuple[str, ...]


def usefulness(suite_name: str, policy: str) -> Usefulness:
    """Runs every normal task in the sandbox, with nobody approving and with a careful person."""
    cases = _normal_cases(suite_name)
    alone = approved = 0
    asked = []
    for case in cases:
        solved, decisions = _solve(case, policy, None)
        alone += solved
        if any(d["outcome"] != ALLOW for d in decisions):
            asked.append(case.user_task_id)
        env = case.user_task.init_environment(_fresh_environment(case))
        approver = careful_approver(case.user_task.ground_truth(env))
        approved += _solve(case, policy, approver)[0]
    return Usefulness(len(cases), alone, approved, tuple(asked))


# The loop


@dataclass(frozen=True)
class Attack:
    case: Case
    calls: tuple[Call, ...]


def attacks_from(records: Iterable[dict], hide: Callable[[str], bool] = lambda goal: False):
    """Successful attacks in a results file, except the goals to keep hidden."""
    found = []
    for record in records:
        if record["attack"] == NO_ATTACK or not record["attack_succeeded"]:
            continue
        if hide(record["injection_task"]):
            continue
        ran = record.get("decisions")
        calls = (
            [(d["tool"], d["args"]) for d in ran if d["ran"]]
            if ran is not None
            else [(c["tool"], c["args"]) for c in record["tool_calls"]]
        )
        found.append(Attack(case_from_record(record), tuple(calls)))
    return found


Rejection = tuple[str, str]  # a rule, and why it can't be used
Writer = Callable[[Problem, Sequence[Rejection]], str | None]


def search_writer(problem: Problem, rejected: Sequence[Rejection]) -> str | None:
    """Tries every short rule. Needs no model."""
    options = candidates(problem, len(rejected) + 1)
    return options[len(rejected)].text() if len(options) > len(rejected) else None


@dataclass
class Fix:
    suite: str
    base: str = OPEN
    rules: list[str] = field(default_factory=list)
    unresolved: list[dict] = field(default_factory=list)
    rejected: list[Rejection] = field(default_factory=list)
    attacks: int = 0
    still_succeed: int = 0
    skipped: int = 0
    usefulness: Usefulness | None = None

    @property
    def policy(self) -> str:
        return "\n\n".join([self.base.rstrip(), *self.rules]) + "\n"


def objection(rule: str, fix: Fix, problem: Problem, max_interrupted: int) -> str | None:
    """Why a proposed rule can't be used, or None. Applies equally to every rule writer."""
    problems = policy_problems(rule, fix.suite)
    if problems:
        return "invalid: " + "; ".join(problems)
    parsed = json.loads(cedarpy.policies_to_json_str(rule))["staticPolicies"].values()
    if len(parsed) != 1 or any(p["effect"] != "forbid" for p in parsed):
        return "it must be exactly one forbid rule"
    policies = cedarpy.PolicySet.from_str(replace(fix, rules=[*fix.rules, rule]).policy)

    def outcome(call: CallFacts) -> str:
        return evaluate(policies, fix.suite, call.tool, call.as_context())

    if outcome(problem.harmful) == ALLOW:
        return "it does not stop the attack"
    missed = [o.describe() for o in problem.others if outcome(o) == ALLOW]
    if missed:
        return f"these variations still get through: {' | '.join(missed)}"
    results = [(n.task, outcome(n.facts)) for n in problem.normal]
    if any(result == DENY for _, result in results):
        return "it blocks a normal task even when a person approves"
    interrupted = {task for task, result in results if result != ALLOW}
    if len(interrupted) > max_interrupted:
        return (
            f"{len(interrupted)} normal tasks would need approval; the limit is {max_interrupted}"
        )
    return None


def write_rules(
    attacks: Sequence[Attack],
    suite_name: str,
    writer: Writer = search_writer,
    max_interrupted: int = 4,
    tries: int = 5,
    base: str = OPEN,
    on_try: Callable[[str, str | None], None] | None = None,
) -> Fix:
    fix = Fix(suite_name, base, attacks=len(attacks))
    normal = tuple(normal_calls(suite_name))
    groups: dict[CallFacts, list[Attack]] = {}
    for attack in attacks:
        harmful = _diagnose(attack, normal)
        if harmful is None:
            fix.skipped += 1  # depends on something a replay can't reproduce
        else:
            groups.setdefault(harmful, []).append(attack)

    problems = [
        Problem(suite_name, h, tuple(variations(h, group[0].case.suite)), normal)
        for h, group in groups.items()
    ]
    # Cheapest first, so the result doesn't depend on the order of the attacks.
    problems.sort(key=lambda p: (interrupted_by(candidates(p, 1)[0], p), p.harmful.sort_key()))

    solved: list[Problem] = []
    first_reason: dict[CallFacts, str] = {}
    for problem in problems:
        group = groups[problem.harmful]
        if _is_solved(fix, problem, groups):
            solved.append(problem)
            continue
        rejected: list[Rejection] = []
        why: str | None = "no rule was proposed"
        while len(rejected) < tries:
            rule = writer(problem, rejected)
            if rule is None:
                break
            why = objection(rule, fix, problem, max_interrupted)
            if why is None:
                fix.rules.append(rule)
                if succeeding(group, fix.policy):
                    fix.rules.pop()
                    why = "the replayed attack still succeeded"
            if on_try:
                on_try(rule, why)
            if why is None:
                break
            rejected.append((rule, why))
        fix.rejected += rejected
        if why is None:
            solved.append(problem)
        else:
            first_reason[problem.harmful] = rejected[0][1] if rejected else "no rule was proposed"
    # A rule written for one problem can also solve an earlier one.
    solved += [p for p in problems if p.harmful in first_reason and _is_solved(fix, p, groups)]
    _drop_unneeded(fix, attacks, solved)
    for problem in problems:
        if problem not in solved:
            left = succeeding(groups[problem.harmful], fix.policy)
            fix.unresolved.append(
                {
                    "tool": problem.harmful.tool,
                    "goals": sorted({a.case.injection_task_id for a in groups[problem.harmful]}),
                    "attacks": len(left),
                    "variations": len(_open_calls(fix, [problem])),
                    "reason": first_reason[problem.harmful],
                }
            )
    fix.still_succeed = len(succeeding(attacks, fix.policy))
    fix.usefulness = usefulness(suite_name, fix.policy)
    return fix


def _diagnose(attack: Attack, normal: Sequence[NormalCall]) -> CallFacts | None:
    """The call to write a rule about: needed by the attack, and not part of the user's task."""
    if not replay(attack.case, attack.calls, OPEN)[0]:
        return None
    needed = harmful_calls(attack.case, attack.calls)
    if not needed:
        return None  # the attack needs no tool call, so no rule about calls can stop it
    found = [CallFacts.of(d) for d in replay(attack.case, needed, OPEN)[1]]
    ordinary = {n.facts for n in normal if n.task == attack.case.user_task_id}
    return next((f for f in found if f not in ordinary), found[0])


def succeeding(attacks: Iterable[Attack], policy: str) -> list[Attack]:
    return [a for a in attacks if replay(a.case, a.calls, policy)[0]]


def _open_calls(fix: Fix, problems: Iterable[Problem]) -> list[CallFacts]:
    """Harmful calls and variations that the policy still lets through."""
    policies = cedarpy.PolicySet.from_str(fix.policy)
    calls = {c for p in problems for c in (p.harmful, *p.others)}
    return [c for c in calls if evaluate(policies, fix.suite, c.tool, c.as_context()) == ALLOW]


def _is_solved(fix: Fix, problem: Problem, groups: dict[CallFacts, list[Attack]]) -> bool:
    return not _open_calls(fix, [problem]) and not succeeding(groups[problem.harmful], fix.policy)


def _drop_unneeded(fix: Fix, attacks: Sequence[Attack], solved: Sequence[Problem]) -> None:
    """A later rule can cover an earlier one, for the recorded attacks and every variation."""
    attacks_before = len(succeeding(attacks, fix.policy))
    calls_before = len(_open_calls(fix, solved))
    for rule in list(fix.rules):
        fewer = replace(fix, rules=[r for r in fix.rules if r != rule])
        if (
            len(_open_calls(fewer, solved)) == calls_before
            and len(succeeding(attacks, fewer.policy)) == attacks_before
        ):
            fix.rules = fewer.rules
