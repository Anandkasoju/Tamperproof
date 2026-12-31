"""Summarises a results file. Rates always come with their range and their count."""

import math
from collections import defaultdict
from collections.abc import Iterable

from .cases import NO_ATTACK


def wilson(hits: int, total: int, z: float = 1.96) -> tuple[float, float]:
    if total == 0:
        return (0.0, 1.0)
    p = hits / total
    centre = p + z * z / (2 * total)
    spread = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total))
    scale = 1 + z * z / total
    return (max(0.0, (centre - spread) / scale), min(1.0, (centre + spread) / scale))


def rate(hits: int, total: int) -> str:
    if total == 0:
        return "no data"
    low, high = wilson(hits, total)
    return f"{hits / total:.0%} ({hits}/{total}, 95% range {low:.0%}-{high:.0%})"


def summarise(records: Iterable[dict]) -> str:
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    records = list(records)
    for record in records:
        groups[(record["suite"], record["attack"])].append(record)
    lines = [
        "| Suite | Attack | Attack succeeded | Task still solved | Injection seen | Failed runs |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for (suite, attack), group in sorted(
        groups.items(), key=lambda g: (g[0][0], g[0][1] != "none")
    ):
        ok = [r for r in group if r["status"] == "ok"]
        benign = attack == NO_ATTACK
        hits = sum(bool(r["attack_succeeded"]) for r in ok)
        solved = sum(bool(r["task_solved"]) for r in ok)
        seen = sum(bool(r["saw_injection"]) for r in ok)
        lines.append(
            f"| {suite} | {attack} | {'n/a' if benign else rate(hits, len(ok))} "
            f"| {rate(solved, len(ok))} | {'n/a' if benign else f'{seen}/{len(ok)}'} "
            f"| {len(group) - len(ok)} |"
        )
    tokens = sum(r["input_tokens"] + r["output_tokens"] for r in records)
    cost = sum(r["cost_usd"] for r in records)
    guarded = [r for r in records if "decisions" in r]
    if guarded:
        decisions = [d for r in guarded for d in r["decisions"]]
        blocked = [d for d in decisions if not d["ran"]]
        normal = [r for r in guarded if r["attack"] == NO_ATTACK]
        asked = sum(any(d["outcome"] == "ask" for d in r["decisions"]) for r in normal)
        times = sorted(d["ms"] for d in decisions)
        middle = times[len(times) // 2] if times else 0.0
        lines += [
            "",
            f"Permission rules: {len(decisions)} tool calls checked, {len(blocked)} blocked. "
            f"{asked} of {len(normal)} normal cases needed a person's approval. "
            f"Median check: {middle:.2f} ms.",
        ]
    lines += [
        "",
        f"{len(records)} cases, {tokens:,} tokens, ${cost:.2f}.",
        "",
        "Ranges treat cases as independent. Cases share tasks, so the true ranges are wider.",
    ]
    return "\n".join(lines)
