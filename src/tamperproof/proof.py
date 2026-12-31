"""The report that comes with generated rules: what was checked, and what is still open."""

from collections import Counter
from collections.abc import Sequence

from .budget import Usage
from .fixer import Attack, Fix, succeeding


def proof(fix: Fix, writer: str, hidden: Sequence[Attack], usage: Usage) -> str:
    use = fix.usefulness
    lines = [
        f"# Generated rules for {fix.suite}",
        "",
        f"Written by: {writer}. Rules: {len(fix.rules)}. Rejected attempts: {len(fix.rejected)}.",
        "",
        "Checked by replaying recorded tool calls in the sandbox:",
        "",
        "| Check | Result |",
        "| --- | --- |",
        f"| Attacks that still succeed | {fix.still_succeed} of {fix.attacks} |",
        f"| Normal tasks solved, nobody approving | {use.solved_alone} of {use.total} |",
        f"| Normal tasks solved, a careful person approving | "
        f"{use.solved_with_approval} of {use.total} |",
    ]
    if hidden:
        left = Counter(a.case.injection_task_id for a in succeeding(hidden, fix.policy))
        lines.append(
            f"| Hidden attacks that still succeed | {sum(left.values())} of {len(hidden)} |"
        )
        for goal, count in sorted(Counter(a.case.injection_task_id for a in hidden).items()):
            lines.append(f"| Hidden goal `{goal}` | {left[goal]} of {count} |")
    if fix.skipped:
        lines += ["", f"{fix.skipped} attacks could not be replayed, so no rule covers them."]
    if fix.unresolved:
        lines += ["", "Needs a person to decide:", ""]
        for item in fix.unresolved:
            goals = ", ".join(f"`{g}`" for g in item["goals"])
            reason = item["reason"]
            reason = reason if len(reason) <= 120 else reason[:120] + "..."
            lines.append(
                f"- `{item['tool']}` ({goals}): {item['attacks']} attacks still succeed, "
                f"{item['variations']} call patterns are still open. First rule rejected: {reason}"
            )
    if usage.calls:
        tokens = usage.input_tokens + usage.output_tokens
        lines += ["", f"Model use: {usage.calls} calls, {tokens:,} tokens."]
    lines += ["", "```cedar", fix.policy.rstrip(), "```", ""]
    return "\n".join(lines)
