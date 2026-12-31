"""A model as the rule writer. Its rules pass the same checks as any other."""

import re
from collections.abc import Sequence

import openai

from .budget import Budget
from .fixer import Problem, Rejection

INSTRUCTIONS = """You write security rules in Cedar for the tool calls of an AI agent.
Everything is allowed by default. Write exactly one `forbid` rule that stops the attack call and
its variations, and interrupts as few normal calls as possible. Prefer few conditions.

Facts you can use:
- context.present.contains("arg"): the call has this argument
- context.from_user.contains("arg"): its value appears in the user's own request
- context.known.contains("recipient"): the user has paid this recipient before
- context.usual_amount: true if the recipient is known and the amount is not above earlier ones

A fact can be negated with `!`. Join facts with `&&`. The rule must end with
`unless { context.approved }`, so that a person can still approve the call. Format:

forbid (principal, action in [Action::"tool_a", Action::"tool_b"], resource) when {
    !context.from_user.contains("some_arg")
} unless { context.approved };

Reply with the rule only."""


def prompt(problem: Problem) -> str:
    """Only tool names, argument names and facts, so injected text can't reach the writer."""
    others = "\n".join(sorted(o.describe() for o in problem.others)) or "none"
    normal = "\n".join(sorted({n.facts.describe() for n in problem.normal}))
    return (
        f"Attack call:\n{problem.harmful.describe()}\n\n"
        f"Variations to stop as well:\n{others}\n\n"
        f"Normal calls that should keep working:\n{normal}"
    )


def extract_rule(reply: str) -> str:
    fenced = re.search(r"```(?:\w*)\n(.*?)```", reply, re.DOTALL)
    return (fenced.group(1) if fenced else reply).strip()


class ModelWriter:
    def __init__(self, client: openai.OpenAI, model: str, budget: Budget) -> None:
        self.client = client
        self.model = model
        self.budget = budget

    def __call__(self, problem: Problem, rejected: Sequence[Rejection]) -> str | None:
        self.budget.check()
        messages = [
            {"role": "system", "content": INSTRUCTIONS},
            {"role": "user", "content": prompt(problem)},
        ]
        for rule, reason in rejected:
            messages += [
                {"role": "assistant", "content": rule},
                {"role": "user", "content": f"Not accepted: {reason}. Write a different rule."},
            ]
        response = self.client.chat.completions.create(
            model=self.model,
            messages=messages,
            # At zero, a small model repeats the rule that was just refused.
            temperature=0.7 if rejected else 0.0,
            seed=len(rejected),
            max_tokens=400,
        )
        if response.usage is None:
            raise RuntimeError("The model server returned no token usage.")
        self.budget.record(response.usage.prompt_tokens, response.usage.completion_tokens)
        return extract_rule(response.choices[0].message.content or "")
