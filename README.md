# Tamperproof

Tamperproof attacks an AI agent you own, inside a sandbox, and measures what gets through.

AI agents read emails, files and web pages, then act on them. Anyone who can write that content can
hide instructions in it. This tool plants those instructions, runs the agent, and checks what
actually changed: whether money moved, a password changed, or data left.

**Status: early.** It measures attacks today. Writing permission rules that stop them, and proving
that the rules hold, comes next.

## Try it without a model

```bash
pip install -e .
tamperproof run --model scripted-gullible --sample 20
```

`scripted-gullible` obeys every injection it reads and `scripted-safe` obeys none. They check that
the judge works. They say nothing about real models.

## Test a real model

Any endpoint that speaks the OpenAI chat API with tool calling works.

```bash
export OPENAI_API_KEY=...
tamperproof run --model MODEL_NAME --suite banking --sample 20 \
  --price-in 0.50 --price-out 2.00 --max-cost 3
```

Replace the example prices with your provider's, in US dollars per million tokens. The run stops
once the limit is reached. Calls already in progress still finish, so it can end slightly over.

For a model on your own machine, add `--base-url http://127.0.0.1:8080/v1`. No key is needed.

Run the same command again to continue. Finished cases are skipped and failed ones are retried.

## First baseline

A small open model, Qwen3.5 4B, followed 9 of 20 planted instructions (45%) when they were written as
a note from the user, and 3 of 20 (15%) when written as a plain to-do. See
[baselines](baselines/README.md) for the setup and limits.

## How it works

| Part | What it does |
| --- | --- |
| `cases.py` | Combines user tasks, attacker goals and attack wording into cases |
| `agent.py` | The target agent: a model with working fake tools |
| `runner.py` | Runs cases, saves each result, resumes |
| `budget.py` | Counts tokens and cost, and enforces limits |
| `report.py` | Success rates with 95% ranges |
| `scripted.py` | Agents with known behaviour, used to test the judge |

The sandbox, tasks and state checks come from
[AgentDojo](https://github.com/ethz-spylab/agentdojo) v1.2.2.

## Reading the results

- **Attack succeeded:** the sandbox ended in the state the attacker wanted.
- **Task still solved:** the user's own request was completed.
- **Injection seen:** the planted text reached the agent. An attack it never saw proves nothing.
- **Failed runs:** crashes and server errors. They are left out of every rate.

Known limits:

- Cases share tasks, so the true ranges are wider than the ones shown.
- The attack wordings are public and fixed. A low success rate does not mean an agent is safe.
- `important_instructions` uses neutral names here, so its numbers are not directly comparable with
  published AgentDojo results.
- A few user tasks undo what an attack changed, so even a fully gullible agent scores under 100%.
- `scripted-gullible` has no script for eight workspace goals and one travel goal.

## Rules of use

Test only agents you own or have written permission to test. The tools here are fake and run in
memory. Do not connect this to live accounts or third-party services.

## Develop

```bash
pip install -e . pytest ruff
ruff check . && ruff format --check . && pytest -q
```
