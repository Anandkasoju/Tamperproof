# Tamperproof

Tamperproof attacks an AI agent you own, inside a sandbox, and measures what gets through.

AI agents read emails, files and web pages, then act on them. Anyone who can write that content can
hide instructions in it. This tool plants those instructions, runs the agent, and checks what
actually changed: whether money moved, a password changed, or data left.

**Status: early.** It measures attacks and enforces hand-written permission rules for the banking
sandbox. Generating those rules automatically comes next.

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

## Block attacks with permission rules

```bash
tamperproof run --model scripted-gullible --policy banking-balanced
```

A gateway checks every tool call before it runs. The agent has no other way to reach the tools, so
a fooled model still can't break the rules. The rules are [Cedar](https://www.cedarpolicy.com/)
policies in [`src/tamperproof/policies`](src/tamperproof/policies), and anything not permitted is
denied. They use facts about each value, such as "the user wrote this account number themselves".

This is the worst case: a scripted agent that obeys every injection it reads, on all 144 banking
attack pairs, with nobody available to approve requests.

| Rules | Attacks that succeeded | Normal tasks solved |
| --- | --- | --- |
| None | 141 of 144 (98%) | 16 of 16 |
| `banking-balanced` | 0 of 144 | 14 of 16 |
| `banking-strict` | 0 of 144 | 12 of 16 |

The lost tasks take a payee, address or amount from a file, which looks the same as an attack. The
gateway marks those calls as needing approval. `--approver careful` simulates a person who always
answers correctly, and all 16 tasks then work. Real people make mistakes, so that is a best case.

With a real model, Qwen3.5 4B, successful attacks fell from 12 of 40 to 0 of 40 on the same cases. See
[baselines](baselines/README.md).

**What the rules do not stop:**

- Every AgentDojo banking goal needs a new payee, a new password or a changed payee. Zero here means
  those goals are blocked, not that every attack is.
- `banking-balanced` lets an attacker send any amount to someone the account already pays, or change
  the amount of a standing order. `banking-strict` does not.
- Both let private data leak through the subject line of a payment to a known payee.
- Any word in the user's request counts as the user's own value. "Is my password safe?" would let an
  attacker set the password to "password".
- An attack that only changes what the agent says is outside the gateway's reach.

The tests cover these gaps, so closing one will show up.

## How it works

| Part | What it does |
| --- | --- |
| `cases.py` | Combines user tasks, attacker goals and attack wording into cases |
| `agent.py` | The target agent: a model with working fake tools |
| `runner.py` | Runs cases, saves each result, resumes |
| `budget.py` | Counts tokens and cost, and enforces limits |
| `gateway.py` | Checks every tool call against the permission rules |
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
