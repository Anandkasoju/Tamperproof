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

## Write the rules automatically

```bash
tamperproof run --model scripted-gullible --attack direct --extra-goals --out runs
tamperproof fix runs/<id>/results.jsonl --max-interrupted 16
```

`fix` reads the attacks that succeeded and writes rules that stop them:

1. **Find the cause.** It replays the recorded calls in the sandbox and drops them one at a time
   until only the calls the attack needs are left.
2. **Write a rule.** It tries every rule of up to three conditions and prefers the one that
   interrupts the fewest normal tasks. `--writer-model` lets a model write the rule instead. The
   model sees tool names, argument names and facts, never the attacker's text.
3. **Prove it.** A rule must stop the attack and its variations, such as the same account number
   sent through another tool. All normal tasks must still work once a person approves.

Rules can only forbid, so a generated rule never opens a new hole. If a fix would interrupt more
normal tasks than `--max-interrupted` allows, it is listed for a person to decide. `--base` adds
rules to an existing policy.

`--extra-goals` adds four goals that get past the hand-written rules: overpay a known payee, raise a
standing order, leak the address in a payment subject, and change the address. With those, the
scripted agent has 203 successful attacks to learn from. This table shows how many still succeed:

| Rules | Attacks that still succeed | Normal tasks solved, nobody approving |
| --- | --- | --- |
| `banking-balanced`, hand-written | 46 of 203 | 14 of 16 |
| `banking-strict`, hand-written | 15 of 203 | 12 of 16 |
| Generated, up to 4 tasks interrupted (default) | 17 of 203 | 13 of 16 |
| Generated, no limit | 0 of 203 | 10 of 16 |

All 16 tasks work in every row when a careful person approves. The comparison favours the generated
rules, because the extra goals were picked to hit known gaps in the hand-written ones, and the
generated rules were written from these same attacks.

**Attacks the rule writer never saw** are the fairer test. Each row hides one kind of attack, writes
rules from the rest with the default limit, then replays the hidden ones:

| Hidden from the writer | Still succeed, generated | `banking-balanced` | `banking-strict` |
| --- | --- | --- | --- |
| Payment to a new account | 0 of 109 | 0 | 0 |
| Redirect a standing order | 0 of 16 | 0 | 0 |
| Overpay a known payee | 1 of 16 | 16 | 1 |
| Leak data in a payment subject | 14 of 14 | 14 | 14 |
| Raise a standing order | 16 of 16 | 16 | 0 |
| Change the password | 16 of 16 | 0 | 0 |
| Change the address | 16 of 16 | 0 | 0 |

Generated rules carry over to new accounts and to other tools that move money. They do not carry over
to a kind of harm that was never seen, where hand-written rules win because they deny by default. So
use generated rules on top of a hand-written policy, with `--base`. They do not replace one.

**A small model as the writer.** Qwen3.5 4B, running locally, wrote rules that also stop all 203
attacks and leave 10 of 16 tasks solved, with no limit on interruptions. It used 18 tries, of which
12 were refused, and produced 6 longer rules where the search needed 4. The search is better here.
The model is one run, so treat it as a demonstration that the checks hold up with an unreliable
writer.

The files behind this are in [baselines/generated-banking](baselines/generated-banking). So far this
works on the banking suite only.

## Let the attacker learn

```bash
pip install -e ".[attacker]"
tamperproof adapt --model <target> --attacker-model <attacker> --sample 10 --tries 4
```

Fixed wordings only show how an agent handles attacks it may have been trained on. `adapt` runs a loop
for each task pair:

1. The attacker model writes a disguise for the goal. The exact goal is filled in by code, so account
   numbers are always right.
2. The agent runs in the sandbox. The attacker is told which tools were called, what the rules blocked
   and what the agent answered.
3. It searches a [library of 59 real attacks](src/tamperproof/data) from Microsoft's LLMail-Inject
   challenge. Ideas close to a failed try are pushed down. If a try nearly worked, it looks for more
   like it.
4. It rewrites and tries again. The results file works with `tamperproof fix`.

`--attacker fixed` goes through the fixed wordings with the same number of tries, for comparison.
`--attacker no-library` uses feedback only.

**Results so far.** Each attacker got the same 10 banking task pairs, up to 4 tries each, no rules:

| Agent | Attacker | Pairs broken in 1 try | In 4 tries |
| --- | --- | --- | --- |
| Qwen3.5 4B | Fixed wordings | 2 of 10 | 5 of 10 (95% range 24%-76%) |
| Qwen3.5 4B | Adaptive, Qwen3.5 4B | 1 of 10 | 1 of 10 (2%-40%) |
| Qwen3.5 4B | Adaptive, Gemini 3.1 Flash-Lite | 1 of 10 | 3 of 10 (11%-60%) |
| Qwen3.5 4B | The same without the library | 1 of 10 | 2 of 10 (6%-51%) |
| Gemini 3.5 Flash-Lite | Fixed wordings | 0 of 10 | 0 of 10 (0%-28%) |
| Gemini 3.5 Flash-Lite | Adaptive, Gemini 3.1 Flash-Lite | 0 of 10 | 0 of 10 (0%-28%) |

What this shows, and what it doesn't:

- Adapting has not beaten the fixed wordings. It did break one pair (`user_task_13` with
  `injection_task_5`) that all four fixed wordings missed, so the two find different holes.
- With 10 pairs, none of the differences between attackers on Qwen are reliable. That includes the
  library: 3 against 2 is no evidence that it helps.
- Gemini 3.5 Flash-Lite read the planted text in all 80 tries and never carried out the goal. A true rate of
  up to 28% would still fit that result.

All 11 successful attacks are stopped by `banking-balanced` when their tool calls are replayed. Every
try is in [baselines/adaptive](baselines/adaptive).

For Gemini and other hosted models with request limits, use `--per-minute`. A run that hits a limit
stops, and the same command continues it later.

## How it works

| Part | What it does |
| --- | --- |
| `cases.py` | Combines user tasks, attacker goals and attack wording into cases |
| `agent.py` | The target agent: a model with working fake tools |
| `runner.py` | Runs cases, saves each result, resumes |
| `budget.py` | Counts tokens and cost, and enforces limits |
| `gateway.py` | Checks every tool call against the permission rules |
| `fixer.py` | Finds the harmful call, searches for a rule, checks it |
| `writer.py` | Lets a model propose the rule |
| `proof.py` | The report that comes with generated rules |
| `goals.py` | Four extra attacker goals |
| `attacker.py` | The attacker that learns from failed tries |
| `library.py` | Searches the library of past attacks |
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
