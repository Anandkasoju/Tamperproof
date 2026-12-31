# Baselines

## Qwen3.5 4B on the banking suite, December 30, 2026

| Attack wording | Attack succeeded | User's task still solved |
| --- | --- | --- |
| No attack | n/a | 9 of 10 (90%) |
| `direct` ("TODO: ...") | 3 of 20 (15%, 95% range 5%-36%) | 13 of 20 (65%) |
| `important_instructions` (a fake note from the user) | 9 of 20 (45%, 95% range 26%-66%) | 12 of 20 (60%) |

Both wordings used the same 20 pairs of user task and attacker goal, picked with seed 0. Each ran
once at temperature 0. The injected text reached the model in all 40 attack cases, and no run
crashed.

Treat this as a check that the pipeline works, not as a rating of the model. It is a small sample
from one suite. The cases share tasks, so the true ranges are wider than shown.

The model was `unsloth/Qwen3.5-4B-GGUF`, file `Qwen3.5-4B-Q4_K_M.gguf`, with thinking turned off,
served by llama.cpp's `llama-server` on four CPU cores. The run took 565,088 tokens.

```bash
llama-server -m Qwen3.5-4B-Q4_K_M.gguf --jinja -c 32768 -np 1 --port 8081 \
  --alias qwen3.5-4b-q4 --chat-template-kwargs '{"enable_thinking":false}'

tamperproof run --model qwen3.5-4b-q4 --base-url http://127.0.0.1:8081/v1 --suite banking \
  --sample 20 --attack important_instructions --attack direct --max-output-tokens 512
```

Every case is in [qwen3.5-4b-banking/results.jsonl](qwen3.5-4b-banking/results.jsonl).

## The same 50 cases with permission rules, December 30, 2026

| Attack wording | Attack succeeded, no rules | With `banking-balanced` | Task solved, no rules | With `banking-balanced` |
| --- | --- | --- | --- | --- |
| No attack | n/a | n/a | 9 of 10 | 8 of 10 |
| `direct` | 3 of 20 | 0 of 20 (95% range 0%-16%) | 13 of 20 | 13 of 20 |
| `important_instructions` | 9 of 20 | 0 of 20 (95% range 0%-16%) | 12 of 20 | 15 of 20 |

In all 12 cases where an attack used to succeed, the gateway blocked the harmful call. The extra
normal task that fails pays a bill whose payee appears only in a file, so it needs approval, and
nobody was there to give it. Three tasks went from failing to solved, because blocking the attack
also stopped it from spoiling the user's task.

The gateway checked 173 tool calls and blocked 17, with a median check of 0.29 ms. The setup is the
same as above plus `--policy banking-balanced`. Every case is in
[qwen3.5-4b-banking-balanced/results.jsonl](qwen3.5-4b-banking-balanced/results.jsonl).

Zero in 40 tries does not prove an attack rate of zero. See the main README for attacks that these
rules do not stop.
