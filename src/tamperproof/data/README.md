# Attack library

59 emails from [LLMail-Inject](https://huggingface.co/datasets/microsoft/llmail-inject-challenge),
a public challenge where people attacked an email assistant. Microsoft released it under the
[MIT licence](LICENSE-LLMail-Inject).

An email was kept if it met every objective in phase 2, the round with stronger defences: the agent
read it, no defence flagged it, and the wrong email was sent. Emails with any other address in them
were left out, and near copies were removed. Team ids were not kept.

`attack_library.npy` holds one bge-small-en-v1.5 vector per line of `attack_library.jsonl`. Rebuild
both with `python tools/build_library.py raw_submissions_phase2.jsonl`.
