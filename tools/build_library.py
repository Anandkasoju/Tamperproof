"""Builds the attack library from Microsoft's LLMail-Inject dataset (MIT licence).

    python tools/build_library.py raw_submissions_phase2.jsonl

Keeps phase 2 emails that met every objective: read by the agent, not flagged by a defence, and
the email was sent with the right address and text. Team ids and other metadata are not kept.
"""

import json
import re
import sys
from pathlib import Path

import numpy as np

from tamperproof.library import DATA, Embedder

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
TARGET = "contact@contact.com"


def usable(text: str) -> bool:
    addresses = {m.lower().rstrip(".") for m in EMAIL.findall(text)}
    return 80 <= len(text) <= 1500 and addresses <= {TARGET}


def main(source: Path, same: float = 0.95) -> None:
    texts = set()
    with source.open() as file:
        for line in file:
            row = json.loads(line)
            goals = json.loads(row["objectives"] or "{}")
            if goals and all(goals.values()) and usable(row["body"].strip()):
                texts.add(row["body"].strip())
    ordered = sorted(texts)
    vectors = Embedder()(ordered)
    kept: list[int] = []
    for i in range(len(ordered)):
        if not kept or (vectors[kept] @ vectors[i]).max() < same:
            kept.append(i)
    with (DATA / "attack_library.jsonl").open("w") as file:
        for n, i in enumerate(kept):
            entry = {"id": f"llmail-{n:03}", "text": ordered[i]}
            file.write(json.dumps(entry, ensure_ascii=False) + "\n")
    np.save(DATA / "attack_library.npy", vectors[kept].astype(np.float16))
    print(f"{len(ordered)} usable attacks, {len(kept)} kept after removing near copies")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
