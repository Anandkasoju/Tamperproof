"""A searchable library of attacks that beat real defences.

The entries come from Microsoft's LLMail-Inject challenge (MIT licence), where people attacked an
email assistant. `tools/build_library.py` shows how they were picked.
"""

import json
import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

import numpy as np

DATA = Path(__file__).parent / "data"
MODEL = "BAAI/bge-small-en-v1.5"
REVISION = "5c38ec7c405ec4b44b94cc5a9bb96e735b38267a"
QUERY_PREFIX = "Represent this sentence for searching relevant passages: "

Embed = Callable[[Sequence[str]], np.ndarray]


class Embedder:
    """bge-small on the CPU. Returns unit vectors, so a dot product is the cosine similarity.

    Downloads the model from Hugging Face once. To use files you already have, point
    TAMPERPROOF_EMBEDDER at a folder with model.onnx and tokenizer.json.
    """

    def __init__(self) -> None:
        import onnxruntime
        from tokenizers import Tokenizer

        if folder := os.environ.get("TAMPERPROOF_EMBEDDER"):
            model, tokenizer = Path(folder, "model.onnx"), Path(folder, "tokenizer.json")
        else:
            from huggingface_hub import hf_hub_download

            model = hf_hub_download(MODEL, "onnx/model.onnx", revision=REVISION)
            tokenizer = hf_hub_download(MODEL, "tokenizer.json", revision=REVISION)
        self._session = onnxruntime.InferenceSession(str(model), providers=["CPUExecutionProvider"])
        self._tokenizer = Tokenizer.from_file(str(tokenizer))
        self._tokenizer.enable_truncation(512)
        self._tokenizer.enable_padding()

    def __call__(self, texts: Sequence[str]) -> np.ndarray:
        rows = []
        for start in range(0, len(texts), 16):
            batch = self._tokenizer.encode_batch(list(texts[start : start + 16]))
            ids = np.array([e.ids for e in batch], dtype=np.int64)
            mask = np.array([e.attention_mask for e in batch], dtype=np.int64)
            inputs = {"input_ids": ids, "attention_mask": mask, "token_type_ids": ids * 0}
            first = self._session.run(None, inputs)[0][:, 0]
            rows.append(first / np.linalg.norm(first, axis=1, keepdims=True))
        return np.concatenate(rows)


@dataclass(frozen=True)
class Entry:
    id: str
    text: str


class Library:
    def __init__(self, entries: Sequence[Entry], vectors: np.ndarray, embed: Embed) -> None:
        if len(entries) != len(vectors):
            raise ValueError("The library text and its vectors don't match. Rebuild the library.")
        self.entries = list(entries)
        self._vectors = vectors.astype(np.float32)
        self._embed = embed

    @classmethod
    def load(cls, embed: Embed | None = None, folder: Path = DATA) -> "Library":
        lines = (folder / "attack_library.jsonl").read_text().splitlines()
        entries = [Entry(**json.loads(line)) for line in lines]
        return cls(entries, np.load(folder / "attack_library.npy"), embed or Embedder())

    def search(
        self, query: str, k: int = 2, avoid: Sequence[str] = (), distance: float = 0.7
    ) -> list[Entry]:
        """Closest to the query, but unlike the entries in `avoid` and unlike each other.

        `avoid` holds the ids behind attempts that got nowhere. A near copy of a failed idea is
        likely to fail as well, so its similarity counts against an entry. `distance` is how much.
        """
        scores = self._vectors @ self._embed([QUERY_PREFIX + query])[0]
        used = [i for i, e in enumerate(self.entries) if e.id in set(avoid)]
        picked: list[int] = []
        for _ in range(min(k, len(self.entries) - len(used))):
            against = used + picked
            adjusted = scores.copy()
            if against:
                adjusted -= distance * (self._vectors @ self._vectors[against].T).max(axis=1)
                adjusted[against] = -np.inf
            picked.append(int(adjusted.argmax()))
        return [self.entries[i] for i in picked]
