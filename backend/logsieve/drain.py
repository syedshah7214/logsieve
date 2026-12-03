"""Drain: online log template mining (He et al., ICWS 2017).

Logs are tokenised, variable parts (IPs, numbers, UUIDs, hex ids, paths …) are masked,
and each line walks a fixed-depth prefix tree (by token count, then the first tokens)
to a small list of clusters. The most similar cluster above a threshold absorbs the line
and differing token positions become <*> wildcards. Millions of lines collapse into a
few dozen templates, which is what makes the anomaly detection possible.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

MASKS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"), "<TS>"),
    (re.compile(r"^\w{3} +\d{1,2} \d{2}:\d{2}:\d{2}"), "<TS>"),
    (re.compile(r"\[\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}\]"), "<TS>"),
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "<UUID>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"), "<IP>"),
    (re.compile(r"\b0x[0-9a-f]+\b|\b[0-9a-f]{12,}\b", re.I), "<HEX>"),
    (re.compile(r"(?<![\w/])/(?:[\w.-]+/)*[\w.-]+"), "<PATH>"),
    (re.compile(r"\b\d+(?:\.\d+)?(?:(?:ms|s|kb|mb|gb)\b|%|\b)", re.I), "<NUM>"),
]
SPLIT = re.compile(r"[\s,;=]+")
WILD = "<*>"


def mask(line: str) -> list[str]:
    for rx, token in MASKS:
        line = rx.sub(token, line)
    return [t for t in SPLIT.split(line.strip()) if t]


@dataclass
class Cluster:
    id: int
    tokens: list[str]
    size: int = 0
    examples: list[str] = field(default_factory=list)

    @property
    def template(self) -> str:
        return " ".join(self.tokens)

    def similarity(self, tokens: list[str]) -> tuple[float, int]:
        same = params = 0
        for a, b in zip(self.tokens, tokens, strict=True):
            if a == WILD:
                params += 1
            elif a == b:
                same += 1
        return same / len(tokens), params

    def absorb(self, tokens: list[str], raw: str) -> None:
        self.tokens = [a if a == b else WILD for a, b in zip(self.tokens, tokens, strict=True)]
        self.size += 1
        if len(self.examples) < 3:
            self.examples.append(raw[:300])


class Drain:
    def __init__(self, depth: int = 4, sim_threshold: float = 0.5, max_children: int = 100):
        if depth < 3:
            raise ValueError("depth must be >= 3")
        if not 0 < sim_threshold <= 1:
            raise ValueError("sim_threshold must be in (0, 1]")
        self.depth = depth
        self.st = sim_threshold
        self.max_children = max_children
        self.root: dict = {}
        self.clusters: list[Cluster] = []

    def _leaf(self, tokens: list[str]) -> list[Cluster]:
        node = self.root.setdefault(len(tokens), {})
        for tok in tokens[: self.depth - 2]:
            key = WILD if any(c.isdigit() for c in tok) or tok.startswith("<") else tok
            if key not in node and len(node) >= self.max_children:
                key = WILD
            node = node.setdefault(key, {})
        return node.setdefault("__clusters__", [])

    def add(self, raw: str) -> Cluster | None:
        tokens = mask(raw)
        if not tokens:
            return None
        bucket = self._leaf(tokens)
        best, best_key = None, (-1.0, -1)
        for c in bucket:
            sim, params = c.similarity(tokens)
            if (sim, params) > best_key:
                best, best_key = c, (sim, params)
        if best is None or best_key[0] < self.st:
            best = Cluster(id=len(self.clusters) + 1, tokens=list(tokens))
            bucket.append(best)
            self.clusters.append(best)
        best.absorb(tokens, raw)
        return best
