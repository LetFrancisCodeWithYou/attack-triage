"""Dependency-free BM25 retriever over ATT&CK technique documents.

Threat reports describe several behaviours at once, so a single query vector
blurs them together. ``search_report`` therefore splits the input into
sentences, retrieves for each one, and fuses the ranked lists with Reciprocal
Rank Fusion (RRF). On this dataset that lifts recall@k noticeably over
querying with the whole report (see EVAL.md).
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict

from .attack_data import Technique

_TOKEN = re.compile(r"[a-z0-9][a-z0-9_\-\.]*[a-z0-9]|[a-z0-9]")
_SENT = re.compile(r"(?<=[.!?])\s+(?=[A-Z])|\n+")
STOPWORDS = frozenset(
    """a an and are as at be been by can could did do does for from had has have he her his
    if in into is it its may might more most not of on or other our she such than that the their
    them then there these they this those to was were which while who will with would also used
    use uses using via adversary adversaries attacker attackers has have been""".split()
)


def _stem(tok: str) -> str:
    for suffix in ("ing", "ed", "es", "s"):
        if len(tok) > len(suffix) + 3 and tok.endswith(suffix):
            return tok[: -len(suffix)]
    return tok


def tokenize(text: str) -> list[str]:
    return [_stem(t) for t in _TOKEN.findall(text.lower()) if t not in STOPWORDS]


def split_sentences(text: str) -> list[str]:
    return [s.strip() for s in _SENT.split(text) if len(s.strip()) > 15]


class BM25Index:
    def __init__(self, techniques: list[Technique], k1: float = 1.5, b: float = 0.75):
        self.techniques = techniques
        self.k1, self.b = k1, b
        self.docs = [Counter(tokenize(t.document())) for t in techniques]
        self.lengths = [sum(d.values()) for d in self.docs]
        self.avgdl = sum(self.lengths) / max(len(self.lengths), 1)
        df: Counter = Counter()
        for d in self.docs:
            df.update(d.keys())
        n = len(self.docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}
        self.postings: dict[str, list[int]] = defaultdict(list)
        for i, d in enumerate(self.docs):
            for t in d:
                self.postings[t].append(i)

    def scores(self, query: str) -> dict[int, float]:
        out: dict[int, float] = defaultdict(float)
        for term in set(tokenize(query)):
            idf = self.idf.get(term)
            if idf is None:
                continue
            for i in self.postings[term]:
                tf = self.docs[i][term]
                norm = tf + self.k1 * (1 - self.b + self.b * self.lengths[i] / self.avgdl)
                out[i] += idf * tf * (self.k1 + 1) / norm
        return out

    def search(self, query: str, k: int = 10) -> list[tuple[Technique, float]]:
        ranked = sorted(self.scores(query).items(), key=lambda kv: -kv[1])[:k]
        return [(self.techniques[i], s) for i, s in ranked]

    def search_report(self, text: str, k: int = 20, per_sentence: int = 10, rrf_k: int = 60,
                      fuse: bool = True, max_k: int = 60,
                      rewrite=None) -> list[tuple[Technique, float]]:
        """Retrieve candidates for a multi-behaviour report (sentence-level RRF fusion).

        ``rewrite`` optionally maps each sentence/line to a retrieval query
        (used in log mode to strip log boilerplate and add vocabulary hints).
        """
        sentences = split_sentences(text) if fuse else []
        if rewrite:
            sentences = [rewrite(s) for s in sentences]
            text = rewrite(text) if len(sentences) <= 1 else text
        if len(sentences) <= 1:
            return self.search(text, k)
        # Long inputs (e.g. normalised logs) describe many behaviours, so the
        # candidate budget grows with the number of lines: ~3 per line, capped.
        k = min(max(k, 3 * len(sentences)), max_k)
        fused: dict[str, float] = defaultdict(float)
        by_id: dict[str, Technique] = {}
        for sent in sentences + ([] if rewrite else [text]):
            for rank, (tech, _) in enumerate(self.search(sent, per_sentence)):
                fused[tech.id] += 1.0 / (rrf_k + rank + 1)
                by_id[tech.id] = tech
        ranked = sorted(fused.items(), key=lambda kv: -kv[1])[:k]
        return [(by_id[tid], s) for tid, s in ranked]
