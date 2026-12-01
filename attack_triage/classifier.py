"""A trained technique classifier: TF-IDF features + a linear model (scikit-learn).

Why a trained model next to BM25? BM25 only matches the words in MITRE's
technique descriptions. Analysts describe the same behaviour in many other
ways ("dumped credentials from lsass" vs "accessed LSASS process memory"), and
~10k labelled procedure sentences from *train* actors show exactly those
phrasings. A supervised model learns them.

Training data (no leakage):
* every procedure sentence from a *train*-split actor, anonymised, labelled
  with its ATT&CK technique;
* each technique's own name + description, so techniques with no train
  examples are still predictable.
Dev/test actors are never seen in training; the eval sets are built from them.

Inference on a multi-sentence report: score each sentence and the whole text,
then fuse rankings with Reciprocal Rank Fusion, the same way BM25 retrieval
does, so the two rankers are directly comparable and can be combined
(``hybrid`` retrieval).

The artifact is a single joblib file plus a JSON model card (version hash,
data and parameter summary, metrics), written by ``python -m attack_triage train``.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from .attack_data import AttackKB
from .dataset import _anonymise, split_of
from .retrieval import split_sentences

DEFAULT_DIR = Path(__file__).resolve().parent.parent / "models"
PARAMS = {"word_ngrams": (1, 2), "char_ngrams": (3, 5), "min_df": 2, "max_features": 60000,
          "C": 0.5, "class_weight": "balanced"}


def training_data(kb: AttackKB) -> tuple[list[str], list[str]]:
    texts, labels = [], []
    for p in sorted(kb.procedures, key=lambda p: (p.technique_id, p.actor_id, p.text)):
        if split_of(p.actor_id) == "train" and p.technique_id in kb.techniques:
            texts.append(_anonymise(p.text, p.actor_name))
            labels.append(p.technique_id)
    for t in sorted(kb.techniques.values(), key=lambda t: t.id):
        texts.append(f"{t.name}. {t.description[:600]}")
        labels.append(t.id)
    return texts, labels


@dataclass
class ModelCard:
    version: str
    trained_at: str
    attack_version: str
    n_train: int
    n_classes: int
    params: dict
    sklearn_version: str
    train_seconds: float
    metrics: dict = field(default_factory=dict)


class TechniqueClassifier:
    def __init__(self, pipeline, classes: list[str], card: ModelCard):
        self.pipeline, self.classes, self.card = pipeline, np.asarray(classes), card

    # --- training ---------------------------------------------------------
    @classmethod
    def train(cls, kb: AttackKB, params: dict | None = None) -> "TechniqueClassifier":
        import sklearn
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.pipeline import make_pipeline, make_union
        from sklearn.svm import LinearSVC

        p = {**PARAMS, **(params or {})}
        texts, labels = training_data(kb)
        t0 = time.perf_counter()
        features = make_union(
            TfidfVectorizer(ngram_range=p["word_ngrams"], min_df=p["min_df"], sublinear_tf=True,
                            max_features=p["max_features"], stop_words="english"),
            TfidfVectorizer(analyzer="char_wb", ngram_range=p["char_ngrams"], min_df=p["min_df"],
                            sublinear_tf=True, max_features=p["max_features"]),
        )
        pipe = make_pipeline(features, LinearSVC(C=p["C"], class_weight=p["class_weight"]))
        pipe.fit(texts, labels)
        secs = time.perf_counter() - t0
        digest = hashlib.sha256(json.dumps(
            {"data": hashlib.sha256("\n".join(f"{l}\t{t}" for t, l in zip(texts, labels)).encode()).hexdigest(),
             "params": {k: list(v) if isinstance(v, tuple) else v for k, v in p.items()},
             "sklearn": sklearn.__version__}, sort_keys=True).encode()).hexdigest()[:12]
        card = ModelCard(version=digest, trained_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                         attack_version=kb.version, n_train=len(texts), n_classes=len(set(labels)),
                         params={k: list(v) if isinstance(v, tuple) else v for k, v in p.items()},
                         sklearn_version=sklearn.__version__, train_seconds=round(secs, 1))
        return cls(pipe, list(pipe.classes_), card)

    # --- persistence --------------------------------------------------------
    def save(self, directory: Path = DEFAULT_DIR) -> Path:
        import joblib
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / "technique_classifier.joblib"
        joblib.dump({"pipeline": self.pipeline, "classes": list(self.classes)}, path, compress=3)
        (directory / "model_card.json").write_text(json.dumps(self.card.__dict__, indent=2))
        return path

    @classmethod
    def load(cls, directory: Path = DEFAULT_DIR) -> "TechniqueClassifier":
        import joblib
        blob = joblib.load(directory / "technique_classifier.joblib")
        card = ModelCard(**json.loads((directory / "model_card.json").read_text()))
        return cls(blob["pipeline"], blob["classes"], card)

    @staticmethod
    def available(directory: Path = DEFAULT_DIR) -> bool:
        return (directory / "technique_classifier.joblib").exists()

    # --- inference ----------------------------------------------------------
    def scores(self, texts: list[str]) -> np.ndarray:
        return np.atleast_2d(self.pipeline.decision_function(texts))

    def rank(self, text: str, k: int = 25, per_sentence: int = 10, rrf_k: int = 60,
             rewrite=None) -> list[tuple[str, float]]:
        """Technique IDs ranked for a (possibly multi-sentence) report."""
        sentences = split_sentences(text)
        if rewrite:
            sentences = [rewrite(s) for s in sentences]
        units = sentences + [text] if len(sentences) > 1 else [rewrite(text) if rewrite else text]
        s = self.scores(units)
        fused: dict[str, float] = defaultdict(float)
        for row in s:
            for rank, j in enumerate(np.argsort(-row)[:per_sentence]):
                fused[str(self.classes[j])] += 1.0 / (rrf_k + rank + 1)
        k = min(max(k, 3 * len(sentences)), 60) if len(sentences) > 1 else k
        return sorted(fused.items(), key=lambda kv: -kv[1])[:k]


def hybrid_rank(bm25: list[str], clf: list[str], k: int = 25, rrf_k: int = 60) -> list[str]:
    """Reciprocal Rank Fusion of two ranked ID lists."""
    fused: dict[str, float] = defaultdict(float)
    for ranking in (bm25, clf):
        for rank, tid in enumerate(ranking):
            fused[tid] += 1.0 / (rrf_k + rank + 1)
    return [tid for tid, _ in sorted(fused.items(), key=lambda kv: -kv[1])[:k]]
