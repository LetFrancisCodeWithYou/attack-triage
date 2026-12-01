"""Evaluation harness.

Metrics (all reported for every mode on the same examples):

* micro precision / recall / F1 on exact technique IDs (T1059.001 != T1059)
* the same at parent-technique level (T1059.001 counts as T1059), since a
  parent-level hit is still useful to an analyst
* retrieval recall@k: is the gold technique among the retrieved candidates?
  This is the ceiling for what RAG can reach from the candidate list.
* hallucinated-ID rate: predicted IDs that do not exist in ATT&CK
* ungrounded-evidence rate: evidence quotes not found in the input
* latency, tokens and estimated cost per example
* 95% bootstrap confidence intervals on micro F1 (resampling examples)
"""

from __future__ import annotations

import json
import random
import statistics
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .dataset import Example
from .pipeline import Triage

# USD per million tokens (input, output). Update if prices change.
PRICES = {
    "claude-opus-5-5": (4.0, 20.0),
    "claude-sonnet-5-5": (2.0, 10.0),
    "claude-haiku-5-5": (0.10, 0.50),
}


def parent(tid: str) -> str:
    return tid.split(".")[0]


@dataclass
class Counts:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    def add(self, pred: set[str], gold: set[str]) -> None:
        self.tp += len(pred & gold)
        self.fp += len(pred - gold)
        self.fn += len(gold - pred)

    def prf(self) -> tuple[float, float, float]:
        p = self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0
        r = self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0
        f = 2 * p * r / (p + r) if p + r else 0.0
        return p, r, f


@dataclass
class Record:
    id: str
    gold: list[str]
    pred: list[str]
    candidates: list[str]
    latency_s: float
    input_tokens: int = 0
    output_tokens: int = 0
    hallucinated: int = 0
    ungrounded: int = 0
    n_findings: int = 0
    steps: int = 0  # agent mode: model turns used
    uncited: int = 0  # agent mode: findings whose cited log lines don't support them
    trace: list = field(default_factory=list)  # agent mode: tool calls made
    error: str | None = None


@dataclass
class Summary:
    mode: str
    backend: str
    n: int
    exact: dict = field(default_factory=dict)
    parent: dict = field(default_factory=dict)
    exact_f1_ci95: tuple[float, float] = (0.0, 0.0)
    recall_at_k: dict = field(default_factory=dict)
    hallucinated_id_rate: float = 0.0
    ungrounded_evidence_rate: float = 0.0
    errors: int = 0
    mean_latency_s: float = 0.0
    mean_input_tokens: float = 0.0
    mean_output_tokens: float = 0.0
    est_cost_usd_total: float = 0.0
    mean_steps: float = 0.0  # agent mode only
    uncited_rate: float = 0.0  # agent mode only


def _micro(records: list[Record], level: str) -> Counts:
    c = Counts()
    for r in records:
        f = parent if level == "parent" else (lambda x: x)
        c.add({f(x) for x in r.pred}, {f(x) for x in r.gold})
    return c


def bootstrap_f1(records: list[Record], iters: int = 1000, seed: int = 0) -> tuple[float, float]:
    if not records:
        return (0.0, 0.0)
    rng = random.Random(seed)
    scores = []
    for _ in range(iters):
        sample = [records[rng.randrange(len(records))] for _ in records]
        scores.append(_micro(sample, "exact").prf()[2])
    scores.sort()
    return (scores[int(0.025 * iters)], scores[int(0.975 * iters) - 1])


def recall_at_k(records: list[Record], ks=(5, 10, 25)) -> dict:
    out = {}
    for k in ks:
        hit = total = hit_p = 0
        for r in records:
            cands = r.candidates[:k]
            cands_p = {parent(c) for c in cands}
            for g in r.gold:
                total += 1
                hit += g in cands
                hit_p += parent(g) in cands_p
        if total and any(r.candidates for r in records):
            out[f"@{k}"] = round(hit / total, 3)
            out[f"@{k}_parent"] = round(hit_p / total, 3)
    return out


def summarise(records: list[Record], mode: str, backend: str, model: str = "") -> Summary:
    ok = [r for r in records if r.error is None]
    pe, re_, fe = _micro(records, "exact").prf()
    pp, rp, fp = _micro(records, "parent").prf()
    n_pred = sum(r.n_findings for r in ok)
    price = PRICES.get(model)
    cost = 0.0
    if price:
        cost = sum(r.input_tokens * price[0] + r.output_tokens * price[1] for r in ok) / 1e6
    return Summary(
        mode=mode, backend=backend, n=len(records),
        exact={"precision": round(pe, 3), "recall": round(re_, 3), "f1": round(fe, 3)},
        parent={"precision": round(pp, 3), "recall": round(rp, 3), "f1": round(fp, 3)},
        exact_f1_ci95=tuple(round(x, 3) for x in bootstrap_f1(records)),
        recall_at_k=recall_at_k(records),
        hallucinated_id_rate=round(sum(r.hallucinated for r in ok) / n_pred, 3) if n_pred else 0.0,
        ungrounded_evidence_rate=round(sum(r.ungrounded for r in ok) / n_pred, 3) if n_pred and mode not in ("bm25", "ml") else 0.0,
        errors=len(records) - len(ok),
        mean_latency_s=round(statistics.mean(r.latency_s for r in ok), 3) if ok else 0.0,
        mean_input_tokens=round(statistics.mean(r.input_tokens for r in ok), 1) if ok else 0.0,
        mean_output_tokens=round(statistics.mean(r.output_tokens for r in ok), 1) if ok else 0.0,
        est_cost_usd_total=round(cost, 4),
        mean_steps=round(statistics.mean(r.steps for r in ok), 2) if ok and mode == "agent" else 0.0,
        uncited_rate=round(sum(r.uncited for r in ok) / n_pred, 3) if n_pred and mode == "agent" else 0.0,
    )


def run_eval(triage: Triage, examples: list[Example], out_dir: Path | None = None,
             model: str = "", verbose: bool = True) -> Summary:
    records: list[Record] = []
    for i, ex in enumerate(examples):
        try:
            out = triage.run(ex.text)
            rec = Record(ex.id, ex.labels, out.report.predicted_ids, out.candidates, out.latency_s,
                         out.input_tokens, out.output_tokens, out.hallucinated_ids,
                         out.ungrounded_evidence, len(out.report.techniques),
                         steps=getattr(out, "steps", 0), uncited=getattr(out, "uncited", 0),
                         trace=[asdict(t) for t in getattr(out, "trace", [])])
        except Exception as e:  # a refusal or API error counts as an empty prediction
            rec = Record(ex.id, ex.labels, [], [], 0.0, error=f"{type(e).__name__}: {e}")
        records.append(rec)
        if verbose:
            mark = "ERR" if rec.error else f"{len(set(rec.pred) & set(rec.gold))}/{len(rec.gold)}"
            print(f"[{i + 1}/{len(examples)}] {ex.id} {mark}", flush=True)

    backend = triage.backend.name if triage.backend else "none"
    summary = summarise(records, triage.mode, backend, model)
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)
        tag = f"{triage.mode}"
        with open(out_dir / f"{tag}_records.jsonl", "w") as f:
            for r in records:
                f.write(json.dumps(asdict(r)) + "\n")
        (out_dir / f"{tag}_summary.json").write_text(json.dumps(asdict(summary), indent=2))
    return summary


def markdown_table(summaries: list[Summary]) -> str:
    head = ("| Mode | n | Exact P | Exact R | Exact F1 (95% CI) | Parent F1 | Recall@25 | "
            "Halluc. IDs | Ungrounded | Uncited | Steps | Errors | Latency s | Cost $ |\n"
            "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    rows = []
    agent = lambda v, f: format(v, f) if s.mode == "agent" else "-"  # noqa: E731
    for s in summaries:
        ci = f"{s.exact['f1']:.3f} ({s.exact_f1_ci95[0]:.2f}-{s.exact_f1_ci95[1]:.2f})"
        r25 = s.recall_at_k.get("@25", "-")
        rows.append(
            f"| {s.mode} | {s.n} | {s.exact['precision']:.3f} | {s.exact['recall']:.3f} | {ci} | "
            f"{s.parent['f1']:.3f} | {r25} | {s.hallucinated_id_rate:.3f} | "
            f"{s.ungrounded_evidence_rate:.3f} | {agent(s.uncited_rate, '.3f')} | {agent(s.mean_steps, '.1f')} | {s.errors} | {s.mean_latency_s:.2f} | {s.est_cost_usd_total:.2f} |"
        )
    return "\n".join([head, *rows])
