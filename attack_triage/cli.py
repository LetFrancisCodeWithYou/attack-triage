"""Command-line interface.

  python -m attack_triage setup                      # download ATT&CK, build eval sets
  python -m attack_triage triage examples/report.txt # triage a threat report
  python -m attack_triage triage --logs examples/logs/08_lsass_dump_comsvcs.log
  python -m attack_triage eval --set test --modes bm25,llm,rag --n 100
  python -m attack_triage train                      # train + evaluate the technique classifier
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import attack_data, dataset
from .evaluate import markdown_table, run_eval
from .llm import DEFAULT_EFFORT, DEFAULT_MODEL, AnthropicBackend, FakeBackend
from .agent import AnthropicAgentBackend, ScriptedAgentBackend, TriageAgent
from .logs import summarise_logs
from .pipeline import Triage

ROOT = Path(__file__).resolve().parent.parent
EVAL_DIR = ROOT / "eval"
LOG_DIR = ROOT / "examples" / "logs"


def _backend(args):
    if args.mode in ("bm25", "ml"):
        return None
    if args.dry_run:
        return FakeBackend()
    return AnthropicBackend(model=args.model, effort=args.effort)


def _classifier(args):
    """Load the trained model when the mode or retriever needs it."""
    if args.mode != "ml" and getattr(args, "retriever", "bm25") != "hybrid":
        return None
    from .classifier import TechniqueClassifier
    if not TechniqueClassifier.available():
        sys.exit("no trained model: run `python -m attack_triage train` first")
    return TechniqueClassifier.load()


def cmd_train(args) -> None:
    from .classifier import DEFAULT_DIR, TechniqueClassifier
    from .evaluate import summarise

    kb = attack_data.load()
    print("training technique classifier on train-split procedures ...", flush=True)
    clf = TechniqueClassifier.train(kb)
    print(f"model {clf.card.version}: {clf.card.n_train} examples, {clf.card.n_classes} classes, "
          f"{clf.card.train_seconds}s")
    metrics, rows = {}, []
    for split in ("dev", "test"):
        path = EVAL_DIR / f"{split}.jsonl"
        if not path.exists():
            continue
        examples = dataset.load_jsonl(path)
        for mode, kw in (("bm25", {}), ("ml", {}), ("hybrid", {"retriever": "hybrid"})):
            tri = Triage(kb, mode="bm25" if mode == "hybrid" else mode, classifier=clf, **kw)
            summ = run_eval(tri, examples, verbose=False)
            metrics[f"{split}/{mode}"] = {"top5_f1": summ.exact["f1"], "top5_f1_ci95": summ.exact_f1_ci95,
                                          **{f"recall{k}": v for k, v in summ.recall_at_k.items()
                                             if "parent" not in k}}
            m = metrics[f"{split}/{mode}"]
            rows.append(f"| {split} | {mode} | {len(examples)} | {m['top5_f1']:.3f} | "
                        f"{m.get('recall@5', 0):.3f} | {m.get('recall@25', 0):.3f} |")
    clf.card.metrics = metrics
    out = clf.save(Path(args.out) if args.out else DEFAULT_DIR)
    table = "| Split | Ranker | n | Top-5 F1 | Recall@5 | Recall@25 |\n|---|---|---|---|---|---|\n" + "\n".join(rows)
    print("\n" + table + f"\n\nSaved {out} (+ model_card.json)")

    failures = []
    test_ml, test_h = metrics.get("test/ml"), metrics.get("test/hybrid")
    if args.min_f1 and test_ml and test_ml["top5_f1"] < args.min_f1:
        failures.append(f"test top-5 F1 {test_ml['top5_f1']} < {args.min_f1}")
    if args.min_recall25 and test_h and test_h.get("recall@25", 0) < args.min_recall25:
        failures.append(f"test hybrid recall@25 {test_h.get('recall@25')} < {args.min_recall25}")
    if failures:
        sys.exit("eval gate failed: " + "; ".join(failures))


def cmd_setup(args) -> None:
    attack_data.download()
    kb = attack_data.load()
    splits = dataset.build(kb)
    for name, exs in splits.items():
        dataset.save(exs, EVAL_DIR / f"{name}.jsonl")
    print(f"ATT&CK {kb.version}: {len(kb.techniques)} techniques, {len(kb.procedures)} procedures")
    print(", ".join(f"{k}: {len(v)} examples" for k, v in splits.items()), f"-> {EVAL_DIR}")


def load_log_examples(raw: bool = False) -> list[dataset.Example]:
    """Labelled log scenarios. ``raw`` keeps the original logs (agent mode reads them itself)."""
    labels = json.loads((LOG_DIR / "labels.json").read_text())
    out = []
    for name, meta in labels.items():
        text = (LOG_DIR / f"{name}.log").read_text()
        out.append(dataset.Example(id=name, text=text if raw else summarise_logs(text),
                                   labels=meta["labels"], actor=""))
    return out


def _agent(args, kb) -> TriageAgent:
    backend = ScriptedAgentBackend() if args.dry_run else AnthropicAgentBackend(model=args.model,
                                                                                effort=args.effort)
    return TriageAgent(kb, backend, max_steps=args.max_steps)


def _print_trace(out) -> None:
    print("Investigation trace:")
    for t in out.trace:
        args = json.dumps(t.input, ensure_ascii=False)
        args = args if len(args) <= 90 else args[:87] + "..."
        print(f"  [{t.step}] {t.tool}({args}){'  ERROR' if t.error else ''}")
    print()


def cmd_triage(args) -> None:
    raw = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
    kb = attack_data.load()
    if args.mode == "agent":
        if not args.logs:
            sys.exit("--mode agent investigates raw logs: add --logs")
        out = _agent(args, kb).run(raw)
        if args.json:
            print(json.dumps({"report": out.report.model_dump(), "steps": out.steps,
                              "trace": [t.__dict__ for t in out.trace]}, indent=2))
            return
        _print_trace(out)
        text = raw
    else:
        text = summarise_logs(raw) if args.logs else raw
        triage = Triage(kb, backend=_backend(args), mode=args.mode, k=args.k, log_mode=args.logs,
                        retriever=args.retriever, classifier=_classifier(args))
        out = triage.run(text)
    if args.json:
        print(out.report.model_dump_json(indent=2))
        return
    if args.logs and args.mode != "agent":
        print("Normalised log evidence:\n" + "\n".join("  " + l for l in text.splitlines()) + "\n")
    r = out.report
    print(f"Severity: {r.severity.upper()}\n\n{r.summary}\n")
    for f in r.techniques:
        flags = []
        if not f.valid_id:
            flags.append("UNKNOWN ID")
        if f.remapped_from:
            flags.append(f"remapped from {f.remapped_from}")
        if not f.grounded and args.mode not in ("bm25", "ml"):
            flags.append("evidence not found in input")
        flag = f"  [{'; '.join(flags)}]" if flags else ""
        print(f"  {f.technique_id:<10} {f.technique_name}  ({f.tactic}, {f.confidence}){flag}")
        if f.evidence:
            where = f"  [L{', L'.join(map(str, f.event_lines))}]" if f.event_lines else ""
            print(f"             \"{f.evidence}\"{where}")
    if r.recommended_actions:
        print("\nRecommended actions:")
        for a in r.recommended_actions:
            print(f"  - {a}")
    steps = f", {out.steps} steps" if args.mode == "agent" else ""
    print(f"\n({out.latency_s:.1f}s{steps}, {out.input_tokens} in / {out.output_tokens} out tokens)")


def cmd_eval(args) -> None:
    modes = args.modes.split(",")
    if "agent" in modes and args.set != "logs":
        sys.exit("agent mode needs raw logs: use --set logs")
    if args.set == "logs":
        examples = load_log_examples()
        raw_examples = load_log_examples(raw=True)
    else:
        path = EVAL_DIR / f"{args.set}.jsonl"
        if not path.exists():
            sys.exit(f"{path} missing - run `python -m attack_triage setup` first")
        examples = dataset.load_jsonl(path)
    examples = examples[: args.n] if args.n else examples
    if args.set == "logs":
        raw_examples = raw_examples[: args.n] if args.n else raw_examples
    kb = attack_data.load()
    suffix = ("-nofuse" if args.no_fuse else "") + ("-noexpand" if args.no_expand else "") + \
        ("-nohints" if args.no_hints else "") + ("-hybrid" if args.retriever == "hybrid" else "")
    out_dir = Path(args.out) / f"{args.set}{suffix}"
    summaries = []
    for mode in modes:
        args.mode = mode
        if mode == "agent":
            print(f"== agent on {len(raw_examples)} raw log scenarios ==")
            summaries.append(run_eval(_agent(args, kb), raw_examples, out_dir=out_dir, model=args.model,
                                      verbose=not args.quiet))
            continue
        backend = None if mode in ("bm25", "ml") else (FakeBackend() if args.dry_run else
                                                       AnthropicBackend(model=args.model, effort=args.effort))
        triage = Triage(kb, backend=backend, mode=mode, k=args.k, fuse=not args.no_fuse,
                        expand=not args.no_expand, log_mode=args.set == "logs" and not args.no_hints,
                        retriever=args.retriever, classifier=_classifier(args))
        print(f"== {mode} on {len(examples)} {args.set} examples ==")
        summaries.append(run_eval(triage, examples, out_dir=out_dir, model=args.model,
                                  verbose=not args.quiet))
    table = markdown_table(summaries)
    (out_dir / "summary.md").write_text(
        f"Set: {args.set}, n={len(examples)}, model={args.model}, effort={args.effort}, k={args.k}\n\n{table}\n")
    print("\n" + table)
    print(f"\nPer-example records and summaries in {out_dir}/")


def cmd_serve(args) -> None:
    import uvicorn

    from .api import create_app
    uvicorn.run(create_app(), host=args.host, port=args.port, log_level="info")


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="attack_triage", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("setup", help="download ATT&CK data and build eval sets")
    s.set_defaults(func=cmd_setup)

    def common(sp):
        sp.add_argument("--model", default=DEFAULT_MODEL)
        sp.add_argument("--effort", default=DEFAULT_EFFORT, choices=["low", "medium", "high", "xhigh", "max"])
        sp.add_argument("--k", type=int, default=25, help="candidates retrieved for RAG")
        sp.add_argument("--dry-run", action="store_true", help="use a fake LLM (no API key needed)")
        sp.add_argument("--max-steps", type=int, default=12, help="agent mode: model turns allowed")
        sp.add_argument("--retriever", default="bm25", choices=["bm25", "hybrid"],
                        help="hybrid: fuse BM25 with the trained classifier (needs `train`)")

    t = sub.add_parser("triage", help="triage a report or log file")
    t.add_argument("file", help="path, or - for stdin")
    t.add_argument("--logs", action="store_true", help="input is raw logs (Sysmon/Windows JSON, auth.log)")
    t.add_argument("--mode", default="rag", choices=["bm25", "ml", "llm", "rag", "agent"],
                   help="ml: trained classifier only; agent: Claude investigates the logs with tools (needs --logs)")
    t.add_argument("--json", action="store_true", help="print the raw structured output")
    common(t)
    t.set_defaults(func=cmd_triage)

    e = sub.add_parser("eval", help="run the evaluation harness")
    e.add_argument("--set", default="test", choices=["dev", "test", "logs"])
    e.add_argument("--modes", default="bm25,llm,rag")
    e.add_argument("--n", type=int, default=100, help="number of examples (0 = all)")
    e.add_argument("--out", default=str(ROOT / "results"))
    e.add_argument("--no-fuse", action="store_true", help="ablation: no sentence-level fusion")
    e.add_argument("--no-expand", action="store_true", help="ablation: no train-example index expansion")
    e.add_argument("--no-hints", action="store_true", help="ablation: raw log lines as retrieval queries")
    e.add_argument("--quiet", action="store_true")
    common(e)
    e.set_defaults(func=cmd_eval)

    tr = sub.add_parser("train", help="train the technique classifier, evaluate it and save it")
    tr.add_argument("--out", default="", help="model directory (default: models/)")
    tr.add_argument("--min-f1", type=float, default=0.0, help="eval gate: minimum test top-5 F1")
    tr.add_argument("--min-recall25", type=float, default=0.0, help="eval gate: minimum test hybrid recall@25")
    tr.set_defaults(func=cmd_train)

    v = sub.add_parser("serve", help="run the HTTP API (FastAPI)")
    v.add_argument("--host", default="0.0.0.0")
    v.add_argument("--port", type=int, default=8000)
    v.set_defaults(func=cmd_serve)

    args = p.parse_args(argv)
    args.func(args)
