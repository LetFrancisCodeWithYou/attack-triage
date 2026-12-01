"""Command-line interface.

  python -m attack_triage setup                      # download ATT&CK, build eval sets
  python -m attack_triage triage examples/report.txt # triage a threat report
  python -m attack_triage triage --logs examples/logs/08_lsass_dump_comsvcs.log
  python -m attack_triage eval --set test --modes bm25,llm,rag --n 100
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import attack_data, dataset
from .evaluate import markdown_table, run_eval
from .llm import DEFAULT_EFFORT, DEFAULT_MODEL, AnthropicBackend, FakeBackend
from .logs import summarise_logs
from .pipeline import Triage

ROOT = Path(__file__).resolve().parent.parent
EVAL_DIR = ROOT / "eval"
LOG_DIR = ROOT / "examples" / "logs"


def _backend(args):
    if args.mode == "bm25":
        return None
    if args.dry_run:
        return FakeBackend()
    return AnthropicBackend(model=args.model, effort=args.effort)


def cmd_setup(args) -> None:
    attack_data.download()
    kb = attack_data.load()
    splits = dataset.build(kb)
    for name, exs in splits.items():
        dataset.save(exs, EVAL_DIR / f"{name}.jsonl")
    print(f"ATT&CK {kb.version}: {len(kb.techniques)} techniques, {len(kb.procedures)} procedures")
    print(", ".join(f"{k}: {len(v)} examples" for k, v in splits.items()), f"-> {EVAL_DIR}")


def load_log_examples() -> list[dataset.Example]:
    labels = json.loads((LOG_DIR / "labels.json").read_text())
    return [
        dataset.Example(id=name, text=summarise_logs((LOG_DIR / f"{name}.log").read_text()),
                        labels=meta["labels"], actor="")
        for name, meta in labels.items()
    ]


def cmd_triage(args) -> None:
    raw = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
    text = summarise_logs(raw) if args.logs else raw
    kb = attack_data.load()
    triage = Triage(kb, backend=_backend(args), mode=args.mode, k=args.k, log_mode=args.logs)
    out = triage.run(text)
    if args.json:
        print(out.report.model_dump_json(indent=2))
        return
    if args.logs:
        print("Normalised log evidence:\n" + "\n".join("  " + l for l in text.splitlines()) + "\n")
    r = out.report
    print(f"Severity: {r.severity.upper()}\n\n{r.summary}\n")
    for f in r.techniques:
        flags = []
        if not f.valid_id:
            flags.append("UNKNOWN ID")
        if f.remapped_from:
            flags.append(f"remapped from {f.remapped_from}")
        if not f.grounded and args.mode != "bm25":
            flags.append("evidence not found in input")
        flag = f"  [{'; '.join(flags)}]" if flags else ""
        print(f"  {f.technique_id:<10} {f.technique_name}  ({f.tactic}, {f.confidence}){flag}")
        if f.evidence:
            print(f"             \"{f.evidence}\"")
    if r.recommended_actions:
        print("\nRecommended actions:")
        for a in r.recommended_actions:
            print(f"  - {a}")
    print(f"\n({out.latency_s:.1f}s, {out.input_tokens} in / {out.output_tokens} out tokens)")


def cmd_eval(args) -> None:
    if args.set == "logs":
        examples = load_log_examples()
    else:
        path = EVAL_DIR / f"{args.set}.jsonl"
        if not path.exists():
            sys.exit(f"{path} missing - run `python -m attack_triage setup` first")
        examples = dataset.load_jsonl(path)
    examples = examples[: args.n] if args.n else examples
    kb = attack_data.load()
    suffix = ("-nofuse" if args.no_fuse else "") + ("-noexpand" if args.no_expand else "") + \
        ("-nohints" if args.no_hints else "")
    out_dir = Path(args.out) / f"{args.set}{suffix}"
    summaries = []
    for mode in args.modes.split(","):
        args.mode = mode
        backend = None if mode == "bm25" else (FakeBackend() if args.dry_run else
                                               AnthropicBackend(model=args.model, effort=args.effort))
        triage = Triage(kb, backend=backend, mode=mode, k=args.k, fuse=not args.no_fuse,
                        expand=not args.no_expand, log_mode=args.set == "logs" and not args.no_hints)
        print(f"== {mode} on {len(examples)} {args.set} examples ==")
        summaries.append(run_eval(triage, examples, out_dir=out_dir, model=args.model,
                                  verbose=not args.quiet))
    table = markdown_table(summaries)
    (out_dir / "summary.md").write_text(
        f"Set: {args.set}, n={len(examples)}, model={args.model}, effort={args.effort}, k={args.k}\n\n{table}\n")
    print("\n" + table)
    print(f"\nPer-example records and summaries in {out_dir}/")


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

    t = sub.add_parser("triage", help="triage a report or log file")
    t.add_argument("file", help="path, or - for stdin")
    t.add_argument("--logs", action="store_true", help="input is raw logs (Sysmon/Windows JSON, auth.log)")
    t.add_argument("--mode", default="rag", choices=["bm25", "llm", "rag"])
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

    args = p.parse_args(argv)
    args.func(args)
