"""Build a labelled, multi-label evaluation set from ATT&CK procedure examples.

Each example is a short synthetic "incident report": 3-5 real procedure
sentences about one actor, with the actor's name replaced by a neutral
placeholder. Labels are the ATT&CK technique IDs those sentences were tagged
with by MITRE analysts.

Design choices (worth knowing for interviews):
* Anonymising the actor stops the model from answering from memorised
  knowledge about e.g. "APT29" instead of reading the text.
* Actors are split 60/10/30 into train/dev/test, so no actor's behaviour
  appears in more than one split.
* Only *train*-actor procedures may enter the retrieval index (as worked
  examples); dev/test procedures never do, so retrieval cannot look up the answer.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path

from .attack_data import AttackKB

PLACEHOLDER = "The actor"


@dataclass
class Example:
    id: str
    text: str
    labels: list[str]
    actor: str  # kept for analysis only, never shown to the model


def _anonymise(text: str, actor: str) -> str:
    text = re.sub(re.escape(actor) + r"('s)?", lambda m: "the actor" + (m.group(1) or ""), text)
    text = text.replace("During the actor", "During the campaign")
    # capitalise at sentence starts
    text = re.sub(r"(^|[.!?]\s+)the actor", lambda m: m.group(1) + PLACEHOLDER, text)
    return text


def split_of(actor_id: str) -> str:
    """Deterministic actor-level split: 60% train / 10% dev / 30% test.

    Train actors are never evaluated on; their procedure sentences are used as
    worked examples to expand the retrieval index (see ``train_memory``).
    """
    h = int(hashlib.sha256(actor_id.encode()).hexdigest(), 16) % 1000
    return "train" if h < 600 else ("dev" if h < 700 else "test")


def train_memory(kb: AttackKB, cap: int = 30) -> dict[str, list[str]]:
    """Anonymised procedure sentences from *train* actors, grouped by technique."""
    memory: dict[str, list[str]] = defaultdict(list)
    for p in sorted(kb.procedures, key=lambda p: (p.technique_id, p.actor_id)):
        if split_of(p.actor_id) == "train" and len(memory[p.technique_id]) < cap:
            memory[p.technique_id].append(_anonymise(p.text, p.actor_name))
    return dict(memory)


def build(kb: AttackKB, n_per_actor: int = 1, min_sents: int = 3, max_sents: int = 5,
          seed: int = 13) -> dict[str, list[Example]]:
    rng = random.Random(seed)
    by_actor: dict[str, list] = defaultdict(list)
    for p in kb.procedures:
        if 40 <= len(p.text) <= 400:
            by_actor[p.actor_id].append(p)

    splits: dict[str, list[Example]] = {"dev": [], "test": []}
    for actor_id in sorted(by_actor):
        procs = by_actor[actor_id]
        # one procedure per technique so labels are unambiguous
        uniq = {p.technique_id: p for p in procs}
        if len(uniq) < min_sents:
            continue
        for j in range(n_per_actor):
            k = rng.randint(min_sents, min(max_sents, len(uniq)))
            chosen = rng.sample(sorted(uniq.values(), key=lambda p: p.technique_id), k)
            text = " ".join(_anonymise(p.text, p.actor_name) for p in chosen)
            ex = Example(
                id=f"{actor_id.split('--')[-1][:8]}-{j}",
                text=text,
                labels=sorted(p.technique_id for p in chosen),
                actor=chosen[0].actor_name,
            )
            split = split_of(actor_id)
            if split in splits:
                splits[split].append(ex)
    for v in splits.values():
        rng.shuffle(v)
    return splits


def save(examples: list[Example], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for ex in examples:
            f.write(json.dumps(asdict(ex)) + "\n")


def load_jsonl(path: Path) -> list[Example]:
    with open(path, encoding="utf-8") as f:
        return [Example(**json.loads(line)) for line in f if line.strip()]
