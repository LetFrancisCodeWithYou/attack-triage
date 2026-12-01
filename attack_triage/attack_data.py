"""Download and parse the public MITRE ATT&CK Enterprise STIX bundle.

We keep two things from the bundle:

* ``Technique`` records (ID, name, tactics, description) -> the retrieval corpus.
* ``Procedure`` records: real-world "Group/Software X used technique Y to ..."
  sentences from ``uses`` relationships -> the labelled evaluation data.

Procedures are never indexed for retrieval, so the eval set cannot leak into
the knowledge base the model is grounded on.
"""

from __future__ import annotations

import json
import re
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)
DEFAULT_PATH = Path(__file__).resolve().parent.parent / "data" / "enterprise-attack.json"

_CITATION = re.compile(r"\(Citation:[^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]+)\]\((https?://[^)]+)\)")
_CODE = re.compile(r"<code>|</code>")
_WS = re.compile(r"\s+")


def clean_text(text: str) -> str:
    """Strip ATT&CK citation markers, markdown links and HTML code tags."""
    text = _CITATION.sub("", text or "")
    text = _MD_LINK.sub(r"\1", text)
    text = _CODE.sub("", text)
    return _WS.sub(" ", text).strip()


@dataclass
class Technique:
    id: str  # e.g. "T1059.001"
    name: str  # e.g. "PowerShell" (sub-techniques are prefixed with the parent name)
    tactics: list[str]
    description: str
    platforms: list[str] = field(default_factory=list)
    examples: list[str] = field(default_factory=list)  # optional worked examples (train split only)

    @property
    def parent_id(self) -> str:
        return self.id.split(".")[0]

    def document(self, max_chars: int = 1500) -> str:
        """Text indexed for retrieval and shown to the LLM as context."""
        doc = f"{self.id} {self.name}. Tactics: {', '.join(self.tactics)}. {self.description[:max_chars]}"
        if self.examples:
            doc += " Examples: " + " ".join(self.examples)
        return doc


@dataclass
class Procedure:
    actor_id: str  # STIX id of the group/software/campaign
    actor_name: str
    technique_id: str
    text: str


@dataclass
class AttackKB:
    techniques: dict[str, Technique]
    procedures: list[Procedure]
    version: str
    # IDs that MITRE revoked/renumbered -> their current replacement (e.g. T1070.001 -> T1685.005).
    # LLMs trained on older ATT&CK releases still emit the old IDs.
    revoked: dict[str, str] = field(default_factory=dict)

    def is_valid(self, technique_id: str) -> bool:
        return technique_id in self.techniques

    def resolve(self, technique_id: str) -> str:
        """Follow revoked-by links to the current ID (returns the input if not revoked)."""
        seen = set()
        while technique_id in self.revoked and technique_id not in seen:
            seen.add(technique_id)
            technique_id = self.revoked[technique_id]
        return technique_id


def download(path: Path = DEFAULT_PATH, url: str = ATTACK_URL) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        print(f"Downloading ATT&CK Enterprise bundle to {path} ...")
        urllib.request.urlretrieve(url, path)
    return path


def _external_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def _live(obj: dict) -> bool:
    return not obj.get("revoked", False) and not obj.get("x_mitre_deprecated", False)


def load(path: Path = DEFAULT_PATH) -> AttackKB:
    if not Path(path).exists():
        download(Path(path))
    bundle = json.loads(Path(path).read_text(encoding="utf-8"))
    objects = bundle["objects"]

    version = "unknown"
    for obj in objects:
        if obj["type"] == "x-mitre-matrix":  # bundle has no collection object; use matrix date
            version = f"matrix modified {obj.get('modified', '?')[:10]}"

    stix_to_tid: dict[str, str] = {}
    raw_names: dict[str, str] = {}
    techniques: dict[str, Technique] = {}
    for obj in objects:
        if obj["type"] != "attack-pattern" or not _live(obj):
            continue
        tid = _external_id(obj)
        if not tid:
            continue
        stix_to_tid[obj["id"]] = tid
        raw_names[tid] = obj["name"]
        techniques[tid] = Technique(
            id=tid,
            name=obj["name"],
            tactics=[p["phase_name"] for p in obj.get("kill_chain_phases", [])],
            description=clean_text(obj.get("description", "")),
            platforms=obj.get("x_mitre_platforms", []),
        )
    # Prefix sub-technique names with their parent ("Command and Scripting Interpreter: PowerShell").
    for tid, tech in techniques.items():
        if "." in tid and tech.parent_id in raw_names:
            tech.name = f"{raw_names[tech.parent_id]}: {raw_names[tid]}"

    actor_names = {
        obj["id"]: obj["name"]
        for obj in objects
        if obj["type"] in {"intrusion-set", "malware", "tool", "campaign"} and _live(obj)
    }
    procedures: list[Procedure] = []
    for obj in objects:
        if obj["type"] != "relationship" or obj.get("relationship_type") != "uses" or not _live(obj):
            continue
        tid = stix_to_tid.get(obj["target_ref"])
        actor = actor_names.get(obj["source_ref"])
        text = clean_text(obj.get("description", ""))
        if tid and actor and len(text) >= 40:
            procedures.append(Procedure(obj["source_ref"], actor, tid, text))

    all_ids = {obj["id"]: _external_id(obj) for obj in objects if obj["type"] == "attack-pattern"}
    revoked = {}
    for obj in objects:
        if obj["type"] == "relationship" and obj.get("relationship_type") == "revoked-by":
            old, new = all_ids.get(obj["source_ref"]), all_ids.get(obj["target_ref"])
            if old and new and old not in techniques:
                revoked[old] = new

    return AttackKB(techniques=techniques, procedures=procedures, version=version, revoked=revoked)
