"""Structured output contract for a triage result.

The JSON schema is sent to the API as ``output_config.format`` so the model is
constrained to emit valid JSON of this shape; the Pydantic models re-validate
it on our side and give typed access.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Confidence = Literal["low", "medium", "high"]
Severity = Literal["low", "medium", "high", "critical"]


class TechniqueFinding(BaseModel):
    technique_id: str = Field(description="ATT&CK ID, e.g. T1059.001")
    technique_name: str
    tactic: str
    confidence: Confidence
    evidence: str = Field(description="Verbatim quote from the input supporting this finding")
    # filled in by our post-processing, not by the model
    valid_id: bool = True
    grounded: bool = True
    remapped_from: str | None = None  # set when the model used a revoked ATT&CK ID
    event_lines: list[int] = Field(default_factory=list)  # agent mode: cited log line numbers


class TriageReport(BaseModel):
    summary: str
    severity: Severity
    techniques: list[TechniqueFinding]
    recommended_actions: list[str]

    @property
    def predicted_ids(self) -> list[str]:
        return [t.technique_id for t in self.techniques if t.valid_id]


_FINDING_SCHEMA = {
    "type": "object",
    "properties": {
        "technique_id": {"type": "string"},
        "technique_name": {"type": "string"},
        "tactic": {"type": "string"},
        "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
        "evidence": {"type": "string"},
    },
    "required": ["technique_id", "technique_name", "tactic", "confidence", "evidence"],
    "additionalProperties": False,
}

TRIAGE_JSON_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
        "techniques": {"type": "array", "items": _FINDING_SCHEMA},
        "recommended_actions": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["summary", "severity", "techniques", "recommended_actions"],
    "additionalProperties": False,
}
