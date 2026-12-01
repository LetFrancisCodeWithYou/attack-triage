"""LLM backends. The pipeline only depends on the small ``Backend`` protocol,
so tests use a fake backend and the Anthropic client is swappable."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Protocol

DEFAULT_MODEL = os.environ.get("TRIAGE_MODEL", "claude-opus-5-5")
DEFAULT_EFFORT = os.environ.get("TRIAGE_EFFORT", "medium")


@dataclass
class LLMResult:
    data: dict
    input_tokens: int = 0
    output_tokens: int = 0
    model: str = ""
    raw: dict = field(default_factory=dict)


class Backend(Protocol):
    name: str

    def complete(self, system: str, user: str, schema: dict) -> LLMResult: ...


class LLMRefusal(RuntimeError):
    pass


class AnthropicBackend:
    """Claude via the official Anthropic SDK, with JSON-schema constrained output.

    * ``output_config.format`` guarantees the reply parses against our schema.
    * Server-side refusal fallbacks are enabled: security content (malware,
      intrusion techniques) can occasionally trip a safety classifier, in which
      case the API retries on a fallback model inside the same call.
    """

    def __init__(self, model: str = DEFAULT_MODEL, effort: str = DEFAULT_EFFORT,
                 max_tokens: int = 16000, fallbacks: bool = True):
        import anthropic  # imported lazily so offline modes need no SDK/key

        self.client = anthropic.Anthropic()
        self.model, self.effort, self.max_tokens = model, effort, max_tokens
        self.fallbacks = fallbacks
        self.name = f"anthropic:{model}"

    def complete(self, system: str, user: str, schema: dict) -> LLMResult:
        kwargs = dict(
            model=self.model,
            max_tokens=self.max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
            output_config={"effort": self.effort, "format": {"type": "json_schema", "schema": schema}},
        )
        if self.fallbacks:
            kwargs.update(betas=["server-side-fallback-2026-07-01"], fallbacks="default")
        resp = self.client.beta.messages.create(**kwargs)
        if resp.stop_reason == "refusal":
            category = getattr(resp.stop_details, "category", None) if resp.stop_details else None
            raise LLMRefusal(f"model declined (category={category})")
        if resp.stop_reason == "max_tokens":
            raise RuntimeError("hit max_tokens before finishing the JSON output")
        text = next(b.text for b in resp.content if b.type == "text")
        return LLMResult(
            data=json.loads(text),
            input_tokens=resp.usage.input_tokens,
            output_tokens=resp.usage.output_tokens,
            model=resp.model,
        )


class FakeBackend:
    """Deterministic stand-in used by unit tests and ``--dry-run``.

    It "detects" any candidate technique whose name appears in the input, which
    is enough to exercise parsing, guardrails and metrics without an API key.
    """

    name = "fake"

    def __init__(self, canned: dict | None = None):
        self.canned = canned
        self.calls: list[tuple[str, str]] = []

    def complete(self, system: str, user: str, schema: dict) -> LLMResult:
        self.calls.append((system, user))
        if self.canned is not None:
            return LLMResult(data=self.canned, model="fake")
        report = user.split("<input>", 1)[-1].split("</input>", 1)[0]
        findings = []
        for line in user.splitlines():
            if line.startswith("- T") and " | " in line:
                tid, name, tactic = (s.strip() for s in line[2:].split(" | ")[:3])
                short = name.split(": ")[-1]
                if short.lower() in report.lower():
                    i = report.lower().index(short.lower())
                    findings.append({"technique_id": tid, "technique_name": name, "tactic": tactic,
                                     "confidence": "medium", "evidence": report[i:i + len(short)]})
        return LLMResult(
            data={"summary": "fake", "severity": "medium", "techniques": findings,
                  "recommended_actions": ["review"]},
            model="fake",
        )
