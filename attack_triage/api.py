"""HTTP service: the triage pipeline behind a small FastAPI app.

  python -m attack_triage serve --port 8000

Endpoints
---------
``GET /healthz``  liveness: the process is up.
``GET /readyz``   readiness: the ATT&CK knowledge base is loaded (it is baked
                  into the image, so this is fast after the first request).
``POST /triage``  ``{"text": "...", "logs": false, "mode": "bm25|llm|rag|agent"}``
                  returns the structured triage report (and, in agent mode,
                  the tool-call trace).

``bm25`` needs no API key, so the service is useful and testable without one.
LLM modes read ``ANTHROPIC_API_KEY`` from the environment (a Kubernetes Secret
in the Helm chart); without it they return 503 rather than failing at runtime.
"""

from __future__ import annotations

import os
import threading
from typing import Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from . import attack_data
from .attack_data import AttackKB
from .logs import summarise_logs
from .pipeline import Triage

MAX_INPUT_CHARS = int(os.environ.get("TRIAGE_MAX_INPUT_CHARS", "200000"))


class TriageRequest(BaseModel):
    text: str = Field(description="Threat report text, or raw logs when logs=true")
    logs: bool = False
    mode: Literal["bm25", "llm", "rag", "agent"] = "bm25"


class _KB:
    """Loads the knowledge base once, on first use, thread-safely."""

    def __init__(self, loader=attack_data.load):
        self._loader, self._kb, self._lock = loader, None, threading.Lock()

    def get(self) -> AttackKB:
        if self._kb is None:
            with self._lock:
                if self._kb is None:
                    self._kb = self._loader()
        return self._kb


def create_app(kb_loader=attack_data.load, llm_backend=None, agent_backend=None) -> FastAPI:
    """``llm_backend`` / ``agent_backend`` are factories, injectable for tests."""
    app = FastAPI(title="attack-triage", version="1.0")
    kb = _KB(kb_loader)
    cache: dict[tuple, object] = {}  # building the BM25 index is slow, so reuse pipelines
    cache_lock = threading.Lock()

    def cached(key, build):
        with cache_lock:
            if key not in cache:
                cache[key] = build()
            return cache[key]

    def has_key() -> bool:
        return bool(os.environ.get("ANTHROPIC_API_KEY"))

    def make_llm():
        if llm_backend:
            return llm_backend()
        from .llm import AnthropicBackend
        return AnthropicBackend()

    def make_agent():
        if agent_backend:
            return agent_backend()
        from .agent import AnthropicAgentBackend
        return AnthropicAgentBackend()

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz():
        k = kb.get()
        cached(("bm25", False), lambda: Triage(k, mode="bm25"))  # warm the index for the first request
        return {"status": "ready", "attack_version": k.version, "techniques": len(k.techniques),
                "llm_enabled": has_key() or llm_backend is not None}

    @app.post("/triage")
    def triage(req: TriageRequest):
        if not req.text.strip():
            raise HTTPException(422, "text is empty")
        if len(req.text) > MAX_INPUT_CHARS:
            raise HTTPException(413, f"input is over {MAX_INPUT_CHARS} characters")
        needs_llm = req.mode != "bm25"
        injected = agent_backend if req.mode == "agent" else llm_backend
        if needs_llm and not (has_key() or injected):
            raise HTTPException(503, f"mode '{req.mode}' needs ANTHROPIC_API_KEY; use mode 'bm25'")

        if req.mode == "agent":
            if not req.logs:
                raise HTTPException(422, "agent mode investigates raw logs: set logs=true")
            from .agent import TriageAgent
            out = cached(("agent",), lambda: TriageAgent(kb.get(), make_agent())).run(req.text)
            return {"mode": "agent", "report": out.report.model_dump(), "steps": out.steps,
                    "finished": out.finished, "uncited": out.uncited,
                    "trace": [t.__dict__ for t in out.trace],
                    "usage": {"input_tokens": out.input_tokens, "output_tokens": out.output_tokens}}

        text = summarise_logs(req.text) if req.logs else req.text
        pipeline = cached((req.mode, req.logs), lambda: Triage(
            kb.get(), backend=make_llm() if needs_llm else None, mode=req.mode, log_mode=req.logs))
        out = pipeline.run(text)
        return {"mode": req.mode, "report": out.report.model_dump(), "candidates": out.candidates[:25],
                "hallucinated_ids": out.hallucinated_ids, "ungrounded_evidence": out.ungrounded_evidence,
                "latency_s": round(out.latency_s, 3),
                "usage": {"input_tokens": out.input_tokens, "output_tokens": out.output_tokens}}

    return app
