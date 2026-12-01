"""HTTP service: the triage pipeline behind a small FastAPI app.

  python -m attack_triage serve --port 8000

Endpoints
---------
``GET /healthz``  liveness: the process is up.
``GET /readyz``   readiness: the ATT&CK knowledge base is loaded (it is baked
                  into the image, so this is fast after the first request).
``GET /model``    the trained classifier's model card (version, data, metrics).
``GET /metrics``  Prometheus metrics: requests by mode and status, latency.
``POST /triage``  ``{"text": "...", "logs": false, "mode": "bm25|ml|llm|rag|agent"}``
                  returns the structured triage report (and, in agent mode,
                  the tool-call trace).

When a trained model is present (``python -m attack_triage train``; the
Docker image trains one at build time), report triage retrieves candidates
with the hybrid BM25 + classifier ranker and the ``ml`` mode is enabled. Log
triage keeps BM25: the classifier is trained on prose and does worse on logs.

``bm25`` needs no API key, so the service is useful and testable without one.
LLM modes read ``ANTHROPIC_API_KEY`` from the environment (a Kubernetes Secret
in the Helm chart); without it they return 503 rather than failing at runtime.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Literal

from fastapi import FastAPI, HTTPException, Response
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Gauge, Histogram, generate_latest
from pydantic import BaseModel, Field

from . import attack_data
from .attack_data import AttackKB
from .logs import summarise_logs
from .pipeline import Triage

MAX_INPUT_CHARS = int(os.environ.get("TRIAGE_MAX_INPUT_CHARS", "200000"))


class TriageRequest(BaseModel):
    text: str = Field(description="Threat report text, or raw logs when logs=true")
    logs: bool = False
    mode: Literal["bm25", "ml", "llm", "rag", "agent"] = "bm25"


class _KB:
    """Loads something (the knowledge base, the model) once, on first use, thread-safely."""

    def __init__(self, loader=attack_data.load):
        self._loader, self._value, self._loaded = loader, None, False
        self._lock = threading.Lock()

    def get(self):
        if not self._loaded:
            with self._lock:
                if not self._loaded:
                    self._value, self._loaded = self._loader(), True
        return self._value


def _load_classifier():
    from .classifier import TechniqueClassifier
    return TechniqueClassifier.load() if TechniqueClassifier.available() else None


def create_app(kb_loader=attack_data.load, llm_backend=None, agent_backend=None,
               classifier_loader=_load_classifier) -> FastAPI:
    """``llm_backend`` / ``agent_backend`` / ``classifier_loader`` are injectable for tests."""
    app = FastAPI(title="attack-triage", version="1.0")
    kb = _KB(kb_loader)
    clf_holder = _KB(classifier_loader)  # same lazy, thread-safe loading

    registry = CollectorRegistry()
    requests = Counter("triage_requests_total", "Triage requests", ["mode", "status"], registry=registry)
    latency = Histogram("triage_request_seconds", "Triage latency", ["mode"], registry=registry,
                        buckets=(0.01, 0.05, 0.1, 0.5, 1, 2, 5, 10, 30, 60, 120))
    findings = Histogram("triage_findings", "Techniques reported per request", ["mode"], registry=registry,
                         buckets=(0, 1, 2, 3, 5, 8, 13))
    model_info = Gauge("triage_model_info", "Loaded classifier version", ["version"], registry=registry)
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

    @app.get("/model")
    def model():
        clf = clf_holder.get()
        if clf is None:
            raise HTTPException(404, "no trained model in this deployment")
        return clf.card.__dict__

    @app.get("/metrics")
    def metrics():
        clf = clf_holder.get()
        if clf is not None:
            model_info.labels(clf.card.version).set(1)
        return Response(generate_latest(registry), media_type=CONTENT_TYPE_LATEST)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz():
        k = kb.get()
        cached(("bm25", False), lambda: Triage(k, mode="bm25"))  # warm the index for the first request
        clf = clf_holder.get()
        return {"status": "ready", "attack_version": k.version, "techniques": len(k.techniques),
                "llm_enabled": has_key() or llm_backend is not None,
                "model_version": clf.card.version if clf else None}

    @app.post("/triage")
    def triage(req: TriageRequest):
        t0 = time.perf_counter()
        try:
            result = _triage(req)
        except HTTPException as e:
            requests.labels(req.mode, str(e.status_code)).inc()
            raise
        except Exception:
            requests.labels(req.mode, "500").inc()
            raise
        requests.labels(req.mode, "200").inc()
        latency.labels(req.mode).observe(time.perf_counter() - t0)
        findings.labels(req.mode).observe(len(result["report"]["techniques"]))
        return result

    def _triage(req: TriageRequest):
        if not req.text.strip():
            raise HTTPException(422, "text is empty")
        if len(req.text) > MAX_INPUT_CHARS:
            raise HTTPException(413, f"input is over {MAX_INPUT_CHARS} characters")
        needs_llm = req.mode not in ("bm25", "ml")
        clf = clf_holder.get()
        if req.mode == "ml" and clf is None:
            raise HTTPException(503, "mode 'ml' needs a trained model (python -m attack_triage train)")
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
        retriever = "hybrid" if clf is not None and not req.logs and req.mode == "rag" else "bm25"
        pipeline = cached((req.mode, req.logs), lambda: Triage(
            kb.get(), backend=make_llm() if needs_llm else None, mode=req.mode, log_mode=req.logs,
            retriever=retriever, classifier=clf))
        out = pipeline.run(text)
        return {"mode": req.mode, "retriever": retriever,
                "model_version": clf.card.version if clf and (req.mode == "ml" or retriever == "hybrid") else None,
                "report": out.report.model_dump(), "candidates": out.candidates[:25],
                "hallucinated_ids": out.hallucinated_ids, "ungrounded_evidence": out.ungrounded_evidence,
                "latency_s": round(out.latency_s, 3),
                "usage": {"input_tokens": out.input_tokens, "output_tokens": out.output_tokens}}

    return app
