"""HTTP API, offline: a tiny knowledge base and fake LLM backends."""

import pytest
from fastapi.testclient import TestClient

from attack_triage.agent import ScriptedAgentBackend
from attack_triage.api import create_app
from attack_triage.attack_data import AttackKB, Procedure, Technique
from attack_triage.llm import FakeBackend

LSASS_LOG = ('{"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "WS-01", '
             '"Image": "C:\\\\Windows\\\\System32\\\\rundll32.exe", "CommandLine": "rundll32.exe '
             'comsvcs.dll, MiniDump 712 C:\\\\Temp\\\\d.dmp full", "User": "CORP\\\\alice"}')


def _kb():
    techs = [
        Technique("T1003.001", "OS Credential Dumping: LSASS Memory", ["credential-access"],
                  "Adversaries may dump LSASS memory, e.g. rundll32 comsvcs.dll MiniDump."),
        Technique("T1059.001", "Command and Scripting Interpreter: PowerShell", ["execution"],
                  "Adversaries may abuse PowerShell commands and scripts."),
    ]
    return AttackKB({t.id: t for t in techs}, [Procedure("a", "X", "T1059.001", "X used PowerShell.")], "test")


@pytest.fixture
def client(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    return TestClient(create_app(kb_loader=_kb, classifier_loader=lambda: None))


def test_health_and_ready(client):
    assert client.get("/healthz").json() == {"status": "ok"}
    r = client.get("/readyz").json()
    assert r["status"] == "ready" and r["techniques"] == 2 and r["llm_enabled"] is False


def test_bm25_triage_needs_no_key(client):
    r = client.post("/triage", json={"text": "The actor dumped LSASS memory with comsvcs MiniDump."})
    assert r.status_code == 200
    body = r.json()
    assert body["mode"] == "bm25" and body["report"]["techniques"][0]["technique_id"] == "T1003.001"


def test_llm_modes_without_key_return_503(client):
    r = client.post("/triage", json={"text": "x", "mode": "rag"})
    assert r.status_code == 503 and "ANTHROPIC_API_KEY" in r.json()["detail"]


def test_input_validation(client):
    assert client.post("/triage", json={"text": "  "}).status_code == 422
    assert client.post("/triage", json={"text": "x", "mode": "nope"}).status_code == 422
    assert client.post("/triage", json={"text": "x" * 200001}).status_code == 413


def test_rag_and_agent_with_injected_backends(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    c = TestClient(create_app(kb_loader=_kb, llm_backend=FakeBackend, agent_backend=ScriptedAgentBackend,
                              classifier_loader=lambda: None))
    r = c.post("/triage", json={"text": "They ran PowerShell scripts.", "mode": "rag"}).json()
    assert "T1059.001" in [t["technique_id"] for t in r["report"]["techniques"]]
    assert c.post("/triage", json={"text": LSASS_LOG, "mode": "agent"}).status_code == 422  # needs logs=true
    r = c.post("/triage", json={"text": LSASS_LOG, "mode": "agent", "logs": True}).json()
    assert r["finished"] and r["trace"][0]["tool"] == "overview"
    assert r["report"]["techniques"][0]["technique_id"] == "T1003.001"


def test_model_endpoints_and_metrics():
    from attack_triage.classifier import TechniqueClassifier
    kb = _kb()
    clf = TechniqueClassifier.train(kb, params={"min_df": 1})
    c = TestClient(create_app(kb_loader=lambda: kb, classifier_loader=lambda: clf))
    assert c.get("/model").json()["version"] == clf.card.version
    assert c.get("/readyz").json()["model_version"] == clf.card.version
    r = c.post("/triage", json={"text": "They dumped LSASS memory with comsvcs MiniDump.", "mode": "ml"}).json()
    assert r["report"]["techniques"][0]["technique_id"] == "T1003.001" and r["model_version"] == clf.card.version
    c.post("/triage", json={"text": "x", "mode": "rag"})  # 503: no key
    m = c.get("/metrics").text
    assert 'triage_requests_total{mode="ml",status="200"} 1.0' in m
    assert 'triage_requests_total{mode="rag",status="503"} 1.0' in m
    assert f'triage_model_info{{version="{clf.card.version}"}} 1.0' in m


def test_no_model_means_ml_mode_is_503_and_model_404(client):
    assert client.get("/model").status_code == 404
    assert client.post("/triage", json={"text": "x", "mode": "ml"}).status_code == 503
