"""Technique classifier: training data hygiene, ranking, persistence, fusion."""

from attack_triage.attack_data import AttackKB, Procedure, Technique
from attack_triage.classifier import TechniqueClassifier, hybrid_rank, training_data
from attack_triage.dataset import split_of
from attack_triage.pipeline import Triage


def _kb():
    techs = [
        Technique("T1003.001", "OS Credential Dumping: LSASS Memory", ["credential-access"],
                  "Adversaries may dump LSASS process memory to obtain credentials."),
        Technique("T1053.005", "Scheduled Task/Job: Scheduled Task", ["persistence"],
                  "Adversaries may abuse the Windows Task Scheduler to run code at logon."),
        Technique("T1059.001", "Command and Scripting Interpreter: PowerShell", ["execution"],
                  "Adversaries may abuse PowerShell commands and scripts."),
    ]
    # find actor ids that land in each split so the test is deterministic
    train = next(f"actor-{i}" for i in range(1000) if split_of(f"actor-{i}") == "train")
    test = next(f"actor-{i}" for i in range(1000) if split_of(f"actor-{i}") == "test")
    procs = [
        Procedure(train, "APT1", "T1003.001", "APT1 used procdump to grab lsass memory for passwords."),
        Procedure(train, "APT1", "T1053.005", "APT1 created a schtasks job that runs at every logon."),
        Procedure(test, "APT9", "T1059.001", "APT9 used an encoded powershell one-liner."),
    ]
    return AttackKB({t.id: t for t in techs}, procs, "test")


def test_training_data_uses_train_actors_only_and_anonymises():
    texts, labels = training_data(_kb())
    assert not any("APT9" in t or "encoded powershell" in t for t in texts)  # test actor never seen
    assert any("procdump" in t and "APT1" not in t for t in texts)
    assert labels.count("T1059.001") == 1  # only its description


def test_train_rank_save_load(tmp_path):
    kb = _kb()
    clf = TechniqueClassifier.train(kb, params={"min_df": 1})
    assert clf.card.n_classes == 3 and len(clf.card.version) == 12
    ranked = [t for t, _ in clf.rank("The actor used procdump on lsass. It then made a schtasks job.")]
    assert set(ranked[:2]) == {"T1003.001", "T1053.005"}
    clf.save(tmp_path)
    again = TechniqueClassifier.load(tmp_path)
    assert again.card.version == clf.card.version
    assert [t for t, _ in again.rank("lsass memory")][0] == "T1003.001"


def test_hybrid_rank_fuses_both_lists():
    assert hybrid_rank(["A", "B", "C"], ["B", "D"], k=3)[0] == "B"
    assert set(hybrid_rank(["A"], ["D"], k=5)) == {"A", "D"}


def test_pipeline_ml_mode_and_hybrid_retriever():
    kb = _kb()
    clf = TechniqueClassifier.train(kb, params={"min_df": 1})
    out = Triage(kb, mode="ml", classifier=clf).run("They dumped lsass memory with procdump.")
    assert out.report.predicted_ids[0] == "T1003.001" and out.report.summary.startswith("Trained classifier")
    hyb = Triage(kb, mode="bm25", retriever="hybrid", classifier=clf)
    assert hyb.retrieve("schtasks logon job")[0][0].id == "T1053.005"
