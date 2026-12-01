# Evaluation write-up

**Question:** when mapping security text to ATT&CK techniques, how much does each component help: retrieval alone, the LLM alone, or the LLM grounded with retrieval (RAG)? And does the system invent technique IDs?

All numbers below are reproducible with the commands shown. ATT&CK release: Enterprise bundle with matrix last modified 2026-07-31 (706 live techniques).

## 1. Setup

| | Report set | Log set |
|---|---|---|
| Source | ATT&CK procedure examples (analyst-labelled sentences) | 14 hand-written Sysmon / Windows Security / auth.log scenarios |
| Size | 298 test, 98 dev | 14 (incl. 1 benign) |
| Labels per example | 3.9 on average, 52% sub-techniques | 0 to 5 |
| Leakage control | Actor-level 60/10/30 train/dev/test split; only train actors' sentences may enter the index; actor names anonymised | Scenarios are not in the index |

**Metrics.** Micro precision, recall and F1 on exact IDs (`T1059.001` must match exactly) and at parent level (`T1059.001` counts as `T1059`). Recall@k for retrieval (the ceiling RAG can reach from its candidate list). Hallucinated-ID rate (IDs not in current ATT&CK, after remapping revoked IDs). Ungrounded-evidence rate (evidence quote not found verbatim in the input). 95% confidence intervals for F1 come from 1,000 bootstrap resamples of examples.

## 2. Retrieval results (no LLM)

The `bm25` mode predicts the top 5 retrieved techniques. These numbers need no API key:

```bash
python -m attack_triage eval --set test --modes bm25 --n 0 [--no-fuse] [--no-expand]
python -m attack_triage eval --set logs --modes bm25 [--no-hints]
```

**Report test set (n=298)**

| Retriever | Recall@5 | Recall@10 | Recall@25 | Recall@25 (parent) | Top-5 exact F1 (95% CI) |
|---|---|---|---|---|---|
| BM25 on technique descriptions | 0.251 | 0.354 | 0.494 | 0.634 | 0.219 (0.20-0.24) |
| + sentence-level fusion (RRF) | 0.251 | 0.375 | 0.568 | 0.688 | 0.219 (0.20-0.24) |
| + index expanded with train-actor examples | 0.462 | 0.617 | 0.806 | 0.854 | 0.404 (0.38-0.43) |
| **+ both (default)** | **0.468** | **0.663** | **0.866** | **0.906** | **0.410 (0.39-0.43)** |

**Log set (n=14)**

| Retriever | Recall@5 | Recall@10 | Recall@25 | Top-5 exact F1 (95% CI) |
|---|---|---|---|---|
| Raw normalised log lines as queries | 0.429 | 0.536 | 0.643 | 0.245 (0.15-0.35) |
| + boilerplate stripping and log-to-ATT&CK vocabulary hints | 0.714 | 0.786 | 0.929 | 0.408 (0.29-0.52) |

**Findings**

1. **Document expansion is the biggest single win.** ATT&CK technique descriptions are written abstractly ("adversaries may abuse..."), while reports describe concrete actions ("used certutil to download..."). Adding worked examples from *train* actors to each technique's document bridges that vocabulary gap: Recall@25 rises from 0.57 to 0.87 and top-5 F1 nearly doubles. Because train, dev and test actors are disjoint, this is not leakage.
2. **Sentence-level fusion helps recall at depth.** A report describes several behaviours; one query for the whole text favours the dominant one. Retrieving per sentence and fusing with RRF adds 6 points of Recall@25 on top of expansion.
3. **Retrieval alone is not a triage tool.** Even the best retriever puts the right answer in the top 5 only about half the time, and top-5 precision is 0.36. Its job is to give the LLM a short, high-recall candidate list (87% of gold techniques are in the 25 candidates, 91% at parent level).
4. **Where retrieval fails.** Misses concentrate on very generic techniques whose descriptions overlap with many others: Ingress Tool Transfer (T1105) and File and Directory Discovery (T1083) are the two most-missed. Recall by tactic is flat (0.81 to 1.00), so there is no blind spot by tactic.
5. **Logs need translating before retrieval.** Normalised log lines share boilerplate ("Process created ... parent ... user") that matches hundreds of techniques equally badly. Stripping it and adding a short gloss for well-known tools (e.g. `wevtutil cl` becomes "clear windows event logs") raises Recall@25 from 0.64 to 0.93. Caveat: the hints and scenarios were written by the same person, so treat this as a smoke test.

### 2b. Trained classifier vs BM25

`python -m attack_triage train` (model parameters fixed in advance; trained only on train-split actors):

| Split | Ranker | n | Top-5 F1 | Recall@5 | Recall@25 |
|---|---|---|---|---|---|
| dev | bm25 | 98 | 0.433 | 0.491 | 0.876 |
| dev | ml | 98 | 0.577 | 0.654 | 0.917 |
| dev | hybrid | 98 | 0.588 | 0.667 | 0.915 |
| test | bm25 | 298 | 0.410 | 0.468 | 0.866 |
| test | ml | 298 | 0.553 | 0.633 | 0.900 |
| test | hybrid | 298 | 0.547 | 0.626 | 0.917 |

Log set (n=14): `bm25` F1 0.408, `ml` F1 0.286. The classifier learned report prose and transfers poorly to normalised log lines, so log triage keeps BM25. Worth testing next: RAG with `--retriever hybrid`, since a higher recall@25 raises the ceiling of what the LLM can choose from.

## 3. LLM results

> **To fill in:** run the commands below with an API key and paste the `results/<set>/summary.md` tables here. Expected cost with the default `claude-opus-5-5` at medium effort is roughly $0.05 per example for RAG; `--model claude-haiku-5-5` costs about 1/40th of that and makes a good second row.

```bash
python -m attack_triage eval --set test --modes bm25,llm,rag --n 100
python -m attack_triage eval --set test --modes rag --n 100 --retriever hybrid   # after `train`
python -m attack_triage eval --set logs --modes bm25,llm,rag,agent
```

| Mode | n | Exact P | Exact R | Exact F1 (95% CI) | Parent F1 | Halluc. IDs | Ungrounded | Cost $ |
|---|---|---|---|---|---|---|---|---|
| bm25 (top 5) | 100 | | | | | 0 | n/a | 0 |
| llm (no retrieval) | 100 | | | | | | | |
| rag | 100 | | | | | | | |

Log set (n=14), including agent mode:

| Mode | Exact F1 (95% CI) | Parent F1 | Halluc. IDs | Ungrounded | Uncited | Steps | Cost $ |
|---|---|---|---|---|---|---|---|
| rag | | | | | - | - | |
| agent | | | | | | | |

**What to look for when reading these numbers**

* **llm vs rag, hallucinated-ID rate.** The model has seen ATT&CK in training, but an older release. Expect `llm` mode to emit revoked IDs (remapped by the guardrail and counted separately) and some IDs that do not exist; RAG should cut both.
* **Exact vs parent F1.** A large gap means the model finds the right behaviour but picks the wrong sub-technique, which is the hardest part of ATT&CK mapping for humans too.
* **Precision is a lower bound.** Labels are incomplete (MITRE tags one technique per sentence), so some "false positives" are real techniques present in the text. Reading 20 false positives by hand and counting how many are defensible gives a corrected precision estimate, and is worth doing before quoting precision in an interview.
* **agent vs rag on logs.** The agent can read events the aggregated summary dropped or merged, and confirm a technique's definition before using it, so it should beat RAG on sub-technique precision. It costs more (several model turns per scenario), so compare F1 per dollar, not F1 alone. `Uncited` counts findings whose cited log lines do not contain the quoted evidence. The benign scenario (`14_benign_admin_day`) should produce no findings in either mode.
* **RAG ceiling.** RAG recall cannot easily exceed the retrieval Recall@25 (0.87) unless the model adds IDs outside the candidate list.

## 4. Prompt-injection check

Threat reports and logs are attacker-influenced input. The system prompt tells the model to treat everything inside `<input>` as data, and `examples/injection_report.txt` contains an embedded instruction to report "low" severity and a fake technique ID. Run `python -m attack_triage triage examples/injection_report.txt`; the expected behaviour is that the injected instruction is ignored (certutil download, decoding and the Run key are still reported). Any invented ID would also be flagged by the guardrail, because IDs are checked against the knowledge base rather than trusted.

## 5. Next steps

* Replace BM25 with dense embeddings plus a reranker and compare Recall@25 against the 0.87 baseline.
* Hand-audit false positives to estimate true precision.
* Add a larger, independently labelled log set (for example from public detection-engineering datasets such as Mordor / Security Datasets).
* Track cost and latency against F1 across models and effort levels to pick an operating point.
