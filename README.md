# attack-triage

[![CI](https://github.com/LetFrancisCodeWithYou/attack-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/LetFrancisCodeWithYou/attack-triage/actions/workflows/ci.yml)

An LLM assistant that triages **threat reports and raw security logs** into **MITRE ATT&CK techniques**, with structured JSON output, evidence quotes, guardrails against hallucinated technique IDs, and an evaluation harness that measures every component separately.

```
$ python -m attack_triage triage --logs examples/logs/08_lsass_dump_comsvcs.log

Severity: HIGH
An operator enumerated lsass.exe and dumped its memory with rundll32 + comsvcs.dll MiniDump ...

  T1003.001  OS Credential Dumping: LSASS Memory  (credential-access, high)
             "rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 712 C:\Windows\Temp\debug.dmp full"
  T1218.011  System Binary Proxy Execution: Rundll32  (stealth, high)
             "rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump"
Recommended actions:
  - Isolate WS-FIN-0142 and reset credentials for accounts that logged on to it ...
```
*(Illustrative output: the exact wording varies by run.)*

## Why this exists

SOC analysts spend a lot of time turning reports and alerts into a common language (ATT&CK) so they can hunt, prioritise and report. LLMs are good at reading messy text but tend to **invent or misremember technique IDs**, and ATT&CK changes: the 2026 release renumbered many techniques (e.g. *Clear Windows Event Logs* moved from `T1070.001` to `T1685.005`). This project grounds the model in the current ATT&CK knowledge base and measures how much each piece helps.

## How it works

```
 report text ─────────────────────────────┐
                                           ▼
 raw logs ─► parse + normalise + aggregate ─► sentence/line-level BM25 retrieval ─► Claude (JSON-schema output) ─► guardrails ─► triage report
            (Sysmon, Windows Security,       (RRF fusion over ATT&CK technique       candidates as context        • unknown IDs flagged
             auth.log; 400 failed logins      docs, expanded with worked examples                                 • revoked IDs remapped
             become one line)                 from *train-split* actors only)                                     • evidence must be a verbatim quote
```

| Component | File | Notes |
|---|---|---|
| ATT&CK loader | `attack_triage/attack_data.py` | Parses the official STIX bundle: 706 current techniques, 17k procedure examples, 149 revoked-ID mappings |
| Retrieval | `attack_triage/retrieval.py` | Dependency-free BM25; splits multi-behaviour input into sentences and fuses rankings (Reciprocal Rank Fusion) |
| Log ingest | `attack_triage/logs.py` | Normalises Sysmon / Windows Security JSON and syslog/auth.log; aggregates brute force, password spraying and mass file writes; rewrites log lines into ATT&CK vocabulary for retrieval |
| LLM call | `attack_triage/llm.py` | Anthropic SDK, `output_config.format` JSON schema (output always parses), refusal fallback enabled |
| Pipeline | `attack_triage/pipeline.py` | Three modes: `bm25` (no LLM), `llm` (no retrieval), `rag`; prompt treats input as untrusted data (prompt-injection hardening) |
| Trained classifier | `attack_triage/classifier.py` | scikit-learn TF-IDF + linear SVM trained on 10.8k labelled procedure sentences; `ml` mode and `--retriever hybrid` (see below) |
| Agent | `attack_triage/agent.py` | Claude investigates raw logs with tools in a bounded loop; findings must cite log line numbers (see below) |
| Eval | `attack_triage/evaluate.py`, `dataset.py` | Exact and parent-level P/R/F1, bootstrap 95% CIs, recall@k, hallucinated-ID rate, ungrounded-evidence rate, latency, cost |

## Trained classifier

BM25 only matches the words in MITRE's technique descriptions. Analysts describe the same behaviour in many other ways, and ATT&CK ships ~10k labelled procedure sentences from *train*-split actors that show exactly those phrasings, so a supervised model can learn them.

* **Model:** word (1-2 gram) and character (3-5 gram) TF-IDF features into a linear SVM, one class per technique (706). Trained on 10,765 examples (train-actor procedure sentences plus each technique's own description) in about 30 seconds on a laptop CPU.
* **No leakage:** dev and test actors are never seen in training; the eval sets are built only from them. Parameters were fixed before looking at test results.
* **Inference:** each sentence of a report is scored and rankings are fused (RRF), exactly like BM25 retrieval, so the two are directly comparable and can be combined (`hybrid`).
* **Versioning:** `python -m attack_triage train` writes the model plus a `model_card.json` (content hash of data + parameters + sklearn version, training time, dev/test metrics). The API serves it at `GET /model`.
* **Eval gate:** CI and the Docker build both retrain and fail if test top-5 F1 < 0.50 or hybrid recall@25 < 0.90, so a regressed model never ships.

Results on the held-out test set (298 reports), no LLM involved:

| Ranker | Top-5 F1 | Recall@5 | Recall@25 |
|---|---|---|---|
| BM25 | 0.410 | 0.468 | 0.866 |
| Trained classifier (`ml`) | **0.553** | **0.633** | 0.900 |
| Hybrid (BM25 + classifier, RRF) | 0.547 | 0.626 | **0.917** |

The classifier beats BM25 by 14 F1 points on reports, and the hybrid lifts recall@25, the ceiling for what RAG can find, from 0.87 to 0.92. On the 14 hand-written **log** scenarios the classifier does worse than BM25 (F1 0.29 vs 0.41): it learned from prose, not log lines. So log triage keeps BM25 and the API uses the hybrid retriever for reports only.

## Agent mode

The `rag` pipeline gives the model one compressed view of the logs and one candidate list, and asks for an answer in a single call. An analyst works differently: skim, spot something odd, pull the surrounding events, check what the technique really requires, then write it up. `--mode agent` gives Claude those moves as tools and lets it choose what to look at.

| Tool | What it does |
|---|---|
| `overview` | Event counts, hosts, users, source IPs and the aggregated narrative |
| `search_events` | Regex search over normalised events, returned with line numbers (`L42`) |
| `get_events` | A window of events, normalised and raw, for context |
| `lookup_techniques` | BM25 search over the ATT&CK knowledge base |
| `get_technique` | Full technique description; revoked IDs resolve to the current one |
| `submit_triage` | The final report; each finding cites the line numbers it relies on |

```
$ python -m attack_triage triage --logs examples/logs/10_psexec_lateral_movement.log --mode agent
Investigation trace:
  [1] overview({})
  [2] search_events({"pattern": "PSEXESVC|ADMIN\\$"})
  [3] get_events({"start": 2, "end": 8})
  [4] get_technique({"technique_id": "T1021.002"})
  [5] submit_triage({...})
...
  T1021.002  Remote Services: SMB/Windows Admin Shares  (lateral-movement, high)
             "cmd.exe /c \\10.20.4.17\ADMIN$\tools\agent.bat"  [L7]
  T1569.002  System Services: Service Execution  (execution, high)
             "Service installed: name PSEXESVC, path %SystemRoot%\PSEXESVC.exe"  [L5]
```
*(Illustrative: the trace differs run to run.)*

Design choices:

* **Manual tool-use loop** on the Messages API with `strict: true` tool schemas, a hard step budget (`--max-steps`, default 12), one reminder if the model stops without submitting, and prompt caching on the growing transcript.
* **Same guardrails as the pipeline, plus citations.** Unknown IDs are flagged, revoked IDs remapped, evidence must be a verbatim quote, and the cited line numbers must exist and contain that quote (the `Uncited` metric).
* **Logs are untrusted.** Tool results are wrapped in `<events>` tags and the system prompt says never to follow instructions inside them.
* **Traceable.** Every tool call is recorded and saved with eval records, so a reviewer can replay how each conclusion was reached.
* **Offline smoke test.** `--dry-run` swaps in a scripted playbook backend that exercises every tool without an API key. Its scores mean nothing; it exists to test the harness in CI.

## Quick start

```bash
git clone https://github.com/LetFrancisCodeWithYou/attack-triage.git
cd attack-triage
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m attack_triage setup        # downloads ATT&CK (~50 MB) and builds eval/dev.jsonl, eval/test.jsonl
python -m pytest -q                  # unit tests, no API key needed
python -m attack_triage train        # train + evaluate the classifier (~1 min), writes models/

# No API key needed:
python -m attack_triage triage examples/sample_report.txt --mode bm25
python -m attack_triage eval --set test --modes bm25 --n 0

# With an Anthropic API key:
export ANTHROPIC_API_KEY=sk-ant-...
python -m attack_triage triage examples/sample_report.txt
python -m attack_triage triage --logs examples/logs/01_macro_powershell_download.log
python -m attack_triage triage examples/injection_report.txt          # prompt-injection test
python -m attack_triage eval --set dev  --modes llm,rag --n 30        # quick check (~$3 on Opus)
python -m attack_triage eval --set test --modes bm25,llm,rag --n 100  # headline numbers (~$10 on Opus)
python -m attack_triage eval --set logs --modes bm25,llm,rag          # log scenarios (~$1.5)
python -m attack_triage triage --logs examples/logs/08_lsass_dump_comsvcs.log --mode agent
python -m attack_triage eval --set logs --modes rag,agent             # agent vs single call
```

Options: `--model` (default `claude-opus-5-5`; `claude-haiku-5-5` is ~40x cheaper and makes a useful comparison), `--effort low|medium|high`, `--k` (number of retrieved candidates), and the ablation flags `--no-fuse`, `--no-expand`, `--no-hints`. `--dry-run` swaps in a fake LLM so the whole pipeline runs offline. Results go to `results/<set>/` (per-example JSONL and a `summary.md` table).

## Run with Docker

The image bakes in the ATT&CK knowledge base, runs as a non-root user, and is rebuilt and published to GitHub Container Registry by CI on every push to `main`.

```bash
docker pull ghcr.io/letfranciscodewithyou/attack-triage:latest      # or: docker build -t attack-triage .

docker run --rm ghcr.io/letfranciscodewithyou/attack-triage triage examples/sample_report.txt --mode bm25
docker run --rm -e ANTHROPIC_API_KEY ghcr.io/letfranciscodewithyou/attack-triage \
    triage --logs examples/logs/08_lsass_dump_comsvcs.log

# Triage your own file by mounting it
docker run --rm -e ANTHROPIC_API_KEY -v "$PWD/incident.txt:/data/incident.txt:ro" \
    ghcr.io/letfranciscodewithyou/attack-triage triage /data/incident.txt

# Evals with results written back to ./results (docker-compose.yml)
mkdir -p results && chmod a+w results
docker compose run --rm triage eval --set logs --modes bm25,llm,rag
```

## Run as a service (API, Kubernetes, AWS)

`python -m attack_triage serve` starts a FastAPI service: `GET /healthz`, `GET /readyz`, `GET /model` (model card), `GET /metrics` (Prometheus: requests by mode and status, latency, findings per request, model version), and `POST /triage` with `{"text": ..., "logs": false, "mode": "bm25|ml|llm|rag|agent"}`. Retrieval-only `bm25` needs no API key; LLM modes return a clear 503 until `ANTHROPIC_API_KEY` is set.

```bash
docker run --rm -p 8000:8000 ghcr.io/letfranciscodewithyou/attack-triage serve
curl -X POST localhost:8000/triage -H 'content-type: application/json' \
     -d '{"text": "The actor dumped LSASS memory with comsvcs.dll MiniDump.", "mode": "bm25"}'
```

* **Kubernetes:** a Helm chart in `deploy/helm/attack-triage` (Deployment with liveness/readiness/startup probes, non-root read-only container, resource limits, optional HPA, API key from an existing Secret, and a `helm test` that sends a real triage request). CI installs it on a throwaway kind cluster on every push and runs the test.
* **AWS:** Terraform in `deploy/aws` runs the same image on ECS Fargate (CloudWatch logs, key in Secrets Manager, access limited to your IP). See [deploy/aws/README.md](deploy/aws/README.md); CI checks `terraform validate`, but applying it needs your own AWS account.

## Continuous integration

`.github/workflows/ci.yml` runs on every push and pull request:

1. **Test job:** installs dependencies, downloads ATT&CK, runs the unit tests, runs the agent loop end to end with the offline scripted backend, then runs the retrieval-only eval on the full test set and posts the metrics table to the run summary. A change that hurts retrieval shows up in the numbers, not just in pass/fail.
2. **Kubernetes job:** lints and renders the Helm chart, loads the freshly built image into a kind cluster, installs the chart, runs `helm test`, and checks from outside the cluster that LLM modes refuse cleanly without a key.
3. **Terraform job:** `terraform fmt`, `init` and `validate` on the AWS deployment.
4. **Docker job:** builds the image with layer caching, runs the test suite and a sample triage *inside* the container, and on `main` publishes `latest` and commit-SHA tags to `ghcr.io`.

LLM evals are not run in CI because they cost money and need an API key; run them locally (above).

## Evaluation data

* **Report set (298 test / 98 dev examples).** Built automatically from ATT&CK's own procedure examples: each example is 3-5 real, analyst-labelled sentences about one group, malware or campaign, with the actor's name replaced by "the actor" so the model must read the text rather than recall what it knows about APT29. Labels are the technique IDs MITRE assigned (average 3.9 per example, 52% sub-techniques, 266 distinct techniques).
* **No leakage.** Actors are split 60/10/30 into train/dev/test by hash. Only *train* actors' sentences are used to enrich the retrieval index; dev and test sentences never enter it.
* **Log set (14 scenarios).** Hand-written Sysmon / Windows Security / auth.log scenarios with benign noise mixed in (macro to PowerShell download, SSH brute force, AD password spraying, LSASS dump, PsExec, ransomware precursors, Linux cron persistence, and a benign day that should produce no findings). `examples/logs/generate.py` regenerates them.

See **[EVAL.md](EVAL.md)** for results and analysis.

## Limitations

* The report set is derived from ATT&CK procedure sentences, which are shorter and cleaner than real CTI reports, and its labels are incomplete: a sentence can show techniques MITRE did not tag, so measured precision is a lower bound.
* The log set is small and hand-written by the same author who wrote the log-vocabulary hints, so its numbers are optimistic and have wide confidence intervals. It is a smoke test for the log path, not a benchmark.
* BM25 is a deliberately simple retriever. Dense embeddings or a cross-encoder reranker are the obvious next step.
* Only ATT&CK Enterprise is covered (not ICS or Mobile).

## Data and licence

ATT&CK® data © The MITRE Corporation, used under the [ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). The data is downloaded at setup time and is not redistributed in this repository, except for the derived eval files in `eval/`. Code is MIT licensed.
