# Hybrid Host-Based MITRE ATT&CK Technique (TTP) Labeling Pipeline

A host-based endpoint telemetry research pipeline that combines an interpretable behavioral ML Bouncer, high-precision Windows Sysmon Sigma rules, and an evidence-grounded Gemini LLM to map malware activity onto MITRE ATT&CK techniques across unseen malware families.

## Overview & 3-Tier Hybrid Architecture

Mapping raw endpoint telemetry to MITRE ATT&CK techniques faces two classic bottlenecks: rule-based engines (Sigma) achieve high precision on known patterns yet miss novel or obfuscated malware, while sending raw logs directly to an LLM is cost-prohibitive and prone to hallucination. This pipeline solves both through a **3-tier hybrid detection funnel** evaluated on a strict family-disjoint split:

```text
Held-Out Sysmon Logs (160,315 rows, 12 unseen families)
   │
   ▼
Tier 1 — ML Bouncer (Random Forest, 2,596 behavioral + TF-IDF features)
   │  Filters 99.06% of background noise → 1,504 flagged rows (1,100 TP / 404 FP)
   ├──► Path A (Sigma Hit: 116 rows) ──► Keep Sigma ATT&CK TTPs directly (0 LLM calls)
   └──► Path B (Sigma Miss: 1,388 rows)
           │
           ▼
Tier 2 — Process-Tree Clusterer (68 coherent clusters, ≤ 25 deduped events/cluster)
           │
           ▼
Tier 3 — Evidence-Guided Gemini LLM + Programmatic Citation Verifier
           ├──► Filters 395 / 404 RF false positives as benign_fp (97.77%)
           └──► Recovers grounded ATT&CK TTPs for 5 / 5 Sigma-missed families (97.37% verified)
```

## Pipeline Stages (Stages 1–5 Complete, Stage 6 Planned)

| Stage | Script | Inputs → Outputs | Role | Status |
| --- | --- | --- | --- | --- |
| **Stage 1** | [`src/stage1_normalize.py`](src/stage1_normalize.py) | `data/raw/*.zip` → `stage1_sysmon_clean.parquet`, [`stage1_audit_report.json`](reports/stage1_audit_report.json) | Unify 77-col & 89-col Sysmon CSVs (promoting 16 `extra_fields` keys), drop `1,032` blank `event_id` rows, normalize timestamps/GUIDs, and deduplicate `2.92M` raw rows into `213,726` canonical events across `39` captures / `38` families. | Complete |
| **Stage 2** | [`src/stage2_process_lineage.py`](src/stage2_process_lineage.py) | `stage1_sysmon_clean.parquet` → `stage2_lineage.parquet`, [`stage2_lineage_report.json`](reports/stage2_lineage_report.json), [`stage2_root_seeds.csv`](reports/stage2_root_seeds.csv) | Reconstruct `(capture_name, hostname)` process trees (`134` root seeds) and assign 4-class `lineage_label`: `46,739` `malware_lineage`, `165,308` `benign_background`, `1,679` `unresolved`, `0` `injected_target`. | Complete |
| **Stage 3** | [`src/stage3_sigma_baseline.py`](src/stage3_sigma_baseline.py) | `stage2_lineage.parquet` + `data/sigma_rules/` → `stage3_sigma_labeled.parquet`, [`stage3_sigma_report.json`](reports/stage3_sigma_report.json) | Evaluate `1,876` official SigmaHQ Windows Sysmon YAML rules (`1,685` with ATT&CK tags); matches `807` total rows (`0.38%`) across `55` TTPs (`0.80%` `malware_lineage` recall, `0.21%` `benign_background` FPR; `17 / 38` families missed). | Complete |
| **Stage 4** | [`src/stage4_ml_bouncer.py`](src/stage4_ml_bouncer.py) | `stage3_sigma_labeled.parquet` → `best_bouncer_pipeline.joblib`, [`stage4_ml_report.json`](reports/stage4_ml_report.json), [`stage4_split_manifest.json`](reports/stage4_split_manifest.json) | Family-disjoint `StratifiedGroupKFold` Fold 0 split (`26` Train / `12` Test families; Train capped at `2,000` malware rows/family); benchmarks Logistic Regression, Random Forest, and LightGBM (`RandomForest` wins at `0.8397` F1, `0.9860` PR-AUC). | Complete |
| **Stage 5** | [`src/stage5_evidence_llm.py`](src/stage5_evidence_llm.py) | `stage4_test_predictions.parquet` + `stage3_sigma_labeled.parquet` → `stage5_llm_cache.jsonl`, [`stage5_ttp_predictions.csv`](reports/stage5_ttp_predictions.csv), [`stage5_hybrid_report.json`](reports/stage5_hybrid_report.json) | 2-path routing (`116` Sigma + `1,388` Path B clustered into `68` process trees), Gemini OpenAI-compatible TTP labeling with verbatim `evidence_quote` verification and resumable JSONL cache. | Complete |
| **Stage 6** | *Upcoming* | Stage 3–5 reports → final benchmark tables & figures | Cross-stage comparison charts, per-technique/family coverage visualizations, and final error analysis. | Planned |

## Key Results (Held-Out Test Set — 160,315 Sysmon Logs)

Evaluated on **12 unseen malware families** (`1,116` `malware_lineage` + `159,199` `benign_background` rows; `0` family overlap with Train).

### Tier 1 Bouncer vs. Sigma Baseline ([`reports/stage4_ml_report.json`](reports/stage4_ml_report.json))

| Model | Precision | Recall | F1 | ROC-AUC | PR-AUC | Benign FPR | Families Detected | Sigma-Missed Caught |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Sigma Baseline** | 0.3960 | 0.1057 | 0.1669 | 0.5523 | 0.0632 | 0.001131 | 7 / 12 | 0 / 5 |
| **Logistic Regression** | 0.6964 | 0.9866 | 0.8165 | **0.9972** | 0.9792 | 0.003015 | 12 / 12 | 5 / 5 |
| **Random Forest (Bouncer)** | **0.7314** | 0.9857 | **0.8397** | 0.9908 | **0.9860** | **0.002538** | **12 / 12** | **5 / 5** |
| **LightGBM** | 0.3381 | **0.9875** | 0.5038 | 0.9967 | 0.9591 | 0.013549 | 12 / 12 | 5 / 5 |

### Stage 5 Hybrid Funnel & Grounded LLM Results ([`reports/stage5_hybrid_report.json`](reports/stage5_hybrid_report.json))

| Metric | Result | Details |
| --- | --- | --- |
| **Funnel Compression** | `160,315` → `1,504` → `68` clusters | `1,504` RF-flagged rows (`1,100` TP / `404` FP) routed to `116` Path A (Sigma) + `1,388` Path B (`68` process-tree clusters, `68` total LLM calls) |
| **LLM False-Positive Filtering** | **395 / 404 (97.77%)** | Reclassified `395` RF benign FPs as `benign_fp`, cutting total false alarms across `160,315` logs down to **`9`** |
| **LLM TP Preservation** | **902 / 984 (91.67%)** | Preserved `902` Path B malware rows, yielding **`1,018`** total caught malicious rows (`116` Sigma + `902` LLM) |
| **Programmatic Grounding Verification** | **37 / 38 (97.37%)** | Malicious LLM clusters passing automated `evidence_row_ids`, verbatim `evidence_quote`, and `^T\d{4}(\.\d{3})?$` validation |
| **Sigma-Missed Families Recovered** | **5 / 5 (100%)** | Recovered ATT&CK TTPs for all 5 unseen families missed by Sigma (`gm2`, `grunt`, `pterodo`, `qakbot`, `shared_apt_goad_12`) |

Stage 5 ran via the Gemini OpenAI-compatible API (`gemini-3.5-flash-lite` in the full cached run; `.env.example` defaults to `gemini-3.8-flash`) with incremental JSONL caching in `data/processed/stage5_llm_cache.jsonl`.

## Repository Structure

```text
.
├── data/                             # Gitignored local datasets, rules, models & LLM cache
│   ├── raw/                          # Raw Sysmon archive (test-20260804T033433Z-1-001.zip)
│   ├── processed/                    # Stage 1–3 Parquets & Stage 5 stage5_llm_cache.jsonl
│   ├── models/                       # Stage 4 best_bouncer_pipeline.joblib & test predictions
│   └── sigma_rules/                  # Cloned SigmaHQ/sigma rules/windows/
├── reports/                          # Tracked audit JSONs, manifests, and prediction CSVs
│   ├── stage1_audit_report.json
│   ├── stage1_file_manifest.csv
│   ├── stage2_lineage_report.json
│   ├── stage2_root_seeds.csv
│   ├── stage3_sigma_report.json
│   ├── stage3_ttp_distribution.csv
│   ├── stage4_split_manifest.json
│   ├── stage4_ml_report.json
│   ├── stage4_test_family_comparison.csv
│   ├── stage5_hybrid_report.json
│   └── stage5_ttp_predictions.csv
├── sample_resources/                 # Reference scripts and literature
├── src/                              # Pipeline source code
│   ├── stage1_normalize.py
│   ├── stage2_process_lineage.py
│   ├── stage3_sigma_baseline.py
│   ├── stage4_ml_bouncer.py
│   └── stage5_evidence_llm.py
├── .env.example                      # Gemini API config template (real .env is gitignored)
├── .gitignore                        # Ignores data/, *.zip, *.parquet, *.joblib, .env
├── README.md
└── requirements.txt
```

## Quickstart & Usage

```bash
# 1. Install dependencies and configure Gemini credentials
pip install -r requirements.txt
cp .env.example .env   # Windows PowerShell: Copy-Item .env.example .env
# Edit .env and set LLM_API_KEY=<your_gemini_api_key>

# 2. Run Stages 1–4
python src/stage1_normalize.py
python src/stage2_process_lineage.py
python src/stage3_sigma_baseline.py
python src/stage4_ml_bouncer.py

# 3. Run Stage 5 (Evidence-Guided Gemini LLM TTP Mapper)
python src/stage5_evidence_llm.py --dry-run
python src/stage5_evidence_llm.py --limit 5 --sleep 6.0
python src/stage5_evidence_llm.py --model gemini-3.5-flash-lite --sleep 6.0
```

## Roadmap

- **Stage 6 (Upcoming):** Generate cross-stage evaluation benchmark tables, recall/precision/FPR comparison visuals (Sigma-Only vs. ML Bouncer vs. Hybrid Pipeline), and per-family/per-technique error-analysis charts from the Stage 3–5 reports.
 