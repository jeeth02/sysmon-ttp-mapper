# Hybrid Host-Based MITRE ATT&CK Technique (TTP) Labeling Pipeline

A host-based endpoint telemetry research pipeline that combines high-precision Windows Sysmon Sigma rules with a multi-label machine learning model to map malware behaviors onto MITRE ATT&CK techniques, including generalization to unseen malware families.

## Repository Structure

```text
.
├── data/                   # Gitignored local datasets
│   ├── raw/                # Raw Sysmon archive (test-20260804T033433Z-1-001.zip)
│   └── processed/          # Unified Parquet outputs (stage1_sysmon_clean.parquet)
├── reports/                # Tracked audit JSONs, manifests, and evaluation tables
├── sample_resources/       # Reference scripts and literature
├── src/                    # Pipeline source code
│   └── stage1_normalize.py # Stage 1 schema unification, cleaning & deduplication
├── .gitignore
├── README.md
└── requirements.txt
```

## 6-Stage Research Pipeline

| Stage | Name | Description | Status |
| --- | --- | --- | --- |
| **Stage 1** | Schema Unification & Cleaning | Align 77-column and 89-column Sysmon CSVs (promoting structured `extra_fields`), drop blank `event_id` rows, normalize timestamps/GUIDs, and deduplicate exact intra-/cross-file repeats into Parquet. | Complete |
| **Stage 2** | Process-Lineage Labeling | Reconstruct parent-child trees (`process_guid`, `parent_process_guid`, plus `source_process_guid` / `target_process_guid` for Event IDs 8 & 10) and propagate `process_lineage_label`. | Planned |
| **Stage 3** | Host-Based Sigma Baseline | Run Sysmon Sigma rules across malicious rows to produce initial ATT&CK technique tags and measure baseline rule coverage. | Planned |
| **Stage 4** | Train/Test Split, Silver & Gold Sets | Family-disjoint split; construct automated Silver training labels and a manually verified Gold benchmark set on unseen families. | Planned |
| **Stage 5** | ML Model & Hybrid Pipeline | Train multi-label classifier (`LightGBM` / `XGBoost`) on Silver Set features and wire behind Sigma rules in a Hybrid labeller. | Planned |
| **Stage 6** | Unseen-Family Evaluation | Benchmark Sigma-Only, ML-Only, and Hybrid (Sigma + ML) on the held-out Gold Test Set (Precision, Recall, Macro-F1, Micro-F1). | Planned |

## Stage 1 Dataset Summary

- **Raw input:** `52` normalized Sysmon CSV files (`2,921,203` raw rows) in `data/raw/test-20260804T033433Z-1-001.zip`
- **Cleaned output:** `213,726` canonical rows × `96` columns (`3.14 MB` Zstd Parquet in `data/processed/stage1_sysmon_clean.parquet`)
- **Coverage:** `39` non-empty captures across `38` distinct malware family labels
- **Cleaning & Deduplication:**
  - Dropped `1,032` blank `event_id` rows (including `100%` of `heodo_norm.csv` and `formbook_norm.csv`).
  - Removed `953,408` intra-file exact duplicates (e.g., `kalambur_norm.csv` 2× duplication) and `1,753,037` cross-file duplicates (including `12` identical `234,955`-row captures collapsed into `shared_apt_goad_12`, and cumulative `QakBot` ⊂ `brambul` ⊂ `systembc` overlap).
  - Normalized timestamps to UTC (`0` nulls), stripped/lowercased GUIDs, and promoted `SourceProcessGuid` / `TargetProcessGuid` for all `62` Event ID 8 (`CreateRemoteThread`) rows.

See [`reports/stage1_audit_report.json`](reports/stage1_audit_report.json) and [`reports/stage1_file_manifest.csv`](reports/stage1_file_manifest.csv) for per-file statistics.

## Quickstart

```bash
pip install -r requirements.txt
python src/stage1_normalize.py
```
