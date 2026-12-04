# Hybrid Host-Based MITRE ATT&CK Technique (TTP) Labeling Pipeline

A host-based endpoint telemetry research pipeline that combines high-precision Windows Sysmon Sigma rules with a multi-label machine learning model to map malware behaviors onto MITRE ATT&CK techniques, including generalization to unseen malware families.

## Repository Structure

```text
.
├── data/                         # Gitignored local datasets
│   ├── raw/                      # Raw Sysmon archive (test-20260804T033433Z-1-001.zip)
│   └── processed/                # Unified Parquet outputs (stage1_sysmon_clean.parquet, stage2_lineage.parquet)
├── reports/                      # Tracked audit JSONs, manifests, and evaluation tables
│   ├── stage1_audit_report.json
│   ├── stage1_file_manifest.csv
│   ├── stage2_lineage_report.json
│   └── stage2_root_seeds.csv
├── sample_resources/             # Reference scripts and literature
├── src/                          # Pipeline source code
│   ├── stage1_normalize.py       # Stage 1: schema unification, cleaning & deduplication
│   └── stage2_process_lineage.py # Stage 2: process tree reconstruction & 4-class attribution
├── .gitignore
├── README.md
└── requirements.txt
```

## 6-Stage Research Pipeline

| Stage | Name | Description | Status |
| --- | --- | --- | --- |
| **Stage 1** | Schema Unification & Cleaning | Align 77-column and 89-column Sysmon CSVs (promoting 16 structured keys from `extra_fields`), drop blank `event_id` rows, normalize timestamps/GUIDs, and deduplicate exact intra-/cross-file repeats into Parquet. | Complete |
| **Stage 2** | Process-Lineage Labeling | Reconstruct directed `(capture_name, hostname)` process trees (`parent_process_guid` → `process_guid`, plus `source_process_guid` / `target_process_guid` for Event IDs 8 & 10) and assign 4-class `lineage_label`, `root_malware_guid`, `lineage_depth`, and `lineage_reason`. | Complete |
| **Stage 3** | Host-Based Sigma Baseline | Run Sysmon Sigma rules across `malware_lineage` rows to produce initial ATT&CK technique tags and measure baseline rule coverage. | Planned |
| **Stage 4** | Train/Test Split, Silver & Gold Sets | Family-disjoint split; construct automated Silver training labels and a manually verified Gold benchmark set on unseen families. | Planned |
| **Stage 5** | ML Model & Hybrid Pipeline | Train multi-label classifier (`LightGBM` / `XGBoost`) on Silver Set features and wire behind Sigma rules in a Hybrid labeller. | Planned |
| **Stage 6** | Unseen-Family Evaluation | Benchmark Sigma-Only, ML-Only, and Hybrid (Sigma + ML) on the held-out Gold Test Set (Precision, Recall, Macro-F1, Micro-F1). | Planned |

## Stage 1 Dataset Summary

- **Raw input:** `52` normalized Sysmon CSV files (`2,921,203` raw rows) in `data/raw/test-20260804T033433Z-1-001.zip` (`41` files with `77` columns; `11` files with `89` columns).
- **Cleaned output:** `213,726` canonical rows × `96` columns (`3.14 MB` Zstd Parquet in `data/processed/stage1_sysmon_clean.parquet`).
- **Capture & family coverage:** `39` non-empty captures spanning `38` distinct `family_name` labels (`21` Sysmon Event IDs represented, led by Event 12: `87,590`, Event 3: `53,566`, Event 13: `26,220`, Event 7: `22,120`, Event 10: `10,077`, Event 11: `6,236`, Event 1: `2,818`, Event 22: `2,543`).
- **Schema unification & normalization:**
  - Unified `77`-column and `89`-column schemas onto a single canonical `96`-column Parquet schema (`90` normalized Sysmon fields + `6` provenance/dedup metadata columns).
  - Promoted `16` structured JSON keys from `extra_fields` into canonical columns when empty—including the `12` schema-difference fields (`creation_utc_time`, `registry_event_type`, `query_status`, `fqdn`, `velociraptor_flow_id`, `logon_guid`, `terminal_session_id`, `source_hostname`, `source_is_ipv6`, `dest_is_ipv6`, `source_port_name`, `dest_port_name`), `SubjectLogonId` → `logon_id`, `PreviousCreationUtcTime`, and `SourceProcessGuid` / `TargetProcessGuid` (recovering GUIDs for all `62` Event ID 8 rows).
  - Normalized timestamps into `timestamp_utc` (`0` nulls), cast numeric/boolean fields, and standardized GUIDs to lowercase without braces.
- **Cleaning & deduplication:**
  - Dropped `1,032` corrupted rows with blank `event_id` (including `100%` of `heodo_norm.csv` [`176` rows] and `formbook_norm.csv` [`18` rows], plus `398` non-Sysmon rows each in `MagicRatLogs_norm.csv` and `Lazarus_norm.csv`).
  - Removed `953,408` exact intra-file duplicates (e.g., `kalambur_norm.csv` was duplicated 2×: `87,124` → `43,562`; `plugx_norm (1).csv`: `75,715` intra-file duplicates).
  - Removed `1,753,037` exact cross-file duplicates: collapsed `12` byte-equivalent `234,955`-row captures (`plugx`, `zebroxy`, `qusarrat`, `stonefly`, `phantomnet`, `gamaraedon`, `agent_tesla`, `flagpro`, `blindeagle`, `darktrack`, `wellmess`, `rokrat`) into `shared_apt_goad_12` (`159,237` unique rows), and deduplicated cumulative VM overlap (`QakBot` ⊂ `brambul` ⊂ `systembc`).

See [`reports/stage1_audit_report.json`](reports/stage1_audit_report.json) and [`reports/stage1_file_manifest.csv`](reports/stage1_file_manifest.csv) for per-file metrics.

## Stage 2 Process-Lineage Summary

- **Output dataset:** `data/processed/stage2_lineage.parquet` (`213,726` rows × `100` columns, `2.73 MB` Zstd Parquet) preserving all `96` Stage 1 columns plus `lineage_label`, `root_malware_guid`, `lineage_depth`, and `lineage_reason`.
- **Root seeding & graph reconstruction:**
  - Built directed `parent_process_guid` → `process_guid` trees from Event ID `1` per `(capture_name, hostname)` and attached all owning Sysmon events by `process_guid`.
  - Detected **`134` minimal top-level root malware seeds** across `37` of `38` families using family tokens, non-OS drop paths, Windows-root/masqueraded payloads, and suspicious LOLBin execution patterns while excluding known OS/lab tooling (`sysmon64.exe`, `svchost.exe`, `DismHost.exe`, `OneDrive*`, `ProcessMonitorPortable.exe`, `7z2600-x64.exe`, `Wireshark.exe`, etc.).
  - Applied strict seeding on `shared_apt_goad_12` (`179` `malware_lineage` rows from `30829f...exe`, `157,985` `benign_background`, `1,073` `unresolved`).
- **4-class attribution breakdown (`213,726` rows):**

| `lineage_label` | Row Count | Percentage | Notes |
| --- | ---: | ---: | --- |
| `malware_lineage` | 46,739 | 21.87% | Root malware seeds, spawned child trees, and owned Sysmon events |
| `injected_target` | 0 | 0.00% | No Event ID `8` or `10` rows were initiated by a `malware_lineage` `source_process_guid` |
| `benign_background` | 165,308 | 77.35% | Unlinked processes in standard `C:\Windows\`, `C:\Program Files\`, or `System` paths |
| `unresolved` | 1,679 | 0.79% | Orphaned/missing-GUID events or non-system lab utilities (`Procmon64`, `7z2600-x64`, `DismHost`, `OneDrive`) |

- **Zero-malware capture:** Only `brambul` (`1,202` rows: `1,190` `benign_background`, `12` `unresolved`) had `0` `malware_lineage` rows, as its capture only contains lab DC configuration commands after deduplicating `QakBot`.

See [`reports/stage2_lineage_report.json`](reports/stage2_lineage_report.json) and [`reports/stage2_root_seeds.csv`](reports/stage2_root_seeds.csv) for full per-family breakdowns and root seeds.

## Quickstart

```bash
pip install -r requirements.txt
python src/stage1_normalize.py
python src/stage2_process_lineage.py
```
