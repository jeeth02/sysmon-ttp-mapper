# Hybrid Host-Based MITRE ATT&CK Technique (TTP) Labeling Pipeline

An end-to-end host-based endpoint telemetry framework that combines behavioral machine learning, deterministic Windows Sysmon Sigma rules, and evidence-grounded Large Language Model (LLM) inference to detect malicious process activity and map adversary behaviors to MITRE ATT&CK techniques across previously unseen malware families.

---

## System Architecture

Rule-based endpoint detection systems such as Sigma provide high precision on documented attack patterns but exhibit low recall on novel, obfuscated, or slightly modified malware variants. Conversely, evaluating raw endpoint logs directly with an LLM is computationally prohibitive at scale and susceptible to ungrounded hallucination. To resolve both bottlenecks, this pipeline implements a **three-tier hybrid funnel**:

1. **Tier 1 — Behavioral ML Bouncer (Random Forest):** Filters high-volume Windows Sysmon background telemetry using leak-free structural and TF-IDF behavioral features, isolating suspicious candidate events while discarding `99.06%` of benign host activity.
2. **Tier 2 — Deterministic Rule Routing (SigmaHQ):** Matches known malicious patterns via compiled Windows Sysmon Sigma rules (`Path A`), assigning verified MITRE ATT&CK technique IDs immediately at zero LLM cost.
3. **Tier 3 — Process-Tree Clustering & Evidence-Guided LLM (`Path B`):** Groups rule-missed candidate events into coherent parent-child process trees, selects up to `25` deduplicated representative events per cluster, and queries Gemini with a strict JSON schema requiring verbatim log citations verified programmatically.

---

## Complete End-to-End Workflow

### 1. Telemetry Normalization and Schema Unification
* **Multi-Schema Ingestion:** Parses `52` normalized Windows Sysmon CSV captures (`2,921,203` raw rows) spanning heterogeneous `77`-column and `89`-column Velociraptor exports onto a single unified `96`-column canonical Parquet schema.
* **Structured Field Promotion:** Extracts and promotes `16` structured JSON attributes from `extra_fields` into top-level columns when empty—including registry event types, DNS query status, IPv6/port metadata, logon GUIDs, `SubjectLogonId`, `PreviousCreationUtcTime`, and `SourceProcessGuid` / `TargetProcessGuid` (recovering complete process identifiers for all `62` Event ID `8` `CreateRemoteThread` rows).
* **Data Cleaning & Canonicalization:** Discards `1,032` corrupted rows containing blank `event_id` values (including `100%` of `heodo` and `formbook`), standardizes mixed timestamps to UTC (`0` null timestamps), casts numeric and boolean fields, and normalizes all Sysmon GUIDs to lowercase without braces.
* **Multi-Level Deduplication:** Eliminates `953,408` intra-file exact duplicates (e.g., `2×` duplication in `kalambur`) and `1,753,037` cross-file duplicates—collapsing `12` byte-identical `234,955`-row captures into a single canonical capture (`shared_apt_goad_12`) and resolving cumulative VM snapshot overlap (`qakbot` ⊂ `brambul` ⊂ `systembc`). The cleaned corpus comprises **`213,726` canonical events** across `39` non-empty captures and `38` distinct malware families covering `21` Sysmon Event IDs.

### 2. Process-Lineage Reconstruction and Attribution
* **Directed Process-Graph Construction:** Reconstructs parent-child execution trees per `(capture_name, hostname)` using normalized `parent_process_guid` → `process_guid` links from Sysmon Event ID `1` (`ProcessCreate`), and attaches all corresponding non-creation events (network, file, registry, DNS, image load, named pipes, raw disk access, process access, and remote thread events) to their owning `process_guid`.
* **Root Seeding & Allowlisting:** Seeds root malware processes using family/capture identifiers, non-OS drop directories, Windows-root/masqueraded payloads, and suspicious living-off-the-land binary (LOLBin) executions, while strictly excluding core Windows/Active Directory infrastructure and analysis tools (`sysmon64.exe`, `svchost.exe`, `lsass.exe`, `DismHost.exe`, `OneDrive`, `ProcessMonitorPortable`, `7-Zip`, `Wireshark`). Strict family-name and drop-path seeding is enforced on `shared_apt_goad_12`.
* **Four-Class Attribution:** Propagates labels down `134` minimal top-level root seeds across `37` of `38` families (`brambul` contains `0` malware execution events after deduplicating `qakbot`), partitioning all `213,726` events into `malware_lineage` (`46,739` / `21.87%`), `injected_target` (`0` / `0.00%`, as no Event ID `8`/`10` rows originated from a `malware_lineage` source), `benign_background` (`165,308` / `77.35%`), and `unresolved` (`1,679` / `0.79%`).

### 3. Rule-Based Detection Baseline (SigmaHQ)
* **Official Ruleset Compilation:** Loads and compiles `1,876` official Windows Sysmon-compatible SigmaHQ YAML rules (`1,685` carrying explicit `attack.tXXXX` tags) across `20` active Sysmon Event IDs, supporting full Sigma modifiers (`contains`, `startswith`, `endswith`, `all`, `re`, `windash`, `base64offset`, `cidr`, `fieldref`) and recursive boolean condition parsing.
* **Telemetry Field Alignment:** Maps Sigma field names to normalized Parquet columns, converts decimal `granted_access` masks to native hexadecimal (`0x...`) for `process_access` matching, and synthesizes combined `MD5`/`SHA256`/`IMPHASH` strings for hash-based rules.
* **Baseline Quantification:** Establishes that Sigma achieves very low benign false positives (`0.21%` on `benign_background`) with `55` distinct MITRE ATT&CK techniques detected, but yields only `0.80%` `malware_lineage` row recall (`376 / 46,739`) and misses `17 / 38` malware families entirely.

### 4. Leak-Free Behavioral Classification (ML Bouncer)
* **Family-Disjoint Evaluation Split:** Filters out `1,679` `unresolved` events and applies `StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)` grouped by `family_name` (Fold 0), ensuring `0` family overlap between training (`26` families) and held-out evaluation (`12` unseen families: `7` Sigma-detected and `5` Sigma-missed). Within training only, `malware_lineage` events are capped at `2,000` per family (`10,262` training rows total); the `160,315`-row held-out evaluation set remains completely unaltered.
* **Zero-Leakage Feature Engineering:** Excludes all family/capture identifiers, hostnames, lineage labels, Sigma columns, timestamps, and GUIDs. Constructs `2,596` purely behavioral features:
  * *Structural & Numeric:* Event ID indicators, destination port, protocol, `initiated`, `integrity_level`, non-system path indicator (`is_non_system_path`), LOLBin and script-engine flags, encoded-command indicators, network/registry target flags, command-line length, and Shannon entropy.
  * *Normalized Text (TF-IDF):* Word and bigram TF-IDF vectorizers fit strictly on the training set across `image`, `parent_image`, `command_line`, `target_filename`, `target_object`, and `query_name`, normalizing 32/64-character hex hashes and GUIDs to prevent family-specific hash memorization.
* **Model Selection:** Trains balanced Logistic Regression, Random Forest, and LightGBM classifiers and benchmarks each against the Sigma baseline, selecting **Random Forest** as the Tier 1 Bouncer based on F1 (`0.8397`) and PR-AUC (`0.9860`).

### 5. Process-Tree Clustering and Evidence-Guided TTP Mapping
* **Dual-Path Routing:** Routes the `1,504` held-out events flagged by the Random Forest Bouncer (`1,100` true positives, `404` benign false positives):
  * **Path A (`116` rows):** Events already matched by SigmaHQ retain Sigma's MITRE ATT&CK technique IDs directly without invoking the LLM.
  * **Path B (`1,388` rows):** Events missed by Sigma are grouped into coherent process trees by walking Event ID `1` `process_guid` → `parent_process_guid` ancestry strictly from raw telemetry (halting upward traversal at ubiquitous OS shells such as `System`, `explorer.exe`, `svchost.exe`, and `services.exe`), producing **`68` deterministic, label-pure process-tree clusters**.
* **Cluster Compaction:** Deduplicates identical events within each cluster and selects up to `25` diverse representative events across Event IDs, prioritizing rows with populated command lines, network destinations, file paths, registry objects, and DNS queries.
* **Evidence-Guided Gemini Inference & Grounding Verification:** Evaluates each cluster via the Gemini OpenAI-compatible API (`temperature=0.0`, strict JSON output, `gemini-3.5-flash-lite` with incremental JSONL caching and exponential-backoff retries). The analyst prompt requires rejecting benign administrative activity as `benign_fp` (`techniques: []`) and returning `evidence_row_ids` plus a verbatim `evidence_quote` for every MITRE ATT&CK technique. A programmatic verifier checks `row_id` membership, case-insensitive verbatim quote occurrence in the serialized cluster log text, and `^T\d{4}(\.\d{3})?$` formatting.

---

## Experimental Results & Comparative Evaluation

All metrics below are measured on the **held-out evaluation set of `160,315` Sysmon events across `12` unseen malware families** (`1,116` `malware_lineage` rows and `159,199` `benign_background` rows).

### 1. Tier 1 Detection Comparison: Sigma Baseline vs. ML Models

| Model | Precision | Recall | F1 | ROC-AUC | PR-AUC | Benign FPR | Families Detected | Sigma-Missed Families Caught |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Sigma Baseline** | 0.3960 | 0.1057 | 0.1669 | 0.5523 | 0.0632 | 0.001131 | 7 / 12 | 0 / 5 |
| **Logistic Regression** | 0.6964 | 0.9866 | 0.8165 | **0.9972** | 0.9792 | 0.003015 | 12 / 12 | 5 / 5 |
| **Random Forest (Bouncer)** | **0.7314** | 0.9857 | **0.8397** | 0.9908 | **0.9860** | **0.002538** | **12 / 12** | **5 / 5** |
| **LightGBM** | 0.3381 | **0.9875** | 0.5038 | 0.9967 | 0.9591 | 0.013549 | 12 / 12 | 5 / 5 |

### 2. End-to-End Hybrid Funnel & LLM Grounding Performance

| Evaluation Metric | Result | Operational Impact |
| --- | ---: | --- |
| **Telemetry Noise Compression** | `160,315` → `1,504` → `68` clusters | `99.06%` of benign background rows filtered before LLM analysis; `116` events resolved via Path A (Sigma) and `1,388` Path B events compressed into `68` API calls |
| **LLM False-Positive Filtering** | **395 / 404 (97.77%)** | Reclassified `395` Random Forest false positives as `benign_fp`, reducing total false alarms across `160,315` logs to **`9` rows (`0.0056%` final FPR)** |
| **LLM True-Positive Preservation** | **902 / 984 (91.67%)** | Retained `902` Path B malware rows alongside `116` Path A Sigma hits (**`1,018 / 1,116` = `91.22%` end-to-end recall** vs. `10.57%` for Sigma alone) |
| **Programmatic Grounding Verification** | **37 / 38 (97.37%)** | Malicious LLM clusters passing automated `evidence_row_ids`, verbatim `evidence_quote`, and MITRE ATT&CK ID format checks |
| **Unseen Sigma-Missed Family Recovery** | **5 / 5 (100.0%)** | Recovered grounded MITRE ATT&CK techniques for every unseen family missed completely by Sigma (`gm2`, `grunt`, `pterodo`, `qakbot`, `shared_apt_goad_12`) |

### 3. Per-Family Coverage & MITRE ATT&CK Recovery (12 Held-Out Families)

| Family | Sigma Status | Malware Rows | RF Flagged | Path A (Sigma) | Path B (LLM) | Recovered ATT&CK Techniques (Sigma + LLM) |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `gm2` | Sigma-Missed | 56 | 56 | 0 | 56 | `T1071.001` |
| `grunt` | Sigma-Missed | 142 | 142 | 0 | 142 | `T1071.001`, `T1562.001` |
| `pterodo` | Sigma-Missed | 3 | 3 | 0 | 3 | `T1071.001` |
| `qakbot` | Sigma-Missed | 22 | 10 | 0 | 10 | `T1055` |
| `shared_apt_goad_12` | Sigma-Missed | 179 | 582* | 0 | 582* | `T1083` *(plus `394 / 403` benign FPs filtered)* |
| `badnews` | Sigma-Detected | 365 | 365 | 1 | 364 | `T1016`, `T1071.001`, `T1204.002`, `T1590` |
| `badrabbit` | Sigma-Detected | 180 | 178 | 104 | 74 | `T1053.005`, `T1059`, `T1059.003`, `T1204.002`, `T1218.011`, `T1529` |
| `chinotto` | Sigma-Detected | 121 | 120 | 2 | 118 | `T1059`, `T1059.003`, `T1071.001`, `T1204`, `T1547.001` |
| `gstealer` | Sigma-Detected | 26 | 26 | 1 | 25 | `T1059.003`, `T1071.001`, `T1590` |
| `konnirat` | Sigma-Detected | 3 | 3 | 1 | 2 | `T1218.003`, `T1548.002` |
| `potprtya` | Sigma-Detected | 14 | 14 | 6 | 8 | `T1021`, `T1036.003`, `T1053.005`, `T1218.011`, `T1569`, `T1588.002` |
| `valleyrat` | Sigma-Detected | 5 | 5 | 1 | 4 | `T1036`, `T1204.002` |

*\*Note: For `shared_apt_goad_12`, the Random Forest Bouncer flagged `179 / 179` (`100%`) true malicious rows along with `403` benign background rows out of `157,985` (`0.255%` benign FPR); the LLM filter subsequently reclassified `394 / 403` of those benign rows as `benign_fp`, leaving `9` benign false positives across the entire `159,199`-row benign evaluation set.*
