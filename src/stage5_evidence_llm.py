"""
Stage 5: Evidence-Guided LLM TTP Mapper (Hybrid Sigma + Random Forest + Gemini API).

Routes held-out Test rows flagged by the Stage 4 Random Forest Bouncer
(pred_randomforest == 1) through two paths:
  - Path A (Sigma Hit): keep Stage 3 Sigma MITRE ATT&CK technique IDs directly (0 LLM calls).
  - Path B (Sigma Miss): group into coherent process-tree clusters, compact to <= 25
    representative Sysmon events per cluster, invoke the Gemini OpenAI-compatible API
    with strict evidence-grounded JSON output, verify citations programmatically,
    cache incrementally to JSONL, and produce unified row-level + family-level reports.

Outputs:
  - data/processed/stage5_llm_cache.jsonl (resumable per-cluster cache)
  - reports/stage5_ttp_predictions.csv
  - reports/stage5_hybrid_report.json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pandas as pd
from dotenv import load_dotenv
from openai import (
    APIConnectionError,
    APIError,
    APITimeoutError,
    InternalServerError,
    OpenAI,
    RateLimitError,
)

DEFAULT_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai/"
DEFAULT_MODEL = "gemini-3.8-flash"
MAX_CLUSTER_EVENTS = 25
TTP_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

# Ubiquitous Windows parent/session launcher processes where upward tree merging stops
STOP_PARENTS = {
    "system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "svchost.exe",
    "lsass.exe",
    "explorer.exe",
    "userinit.exe",
    "runtimebroker.exe",
    "wmiprvse.exe",
    "taskmgr.exe",
    "cleanmgr.exe",
    "sihost.exe",
}

SYSTEM_PROMPT = """You are a senior SOC threat analyst mapping Windows Sysmon process trees to MITRE ATT&CK.

Analyze the provided Sysmon telemetry cluster and return a single strict JSON object matching this exact schema:
{
  "cluster_id": "string",
  "verdict": "malicious | benign_fp",
  "techniques": [
    {
      "technique_id": "T1059.001",
      "technique_name": "PowerShell",
      "tactic": "Execution",
      "evidence_row_ids": [123, 124],
      "evidence_quote": "exact verbatim substring copied from the provided log fields"
    }
  ],
  "confidence": 0.85,
  "reasoning": "1-2 sentence analyst explanation grounded strictly in the observed telemetry."
}

Rules:
1. If the cluster reflects normal Windows OS or benign administrative activity (a Random Forest false positive), set "verdict": "benign_fp" and "techniques": [].
2. Use only valid MITRE ATT&CK Enterprise technique or sub-technique IDs (e.g., T1059, T1059.001, T1071.001).
3. Every evidence_row_id MUST match an integer row_id shown in the cluster events.
4. Every evidence_quote MUST be copied verbatim from the provided log text for this cluster. Never fabricate commands, paths, IPs, domains, or row IDs.
5. Return ONLY valid JSON with no extra commentary."""


@dataclass
class ClusterPayload:
    cluster_id: str
    family_name: str
    tree_key: str
    all_row_uids: list[int]
    tp_count: int
    fp_count: int
    selected_row_uids: list[int]
    serialized_text: str


def _clean_val(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, float):
        if pd.isna(val):
            return ""
        return str(int(val)) if val.is_integer() else str(val)
    s = str(val).strip()
    return "" if s in ("", "None", "nan", "NaT") else s


def load_test_with_telemetry(pred_path: Path, stage3_path: Path) -> pd.DataFrame:
    """Load Stage 4 Test predictions and join full Sysmon telemetry from Stage 3."""
    pred_df = pd.read_parquet(pred_path)
    s3_cols = [
        "row_uid",
        "hostname",
        "timestamp_utc",
        "process_guid",
        "parent_process_guid",
        "parent_image",
        "source_image",
        "source_process_guid",
        "dst_ip",
        "dst_port",
        "dest_hostname",
        "protocol",
        "initiated",
        "target_filename",
        "target_object",
        "query_name",
        "image_loaded",
        "pipe_name",
        "details",
    ]
    s3_df = pd.read_parquet(stage3_path, columns=s3_cols)
    merged = pred_df.merge(s3_df, on="row_uid", how="left")
    return merged


def build_event1_parent_lookup(stage3_path: Path, test_captures: set[str]) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    """Build Event 1 process_guid -> parent_process_guid map strictly from raw telemetry."""
    s3_e1 = pd.read_parquet(
        stage3_path,
        columns=["capture_name", "event_id", "process_guid", "parent_process_guid", "image", "parent_image"],
    )
    e1 = s3_e1[(s3_e1["capture_name"].isin(test_captures)) & (s3_e1["event_id"] == 1)]
    parent_of: dict[str, str] = {}
    img_of: dict[str, str] = {}
    par_img_of: dict[str, str] = {}
    for row in e1.to_dict("records"):
        pg = _clean_val(row["process_guid"])
        ppg = _clean_val(row["parent_process_guid"])
        if pg:
            img_of[pg] = _clean_val(row["image"]).lower().rsplit("\\", 1)[-1]
            if ppg and ppg != pg:
                parent_of[pg] = ppg
                par_img_of[pg] = _clean_val(row["parent_image"]).lower().rsplit("\\", 1)[-1]
    return parent_of, img_of, par_img_of


def resolve_cluster_key(
    row: dict[str, Any],
    parent_of: dict[str, str],
    img_of: dict[str, str],
    par_img_of: dict[str, str],
) -> str:
    """Resolve deterministic process-tree cluster key without using ground-truth labels."""
    pg = _clean_val(row.get("process_guid"))
    ppg = _clean_val(row.get("parent_process_guid"))

    if pg:
        cur = pg
        seen = {cur}
        while cur in parent_of:
            par = parent_of[cur]
            if par in seen:
                break
            par_img = img_of.get(par) or par_img_of.get(cur, "")
            if not par_img or par_img in STOP_PARENTS:
                break
            seen.add(par)
            cur = par
        return f"guid:{cur}"

    if ppg:
        return f"pguid:{ppg}"

    pimg = _clean_val(row.get("parent_image")).lower()
    img = _clean_val(row.get("image")).lower()
    return f"img:{pimg}|{img}"


def select_representative_events(group_df: pd.DataFrame, max_events: int = MAX_CLUSTER_EVENTS) -> pd.DataFrame:
    """Deduplicate repeated identical events and select up to max_events diverse rows."""
    work = group_df.copy()
    dedup_cols = []
    for col in ("image", "command_line", "target_filename", "target_object", "dst_ip", "dst_port", "query_name", "image_loaded", "pipe_name"):
        dcol = f"_d_{col}"
        work[dcol] = work[col].map(_clean_val)
        dedup_cols.append(dcol)

    dedup = work.sort_values(["timestamp_utc", "row_uid"]).drop_duplicates(
        subset=["event_id"] + dedup_cols,
        keep="first",
    )

    if len(dedup) <= max_events:
        return dedup

    # Score informativeness: prioritize non-empty command_line, destination_ip, target_filename, target_object, query_name
    rich_cols = ("command_line", "dst_ip", "target_filename", "target_object", "query_name", "image_loaded", "pipe_name")
    dedup = dedup.copy()
    dedup["_rich_score"] = sum((dedup[c].map(_clean_val) != "").astype(int) for c in rich_cols)

    # Round-robin across distinct Event IDs, picking highest-richness events first
    buckets: dict[int, list[int]] = {}
    for eid, grp in dedup.groupby("event_id", sort=True):
        sorted_grp = grp.sort_values(["_rich_score", "timestamp_utc", "row_uid"], ascending=[False, True, True])
        buckets[int(eid)] = sorted_grp.index.tolist()

    selected_indices: list[int] = []
    eid_order = sorted(buckets.keys())
    while len(selected_indices) < max_events and any(buckets.values()):
        for eid in eid_order:
            if buckets[eid]:
                selected_indices.append(buckets[eid].pop(0))
                if len(selected_indices) >= max_events:
                    break

    return dedup.loc[selected_indices].sort_values(["timestamp_utc", "row_uid"])


def serialize_cluster_events(cluster_id: str, family_name: str, events_df: pd.DataFrame, total_rows: int) -> str:
    """Format compact, token-efficient log text containing only non-empty fields."""
    lines = [
        f"Cluster ID: {cluster_id}",
        f"Total flagged events in cluster: {total_rows} (showing {len(events_df)} representative deduplicated events)",
        "Events:",
    ]
    field_map = [
        ("timestamp", "timestamp_utc"),
        ("image", "image"),
        ("parent_image", "parent_image"),
        ("command_line", "command_line"),
        ("destination_ip", "dst_ip"),
        ("destination_port", "dst_port"),
        ("dest_hostname", "dest_hostname"),
        ("target_filename", "target_filename"),
        ("target_object", "target_object"),
        ("query_name", "query_name"),
        ("image_loaded", "image_loaded"),
        ("pipe_name", "pipe_name"),
        ("details", "details"),
    ]
    for _, r in events_df.iterrows():
        parts = [f"row_id={int(r['row_uid'])}", f"event_id={int(r['event_id'])}"]
        for out_k, col_k in field_map:
            v = _clean_val(r.get(col_k))
            if v:
                parts.append(f"{out_k}={v}")
        lines.append(" | ".join(parts))
    return "\n".join(lines)


def build_path_b_clusters(
    path_b_df: pd.DataFrame,
    parent_of: dict[str, str],
    img_of: dict[str, str],
    par_img_of: dict[str, str],
) -> list[ClusterPayload]:
    """Group Path B rows into deterministic process-tree clusters."""
    work = path_b_df.copy()
    work["_tree_key"] = [
        resolve_cluster_key(r, parent_of, img_of, par_img_of) for r in work.to_dict("records")
    ]

    # Deterministic sort per family by earliest timestamp + tree_key so cluster_ids never shift across runs
    meta = (
        work.groupby(["family_name", "_tree_key"], sort=True)
        .agg(min_ts=("timestamp_utc", "min"))
        .reset_index()
        .sort_values(["family_name", "min_ts", "_tree_key"])
    )

    clusters: list[ClusterPayload] = []
    fam_counters: dict[str, int] = defaultdict(int)
    grouped = {k: g for k, g in work.groupby(["family_name", "_tree_key"], sort=False)}

    for _, mrow in meta.iterrows():
        fam = str(mrow["family_name"])
        tkey = str(mrow["_tree_key"])
        idx = fam_counters[fam]
        fam_counters[fam] += 1
        cid = f"{fam}__c{idx:04d}"

        grp = grouped[(fam, tkey)].sort_values(["timestamp_utc", "row_uid"])
        rep_df = select_representative_events(grp, MAX_CLUSTER_EVENTS)
        text = serialize_cluster_events(cid, fam, rep_df, len(grp))
        clusters.append(
            ClusterPayload(
                cluster_id=cid,
                family_name=fam,
                tree_key=tkey,
                all_row_uids=[int(x) for x in grp["row_uid"].tolist()],
                tp_count=int((grp["y_true"] == 1).sum()),
                fp_count=int((grp["y_true"] == 0).sum()),
                selected_row_uids=[int(x) for x in rep_df["row_uid"].tolist()],
                serialized_text=text,
            )
        )
    return clusters


def strip_json_fences(raw_text: str) -> str:
    """Strip optional markdown ```json ... ``` code fences."""
    s = raw_text.strip()
    if s.startswith("```"):
        s = re.sub(r"^```(?:json)?\s*", "", s, flags=re.IGNORECASE)
        s = re.sub(r"\s*```$", "", s)
    return s.strip()


def verify_llm_grounding(parsed: dict[str, Any], cluster: ClusterPayload) -> dict[str, Any]:
    """Programmatically verify evidence_row_ids, verbatim evidence_quotes, and ATT&CK IDs."""
    verdict = str(parsed.get("verdict") or "").strip().lower()
    if verdict not in ("malicious", "benign_fp"):
        verdict = "benign_fp" if not parsed.get("techniques") else "malicious"

    sent_ids = set(cluster.selected_row_uids)
    raw_blob_low = cluster.serialized_text.lower()
    raw_techniques = parsed.get("techniques") or []
    if not isinstance(raw_techniques, list):
        raw_techniques = []

    verified_count = 0
    total_count = len(raw_techniques)
    cleaned_techniques: list[dict[str, Any]] = []

    for tech in raw_techniques:
        if not isinstance(tech, dict):
            continue
        tid = str(tech.get("technique_id") or "").strip().upper()
        quote = str(tech.get("evidence_quote") or "").strip()
        raw_rids = tech.get("evidence_row_ids") or []
        if not isinstance(raw_rids, list):
            raw_rids = [raw_rids]

        parsed_rids: list[int] = []
        rids_valid = len(raw_rids) > 0
        for rid in raw_rids:
            try:
                irid = int(rid)
                parsed_rids.append(irid)
                if irid not in sent_ids:
                    rids_valid = False
            except (TypeError, ValueError):
                rids_valid = False

        tid_valid = bool(TTP_ID_RE.match(tid))
        quote_valid = bool(quote) and (quote.lower() in raw_blob_low)
        tech_ok = tid_valid and rids_valid and quote_valid
        if tech_ok:
            verified_count += 1

        cleaned_techniques.append(
            {
                "technique_id": tid,
                "technique_name": str(tech.get("technique_name") or "").strip(),
                "tactic": str(tech.get("tactic") or "").strip(),
                "evidence_row_ids": parsed_rids,
                "evidence_quote": quote,
                "verified": tech_ok,
            }
        )

    if verdict == "benign_fp":
        evidence_verified = len(cleaned_techniques) == 0
    else:
        evidence_verified = (total_count > 0) and (verified_count == total_count)

    try:
        conf = float(parsed.get("confidence", 0.0))
    except (TypeError, ValueError):
        conf = 0.0

    return {
        "cluster_id": cluster.cluster_id,
        "family_name": cluster.family_name,
        "tree_key": cluster.tree_key,
        "all_row_uids": cluster.all_row_uids,
        "selected_row_uids": cluster.selected_row_uids,
        "verdict": verdict,
        "techniques": cleaned_techniques,
        "technique_ids": sorted({t["technique_id"] for t in cleaned_techniques if TTP_ID_RE.match(t["technique_id"])}),
        "confidence": round(conf, 4),
        "reasoning": str(parsed.get("reasoning") or "").strip(),
        "evidence_verified": evidence_verified,
        "verified_technique_count": verified_count,
        "total_technique_count": total_count,
    }


def call_gemini_with_retry(
    client: OpenAI,
    model: str,
    cluster: ClusterPayload,
    max_retries: int = 5,
    base_backoff: float = 10.0,
) -> dict[str, Any]:
    """Call Gemini OpenAI-compatible endpoint with exponential backoff on transient/429 errors."""
    user_msg = (
        f"Analyze the following Windows Sysmon telemetry cluster and output strict JSON.\n\n"
        f"{cluster.serialized_text}"
    )

    last_err: Exception | None = None
    for attempt in range(max_retries + 1):
        try:
            resp = client.chat.completions.create(
                model=model,
                temperature=0.0,
                response_format={"type": "json_object"},
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_msg},
                ],
            )
            content = resp.choices[0].message.content or "{}"
            parsed = json.loads(strip_json_fences(content))
            return verify_llm_grounding(parsed, cluster)
        except (RateLimitError, APITimeoutError, APIConnectionError, InternalServerError) as exc:
            last_err = exc
            if attempt == max_retries:
                raise
            wait_s = base_backoff * (2**attempt)
            print(f"  [Retry {attempt + 1}/{max_retries}] {cluster.cluster_id}: {type(exc).__name__} — sleeping {wait_s:.0f}s")
            time.sleep(wait_s)
        except APIError as exc:
            last_err = exc
            status = getattr(exc, "status_code", None)
            if status in (429, 500, 502, 503, 504) and attempt < max_retries:
                wait_s = base_backoff * (2**attempt)
                print(f"  [Retry {attempt + 1}/{max_retries}] {cluster.cluster_id}: HTTP {status} — sleeping {wait_s:.0f}s")
                time.sleep(wait_s)
            else:
                raise
        except json.JSONDecodeError as exc:
            last_err = exc
            if attempt < max_retries:
                wait_s = base_backoff * (2**attempt)
                print(f"  [Retry {attempt + 1}/{max_retries}] {cluster.cluster_id}: JSONDecodeError — sleeping {wait_s:.0f}s")
                time.sleep(wait_s)
            else:
                raise

    raise RuntimeError(f"Exhausted retries for {cluster.cluster_id}: {last_err}")


def load_cache(cache_path: Path) -> dict[str, dict[str, Any]]:
    """Read completed clusters from JSONL cache."""
    cached: dict[str, dict[str, Any]] = {}
    if not cache_path.exists():
        return cached
    with open(cache_path, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s:
                continue
            try:
                rec = json.loads(s)
                cid = rec.get("cluster_id")
                if cid:
                    cached[str(cid)] = rec
            except json.JSONDecodeError:
                continue
    return cached


def generate_reports(
    test_df: pd.DataFrame,
    rf_df: pd.DataFrame,
    path_a_df: pd.DataFrame,
    path_b_clusters: list[ClusterPayload],
    cached: dict[str, dict[str, Any]],
    reports_dir: Path,
    model_used: str,
    api_calls_this_run: int,
) -> dict[str, Any]:
    """Combine Path A (Sigma) + Path B (cached Gemini LLM) and emit CSV + JSON reports."""
    reports_dir.mkdir(parents=True, exist_ok=True)
    pred_csv_path = reports_dir / "stage5_ttp_predictions.csv"
    report_json_path = reports_dir / "stage5_hybrid_report.json"

    row_to_cluster = {}
    for c in path_b_clusters:
        for rid in c.all_row_uids:
            row_to_cluster[rid] = c

    out_rows: list[dict[str, Any]] = []
    # Path A rows (Sigma hit)
    for row in path_a_df.to_dict("records"):
        ttps = json.loads(row["sigma_ttp_ids"]) if isinstance(row["sigma_ttp_ids"], str) else []
        out_rows.append(
            {
                "row_id": int(row["row_uid"]),
                "family": str(row["family_name"]),
                "ground_truth_label": str(row["lineage_label"]),
                "cluster_id": f"{row['family_name']}__sigma",
                "route": "sigma",
                "verdict": "malicious",
                "technique_ids": ";".join(sorted(set(ttps))),
                "evidence_verified": True,
                "confidence": 1.0,
                "reasoning": "Matched official SigmaHQ Sysmon rule.",
            }
        )

    # Path B rows (LLM cluster predictions)
    for c in path_b_clusters:
        rec = cached.get(c.cluster_id)
        if rec is None:
            verdict = "pending_uncached"
            tids_str = ""
            ev_ok = False
            conf = 0.0
            reasoning = "Cluster not yet queried (partial --limit run)."
        else:
            verdict = rec["verdict"]
            tids_str = ";".join(rec.get("technique_ids") or [])
            ev_ok = bool(rec.get("evidence_verified", False))
            conf = float(rec.get("confidence", 0.0))
            reasoning = str(rec.get("reasoning") or "")

        cluster_rows = rf_df[rf_df["row_uid"].isin(c.all_row_uids)]
        for row in cluster_rows.to_dict("records"):
            out_rows.append(
                {
                    "row_id": int(row["row_uid"]),
                    "family": str(row["family_name"]),
                    "ground_truth_label": str(row["lineage_label"]),
                    "cluster_id": c.cluster_id,
                    "route": "llm",
                    "verdict": verdict,
                    "technique_ids": tids_str,
                    "evidence_verified": ev_ok,
                    "confidence": conf,
                    "reasoning": reasoning,
                }
            )

    preds_df = pd.DataFrame(out_rows).sort_values("row_id").reset_index(drop=True)
    preds_df.to_csv(pred_csv_path, index=False)

    # Compute comprehensive hybrid report metrics
    rf_tp = int((rf_df["y_true"] == 1).sum())
    rf_fp = int((rf_df["y_true"] == 0).sum())

    llm_rows = preds_df[preds_df["route"] == "llm"]
    llm_fp_rows = llm_rows[llm_rows["ground_truth_label"] == "benign_background"]
    llm_fp_filtered = int((llm_fp_rows["verdict"] == "benign_fp").sum())
    llm_fp_total_eval = int((llm_fp_rows["verdict"] != "pending_uncached").sum())

    llm_tp_rows = llm_rows[llm_rows["ground_truth_label"] == "malware_lineage"]
    llm_tp_malicious = int((llm_tp_rows["verdict"] == "malicious").sum())
    llm_tp_eval = int((llm_tp_rows["verdict"] != "pending_uncached").sum())

    mal_clusters_cached = [
        cached[c.cluster_id]
        for c in path_b_clusters
        if c.cluster_id in cached and cached[c.cluster_id]["verdict"] == "malicious"
    ]
    verified_mal_clusters = sum(1 for r in mal_clusters_cached if r.get("evidence_verified"))

    # Per-family TTP recovery summary across all 12 Test families
    all_test_fams = sorted(test_df["family_name"].unique())
    per_family: dict[str, Any] = {}
    for fam in all_test_fams:
        f_test = test_df[test_df["family_name"] == fam]
        f_pred = preds_df[preds_df["family"] == fam]
        f_mal_pred = f_pred[(f_pred["ground_truth_label"] == "malware_lineage") & (f_pred["verdict"] == "malicious")]
        sigma_mal_pred = f_mal_pred[f_mal_pred["route"] == "sigma"]
        llm_mal_pred = f_mal_pred[f_mal_pred["route"] == "llm"]

        sigma_ttps = sorted({t for s in sigma_mal_pred["technique_ids"] if s for t in s.split(";")})
        llm_ttps = sorted({t for s in llm_mal_pred["technique_ids"] if s for t in s.split(";")})
        combined_ttps = sorted(set(sigma_ttps) | set(llm_ttps))

        per_family[fam] = {
            "test_total_rows": int(len(f_test)),
            "test_malware_rows": int((f_test["y_true"] == 1).sum()),
            "rf_flagged_rows": int(len(f_pred)),
            "sigma_detected_family": int((f_test[(f_test["y_true"] == 1) & (f_test["sigma_matched"])]).shape[0]) > 0,
            "path_a_sigma_rows": int((f_pred["route"] == "sigma").sum()),
            "path_b_llm_rows": int((f_pred["route"] == "llm").sum()),
            "sigma_ttps": sigma_ttps,
            "llm_ttps": llm_ttps,
            "combined_ttps": combined_ttps,
            "combined_ttp_count": len(combined_ttps),
        }

    sigma_missed_fams = [f for f, v in per_family.items() if not v["sigma_detected_family"]]
    sigma_missed_recovered = [f for f in sigma_missed_fams if per_family[f]["combined_ttp_count"] > 0]

    report = {
        "model": model_used,
        "total_test_rows": int(len(test_df)),
        "rf_flagged_rows": int(len(rf_df)),
        "rf_true_positives": rf_tp,
        "rf_false_positives": rf_fp,
        "path_a_sigma_rows": int(len(path_a_df)),
        "path_b_llm_rows": int(len(rf_df) - len(path_a_df)),
        "path_b_total_clusters": len(path_b_clusters),
        "path_b_cached_clusters": sum(1 for c in path_b_clusters if c.cluster_id in cached),
        "api_calls_made_this_run": api_calls_this_run,
        "llm_fp_filtering": {
            "rf_benign_fp_evaluated": llm_fp_total_eval,
            "correctly_filtered_as_benign_fp": llm_fp_filtered,
            "fp_filtering_rate_pct": round(100.0 * llm_fp_filtered / llm_fp_total_eval, 2) if llm_fp_total_eval else 0.0,
        },
        "llm_tp_preservation": {
            "rf_malicious_evaluated": llm_tp_eval,
            "classified_as_malicious": llm_tp_malicious,
            "tp_preservation_rate_pct": round(100.0 * llm_tp_malicious / llm_tp_eval, 2) if llm_tp_eval else 0.0,
        },
        "grounding_verification": {
            "malicious_clusters_evaluated": len(mal_clusters_cached),
            "evidence_verified_clusters": verified_mal_clusters,
            "grounding_verification_rate_pct": (
                round(100.0 * verified_mal_clusters / len(mal_clusters_cached), 2) if mal_clusters_cached else 0.0
            ),
        },
        "sigma_detected_test_families": [f for f, v in per_family.items() if v["sigma_detected_family"]],
        "sigma_missed_test_families": sigma_missed_fams,
        "sigma_missed_families_recovered_by_stage5": sigma_missed_recovered,
        "per_family_summary": per_family,
    }
    with open(report_json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    return report


def print_dry_run_summary(
    test_df: pd.DataFrame,
    rf_df: pd.DataFrame,
    path_a_df: pd.DataFrame,
    path_b_df: pd.DataFrame,
    clusters: list[ClusterPayload],
    cached: dict[str, dict[str, Any]],
) -> None:
    """Print full Stage 5 dry-run routing and cluster breakdown."""
    cached_cnt = sum(1 for c in clusters if c.cluster_id in cached)
    remaining_cnt = len(clusters) - cached_cnt

    print("\n=== STAGE 5 DRY-RUN SUMMARY ===")
    print(f"Total Test rows          : {len(test_df):,}")
    print(f"RF-flagged rows (pred=1) : {len(rf_df):,} (TP={(rf_df['y_true']==1).sum():,}, FP={(rf_df['y_true']==0).sum():,})")
    print(f"Path A (Sigma hit) rows  : {len(path_a_df):,} (0 LLM calls needed)")
    print(f"Path B (Sigma miss) rows : {len(path_b_df):,} (TP={(path_b_df['y_true']==1).sum():,}, FP={(path_b_df['y_true']==0).sum():,})")
    print(f"Total Path B clusters    : {len(clusters)}")
    print(f"Already cached clusters  : {cached_cnt}")
    print(f"Remaining API calls      : {remaining_cnt}")

    print("\n=== PER-FAMILY PATH A / PATH B CLUSTER BREAKDOWN ===")
    hdr = f"{'Family':20s} | {'TestMal':>7s} | {'RF_Flag':>7s} | {'PathA':>5s} | {'PathB':>5s} | {'Clusters':>8s} | {'Cached':>6s} | {'Rem':>4s} | {'PathB_TP':>8s} | {'PathB_FP':>8s}"
    print(hdr)
    print("-" * len(hdr))
    by_fam_clusters: dict[str, list[ClusterPayload]] = defaultdict(list)
    for c in clusters:
        by_fam_clusters[c.family_name].append(c)

    for fam in sorted(test_df["family_name"].unique()):
        f_test = test_df[test_df["family_name"] == fam]
        f_rf = rf_df[rf_df["family_name"] == fam]
        f_pa = path_a_df[path_a_df["family_name"] == fam]
        f_pb = path_b_df[path_b_df["family_name"] == fam]
        f_cl = by_fam_clusters.get(fam, [])
        c_done = sum(1 for c in f_cl if c.cluster_id in cached)
        c_rem = len(f_cl) - c_done
        pb_tp = sum(c.tp_count for c in f_cl)
        pb_fp = sum(c.fp_count for c in f_cl)
        print(
            f"{fam:20s} | {int((f_test['y_true']==1).sum()):7d} | {len(f_rf):7d} | {len(f_pa):5d} | "
            f"{len(f_pb):5d} | {len(f_cl):8d} | {c_done:6d} | {c_rem:4d} | {pb_tp:8d} | {pb_fp:8d}"
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Stage 5 Evidence-Guided LLM TTP Mapper")
    parser.add_argument("--dry-run", action="store_true", help="Run routing and clustering without API calls")
    parser.add_argument("--limit", type=int, default=None, help="Process at most N uncached clusters")
    parser.add_argument("--sleep", type=float, default=6.0, help="Seconds to sleep between API calls (default: 6.0)")
    parser.add_argument("--model", type=str, default=None, help="Override LLM_MODEL from .env")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    root = Path(__file__).resolve().parent.parent
    load_dotenv(root / ".env")

    pred_path = root / "data" / "models" / "stage4_test_predictions.parquet"
    stage3_path = root / "data" / "processed" / "stage3_sigma_labeled.parquet"
    cache_path = root / "data" / "processed" / "stage5_llm_cache.jsonl"
    reports_dir = root / "reports"

    test_df = load_test_with_telemetry(pred_path, stage3_path)
    rf_df = test_df[test_df["pred_randomforest"] == 1].copy()
    path_a_df = rf_df[rf_df["sigma_matched"]].copy()
    path_b_df = rf_df[~rf_df["sigma_matched"]].copy()

    test_captures = set(test_df["capture_name"].dropna().unique())
    parent_of, img_of, par_img_of = build_event1_parent_lookup(stage3_path, test_captures)
    clusters = build_path_b_clusters(path_b_df, parent_of, img_of, par_img_of)
    cached = load_cache(cache_path)

    if args.dry_run:
        print_dry_run_summary(test_df, rf_df, path_a_df, path_b_df, clusters, cached)
        return

    api_key = os.getenv("LLM_API_KEY") or os.getenv("GEMINI_API_KEY")
    base_url = os.getenv("LLM_BASE_URL") or DEFAULT_BASE_URL
    model = args.model or os.getenv("LLM_MODEL") or DEFAULT_MODEL

    uncached = [c for c in clusters if c.cluster_id not in cached]
    if args.limit is not None:
        uncached = uncached[: max(0, args.limit)]

    api_calls_made = 0
    if uncached:
        if not api_key:
            raise RuntimeError("LLM_API_KEY (or GEMINI_API_KEY) is not set in .env or environment.")
        client = OpenAI(api_key=api_key, base_url=base_url)
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        print(f"Processing {len(uncached)} uncached clusters using model={model} ...")
        with open(cache_path, "a", encoding="utf-8") as cf:
            for i, cluster in enumerate(uncached, 1):
                rec = call_gemini_with_retry(client, model, cluster)
                cf.write(json.dumps(rec) + "\n")
                cf.flush()
                cached[cluster.cluster_id] = rec
                api_calls_made += 1
                print(
                    f"  [{i:2d}/{len(uncached)}] {cluster.cluster_id:28s} | verdict={rec['verdict']:9s} | "
                    f"ttps={rec['technique_ids']} | verified={rec['evidence_verified']}"
                )
                if i < len(uncached) and args.sleep > 0:
                    time.sleep(args.sleep)
    else:
        print("All Path B clusters are already cached. Regenerating unified reports ...")

    report = generate_reports(
        test_df=test_df,
        rf_df=rf_df,
        path_a_df=path_a_df,
        path_b_clusters=clusters,
        cached=cached,
        reports_dir=reports_dir,
        model_used=model,
        api_calls_this_run=api_calls_made,
    )
    print("\n=== STAGE 5 HYBRID REPORT SUMMARY ===")
    print(f"Model: {report['model']} | API calls this run: {api_calls_made} | Cached clusters: {report['path_b_cached_clusters']}/{report['path_b_total_clusters']}")
    print(f"LLM FP Filtering Rate    : {report['llm_fp_filtering']['correctly_filtered_as_benign_fp']}/{report['llm_fp_filtering']['rf_benign_fp_evaluated']} ({report['llm_fp_filtering']['fp_filtering_rate_pct']}%)")
    print(f"LLM TP Preservation Rate : {report['llm_tp_preservation']['classified_as_malicious']}/{report['llm_tp_preservation']['rf_malicious_evaluated']} ({report['llm_tp_preservation']['tp_preservation_rate_pct']}%)")
    print(f"Grounding Verification   : {report['grounding_verification']['evidence_verified_clusters']}/{report['grounding_verification']['malicious_clusters_evaluated']} ({report['grounding_verification']['grounding_verification_rate_pct']}%)")
    print(f"Sigma-missed recovered   : {report['sigma_missed_families_recovered_by_stage5']}")


if __name__ == "__main__":
    main()
