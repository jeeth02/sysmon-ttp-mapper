"""
Stage 1: Schema Unification, Cleaning & Deduplication for Pure Sysmon Telemetry.

Reads all 52 normalized CSVs directly from test-20260804T033433Z-1-001.zip,
unifies the 77-column and 89-column schemas (promoting structured keys out of
`extra_fields` including Event 8 SourceProcessGuid/TargetProcessGuid), drops
corrupted blank-event_id rows, normalizes timestamps, GUIDs, booleans, and
numeric fields, deduplicates identical captures/rows (including the 12
byte-equivalent large captures, intra-file duplicates like kalambur 2x, and
cumulative subset captures QakBot <= brambul <= systembc), and writes a clean
unified Parquet dataset + manifest + audit report.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

# Unified canonical Sysmon columns (89-column superset + PreviousCreationUtcTime)
SYSMON_STR_COLS = [
    "event_id_source",
    "hostname",
    "fqdn",
    "client_id",
    "velociraptor_flow_id",
    "process_guid",
    "image",
    "command_line",
    "current_directory",
    "user",
    "parent_process_guid",
    "parent_image",
    "parent_command_line",
    "parent_user",
    "logon_id",
    "logon_guid",
    "integrity_level",
    "md5",
    "sha256",
    "imphash",
    "hash",
    "protocol",
    "src_ip",
    "source_hostname",
    "source_port_name",
    "dst_ip",
    "dest_hostname",
    "dest_port_name",
    "target_filename",
    "creation_utc_time",
    "previous_creation_utc_time",
    "target_object",
    "registry_event_type",
    "details",
    "new_name",
    "image_loaded",
    "signature",
    "signature_status",
    "company",
    "product",
    "description",
    "file_version",
    "original_filename",
    "pipe_name",
    "query_name",
    "query_results",
    "query_status",
    "rule_name",
    "granted_access",
    "source_process_guid",
    "source_image",
    "source_user",
    "target_process_guid",
    "target_image",
    "target_user",
    "call_trace",
    "start_address",
    "start_module",
    "start_function",
    "device",
    "contents",
    "wmi_operation",
    "wmi_namespace",
    "wmi_name",
    "wmi_query",
    "type_field",
    "wmi_destination",
    "wmi_consumer",
    "wmi_filter",
    "session",
    "client_info",
]

SYSMON_INT_COLS = [
    "event_id",
    "process_id",
    "parent_process_id",
    "source_process_id",
    "source_thread_id",
    "target_process_id",
    "new_thread_id",
    "src_port",
    "dst_port",
    "terminal_session_id",
]

SYSMON_BOOL_COLS = [
    "initiated",
    "signed",
    "is_executable",
    "archived",
    "source_is_ipv6",
    "dest_is_ipv6",
]

GUID_COLS = {
    "process_guid",
    "parent_process_guid",
    "source_process_guid",
    "target_process_guid",
    "logon_guid",
}

# Promote keys stored inside JSON `extra_fields` into canonical columns
EXTRA_TO_CANONICAL = {
    "CreationUtcTime": "creation_utc_time",
    "PreviousCreationUtcTime": "previous_creation_utc_time",
    "DestinationIsIpv6": "dest_is_ipv6",
    "DestinationPortName": "dest_port_name",
    "Fqdn": "fqdn",
    "LogonGuid": "logon_guid",
    "QueryStatus": "query_status",
    "EventType": "registry_event_type",
    "SourceHostname": "source_hostname",
    "SourceIsIpv6": "source_is_ipv6",
    "SourcePortName": "source_port_name",
    "TerminalSessionId": "terminal_session_id",
    "FlowId": "velociraptor_flow_id",
    "SubjectLogonId": "logon_id",
    "SourceProcessGuid": "source_process_guid",
    "TargetProcessGuid": "target_process_guid",
}

CANONICAL_HASH_COLS = (
    ["timestamp_utc_str"]
    + SYSMON_INT_COLS
    + SYSMON_BOOL_COLS
    + SYSMON_STR_COLS
)

# Explicit clean capture -> family mapping
CAPTURE_TO_FAMILY = {
    "Adaptix_norm.csv": ("adaptix", "adaptix"),
    "AsyncRat_norm.csv": ("asyncrat", "asyncrat"),
    "CrimsonRat1_norm.csv": ("crimsonrat1", "crimsonrat"),
    "DCRat_norm.csv": ("dcrat", "dcrat"),
    "KonniRat1_norm.csv": ("konnirat1", "konnirat"),
    "Lazarus_norm.csv": ("lazarus", "lazarus"),
    "LummaStealer_norm.csv": ("lummastealer", "lummastealer"),
    "MagicRatLogs_norm.csv": ("magicrat", "magicrat"),
    "PhantomStealer_norm.csv": ("phantomstealer", "phantomstealer"),
    "PikaBot_norm (1).csv": ("pikabot", "pikabot"),
    "QakBot_norm.csv": ("qakbot", "qakbot"),
    "RemcosRat_norm.csv": ("remcosrat", "remcosrat"),
    "TrickBot (1)_norm.csv": ("trickbot", "trickbot"),
    "ValleyRat1_norm.csv": ("valleyrat1", "valleyrat"),
    "WmRat_norm.csv": ("wmrat", "wmrat"),
    "XWorm_norm.csv": ("xworm", "xworm"),
    "badnews8 (1)_norm.csv": ("badnews8", "badnews"),
    "badrabbit_1f_norm.csv": ("badrabbit_1f", "badrabbit"),
    "badrabbit_2f_norm.csv": ("badrabbit_2f", "badrabbit"),
    "brambul_norm.csv": ("brambul", "brambul"),
    "chinotto_norm.csv": ("chinotto", "chinotto"),
    "ear2_norm.csv": ("ear2", "ear"),
    "formbook_norm.csv": ("formbook", "formbook"),
    "gm2_norm.csv": ("gm2", "gm2"),
    "grunt8_norm.csv": ("grunt8", "grunt"),
    "gstealer3_norm.csv": ("gstealer3", "gstealer"),
    "heodo_norm.csv": ("heodo", "heodo"),
    "horus2_norm.csv": ("horus2", "horus"),
    "hw871_norm.csv": ("hw871", "hw871"),
    "kalambur_norm.csv": ("kalambur", "kalambur"),
    "muddy3_norm.csv": ("muddy3", "muddy"),
    "njrat8_norm.csv": ("njrat8", "njrat"),
    "notpetya87_norm.csv": ("notpetya87", "notpetya"),
    "nw2_norm.csv": ("nw2", "nw2"),
    "potprtya87c_norm.csv": ("potprtya87c", "potprtya"),
    "pterodo5_norm.csv": ("pterodo5", "pterodo"),
    "rustywater_norm.csv": ("rustywater", "rustywater"),
    "sidewinder_norm.csv": ("sidewinder", "sidewinder"),
    "sliver8_norm.csv": ("sliver8", "sliver"),
    "systembc_norm.csv": ("systembc", "systembc"),
    # 12 identical large captures collapsed under one canonical capture name
    "plugx_norm (1).csv": ("shared_apt_goad_12", "shared_apt_goad_12"),
    "zebroxy_norm.csv": ("zebroxy", "zebroxy"),
    "qusarrat_norm.csv": ("qusarrat", "qusarrat"),
    "stonefly_norm.csv": ("stonefly", "stonefly"),
    "phantomnet_norm (1).csv": ("phantomnet", "phantomnet"),
    "gamaraedon_norm.csv": ("gamaraedon", "gamaraedon"),
    "agent_tesla_norm.csv": ("agent_tesla", "agent_tesla"),
    "flagpro_norm.csv": ("flagpro", "flagpro"),
    "blindeagle_norm.csv": ("blindeagle", "blindeagle"),
    "darktrack_norm.csv": ("darktrack", "darktrack"),
    "wellmess_norm.csv": ("wellmess", "wellmess"),
    "rokrat_norm.csv": ("rokrat", "rokrat"),
}

_TS_FRAC_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z?$")


def normalize_guid(val: str) -> str | None:
    s = val.strip()
    if not s:
        return None
    if s.startswith("{") and s.endswith("}"):
        s = s[1:-1]
    s = s.strip().lower()
    return s or None


def normalize_bool(val: str) -> bool | None:
    s = val.strip().lower()
    if not s:
        return None
    if s in ("true", "1", "yes"):
        return True
    if s in ("false", "0", "no"):
        return False
    return None


def normalize_int(val: str) -> int | None:
    s = val.strip()
    if not s:
        return None
    try:
        return int(s)
    except ValueError:
        return None


def parse_timestamp_us(val: str) -> tuple[datetime | None, str | None]:
    """Parse Sysmon/Velociraptor timestamp into UTC datetime (microsecond precision) + canonical ISO string."""
    s = val.strip()
    if not s:
        return None, None
    m = _TS_FRAC_RE.match(s)
    if m:
        date_part, time_part, frac = m.groups()
        us_str = (frac or "").ljust(6, "0")[:6]
        dt = datetime.strptime(f"{date_part} {time_part}.{us_str}", "%Y-%m-%d %H:%M:%S.%f").replace(
            tzinfo=timezone.utc
        )
        return dt, f"{date_part}T{time_part}.{us_str}Z"
    return None, None


def clean_str(val: str) -> str | None:
    s = val.strip()
    return s if s else None


def normalize_row(raw_dict: dict[str, str]) -> tuple[dict[str, Any], bytes] | None:
    """Normalize one CSV row. Returns (normalized_dict, content_hash) or None if invalid event_id."""
    eid = normalize_int(raw_dict.get("event_id", ""))
    if eid is None:
        return None

    # Parse extra_fields JSON and promote known keys when canonical column is empty
    extra_raw = (raw_dict.get("extra_fields") or "").strip()
    extra_remaining: dict[str, Any] = {}
    promoted: dict[str, str] = {}
    if extra_raw and extra_raw != "{}":
        try:
            parsed = json.loads(extra_raw)
            if isinstance(parsed, dict):
                for k, v in parsed.items():
                    if k in EXTRA_TO_CANONICAL:
                        canon_col = EXTRA_TO_CANONICAL[k]
                        if v is not None and str(v).strip():
                            promoted[canon_col] = str(v).strip()
                    else:
                        extra_remaining[k] = v
        except Exception:
            extra_remaining["_raw_extra_fields"] = extra_raw

    def get_raw(col: str) -> str:
        v = (raw_dict.get(col) or "").strip()
        if not v and col in promoted:
            v = promoted[col]
        return v

    ts_dt, ts_iso = parse_timestamp_us(get_raw("timestamp"))
    out: dict[str, Any] = {
        "timestamp_utc": ts_dt,
        "timestamp_utc_str": ts_iso,
        "source_file_raw": clean_str(raw_dict.get("source_file", "")),
        "extra_fields_remaining": json.dumps(extra_remaining, sort_keys=True) if extra_remaining else None,
    }

    for col in SYSMON_INT_COLS:
        out[col] = eid if col == "event_id" else normalize_int(get_raw(col))

    for col in SYSMON_BOOL_COLS:
        out[col] = normalize_bool(get_raw(col))

    for col in SYSMON_STR_COLS:
        val = get_raw(col)
        if col in GUID_COLS:
            out[col] = normalize_guid(val)
        elif col == "protocol":
            out[col] = val.lower() if val else None
        else:
            out[col] = clean_str(val)

    # Canonical content hash across all normalized Sysmon telemetry fields
    hash_parts = []
    for col in CANONICAL_HASH_COLS:
        v = out[col]
        hash_parts.append("" if v is None else str(v))
    key_bytes = "\x00".join(hash_parts).encode("utf-8", errors="replace")
    row_hash = hashlib.blake2b(key_bytes, digest_size=16).digest()
    return out, row_hash


def get_ordered_csv_entries(z: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    """Order entries smallest-first (with plugx_norm (1).csv representative first among the 12 identical files)."""
    entries = [i for i in z.infolist() if i.filename.endswith(".csv")]
    def sort_key(info: zipfile.ZipInfo) -> tuple[int, int, str]:
        base = Path(info.filename).name
        # Ensure plugx_norm (1).csv is processed before the other 11 identical 234,955-row copies
        is_plugx = 0 if base == "plugx_norm (1).csv" else 1
        return (info.file_size, is_plugx, base)
    return sorted(entries, key=sort_key)


def build_arrow_schema() -> pa.Schema:
    fields = [
        pa.field("row_uid", pa.int64()),
        pa.field("capture_name", pa.string()),
        pa.field("family_name", pa.string()),
        pa.field("raw_csv_file", pa.string()),
        pa.field("duplicate_count", pa.int32()),
        pa.field("also_seen_in", pa.string()),
        pa.field("timestamp_utc", pa.timestamp("us", tz="UTC")),
        pa.field("source_file_raw", pa.string()),
        pa.field("extra_fields_remaining", pa.string()),
    ]
    for col in SYSMON_INT_COLS:
        fields.append(pa.field(col, pa.int16() if col == "event_id" else pa.int64()))
    for col in SYSMON_BOOL_COLS:
        fields.append(pa.field(col, pa.bool_()))
    for col in SYSMON_STR_COLS:
        fields.append(pa.field(col, pa.string()))
    return pa.schema(fields)


def run_stage1(
    zip_path: Path,
    processed_dir: Path,
    reports_dir: Path | None = None,
) -> dict[str, Any]:
    processed_dir.mkdir(parents=True, exist_ok=True)
    reports_dir = reports_dir or processed_dir
    reports_dir.mkdir(parents=True, exist_ok=True)

    parquet_path = processed_dir / "stage1_sysmon_clean.parquet"
    manifest_path = reports_dir / "stage1_file_manifest.csv"
    audit_path = reports_dir / "stage1_audit_report.json"

    schema = build_arrow_schema()
    col_names = [f.name for f in schema]

    # Global deduplication registries
    # 1) raw_hash (all raw columns except source_file) -> canonical index (fast-path skips redundant parsing)
    # 2) norm_hash (canonical normalized Sysmon fields) -> canonical index (catches schema-normalized dups like qusarrat vs plugx)
    raw_hash_to_idx: dict[bytes, int] = {}
    seen_hash_to_idx: dict[bytes, int] = {}
    canonical_rows: list[dict[str, Any]] = []
    also_seen_map: dict[int, list[str]] = defaultdict(list)

    manifest_rows: list[dict[str, Any]] = []
    total_raw_rows = 0
    total_blank_eid = 0
    total_intra_dups = 0
    total_cross_dups = 0
    null_ts_count = 0

    with zipfile.ZipFile(zip_path, "r") as z:
        entries = get_ordered_csv_entries(z)
        for info in entries:
            base_name = Path(info.filename).name
            cap_name, fam_name = CAPTURE_TO_FAMILY[base_name]

            file_raw = 0
            file_blank_eid = 0
            file_intra_dups = 0
            file_cross_dups = 0
            file_kept = 0
            file_hashes_seen: set[bytes] = set()
            file_raw_blank_hashes: set[bytes] = set()
            schema_cols = 0

            with z.open(info.filename) as f:
                reader = csv.reader(io.TextIOWrapper(f, encoding="utf-8", errors="replace"))
                header = next(reader, None)
                if header is None:
                    continue
                schema_cols = len(header)
                try:
                    sf_idx = header.index("source_file")
                except ValueError:
                    sf_idx = -1
                non_sf_indices = [i for i in range(schema_cols) if i != sf_idx]

                for raw_vals in reader:
                    file_raw += 1
                    raw_key = "\x00".join(raw_vals[i] for i in non_sf_indices).encode("utf-8", errors="replace")
                    raw_h = hashlib.blake2b(raw_key, digest_size=16).digest()

                    if raw_h in file_raw_blank_hashes:
                        file_blank_eid += 1
                        continue

                    if raw_h in raw_hash_to_idx:
                        idx = raw_hash_to_idx[raw_h]
                        norm_h = canonical_rows[idx]["_norm_hash"]
                        canonical_rows[idx]["duplicate_count"] += 1
                        if norm_h in file_hashes_seen:
                            file_intra_dups += 1
                        else:
                            file_hashes_seen.add(norm_h)
                            file_cross_dups += 1
                            also_seen_map[idx].append(base_name)
                        continue

                    raw_dict = dict(zip(header, raw_vals))
                    res = normalize_row(raw_dict)
                    if res is None:
                        file_blank_eid += 1
                        file_raw_blank_hashes.add(raw_h)
                        continue
                    norm_dict, row_hash = res

                    if row_hash in file_hashes_seen:
                        file_intra_dups += 1
                        idx = seen_hash_to_idx[row_hash]
                        raw_hash_to_idx[raw_h] = idx
                        canonical_rows[idx]["duplicate_count"] += 1
                        continue

                    file_hashes_seen.add(row_hash)

                    if row_hash in seen_hash_to_idx:
                        file_cross_dups += 1
                        idx = seen_hash_to_idx[row_hash]
                        raw_hash_to_idx[raw_h] = idx
                        canonical_rows[idx]["duplicate_count"] += 1
                        also_seen_map[idx].append(base_name)
                        continue

                    if norm_dict["timestamp_utc"] is None:
                        null_ts_count += 1

                    idx = len(canonical_rows)
                    norm_dict["row_uid"] = idx
                    norm_dict["capture_name"] = cap_name
                    norm_dict["family_name"] = fam_name
                    norm_dict["raw_csv_file"] = info.filename
                    norm_dict["duplicate_count"] = 1
                    norm_dict["also_seen_in"] = None
                    norm_dict["_norm_hash"] = row_hash
                    # Drop helper string used only for hashing
                    norm_dict.pop("timestamp_utc_str", None)

                    raw_hash_to_idx[raw_h] = idx
                    seen_hash_to_idx[row_hash] = idx
                    canonical_rows.append(norm_dict)
                    file_kept += 1

            total_raw_rows += file_raw
            total_blank_eid += file_blank_eid
            total_intra_dups += file_intra_dups
            total_cross_dups += file_cross_dups

            manifest_rows.append(
                {
                    "raw_csv_file": info.filename,
                    "capture_name": cap_name,
                    "family_name": fam_name,
                    "raw_schema_cols": schema_cols,
                    "raw_rows": file_raw,
                    "dropped_blank_event_id": file_blank_eid,
                    "dropped_intra_file_dups": file_intra_dups,
                    "dropped_cross_file_dups": file_cross_dups,
                    "kept_unique_rows": file_kept,
                }
            )
            print(
                f"[{len(manifest_rows):2d}/52] {base_name:28s} | cols={schema_cols} | raw={file_raw:6d} | "
                f"blank_eid={file_blank_eid:3d} | intra_dup={file_intra_dups:5d} | "
                f"cross_dup={file_cross_dups:6d} | kept={file_kept:6d}"
            )

    # Populate also_seen_in metadata
    for idx, others in also_seen_map.items():
        canonical_rows[idx]["also_seen_in"] = ";".join(others)

    # Write Parquet in chunks to keep memory compact and deterministic
    print(f"\nWriting {len(canonical_rows):,} canonical rows to {parquet_path} ...")
    writer = pq.ParquetWriter(parquet_path, schema, compression="zstd")
    chunk_size = 50_000
    for start in range(0, len(canonical_rows), chunk_size):
        chunk = canonical_rows[start : start + chunk_size]
        arrays = {c: [r[c] for r in chunk] for c in col_names}
        batch = pa.Table.from_pydict(arrays, schema=schema)
        writer.write_table(batch)
    writer.close()

    # Write manifest CSV
    with open(manifest_path, "w", newline="", encoding="utf-8") as mf:
        writer_csv = csv.DictWriter(mf, fieldnames=list(manifest_rows[0].keys()))
        writer_csv.writeheader()
        writer_csv.writerows(manifest_rows)

    # Summary statistics for audit report
    eid_dist = Counter(r["event_id"] for r in canonical_rows)
    cap_dist = Counter(r["capture_name"] for r in canonical_rows)
    fam_dist = Counter(r["family_name"] for r in canonical_rows)

    audit = {
        "input_zip": str(zip_path),
        "output_parquet": str(parquet_path),
        "parquet_size_mb": round(parquet_path.stat().st_size / (1024 * 1024), 2),
        "total_csv_files": len(manifest_rows),
        "non_empty_captures_kept": len(cap_dist),
        "distinct_families_kept": len(fam_dist),
        "unified_column_count": len(col_names),
        "total_raw_rows": total_raw_rows,
        "dropped_blank_event_id": total_blank_eid,
        "dropped_intra_file_dups": total_intra_dups,
        "dropped_cross_file_dups": total_cross_dups,
        "final_canonical_rows": len(canonical_rows),
        "null_timestamp_rows": null_ts_count,
        "event_id_distribution": {str(k): v for k, v in sorted(eid_dist.items())},
        "capture_row_counts": dict(cap_dist.most_common()),
        "family_row_counts": dict(fam_dist.most_common()),
    }
    with open(audit_path, "w", encoding="utf-8") as af:
        json.dump(audit, af, indent=2)

    print("\n=== STAGE 1 COMPLETE ===")
    print(json.dumps({k: v for k, v in audit.items() if k not in ("capture_row_counts", "family_row_counts")}, indent=2))
    return audit


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    run_stage1(
        zip_path=root / "data" / "raw" / "test-20260804T033433Z-1-001.zip",
        processed_dir=root / "data" / "processed",
        reports_dir=root / "reports",
    )
