"""
Stage 3: Host-Based Sigma Baseline Evaluation.

Loads official SigmaHQ/sigma Windows Sysmon-compatible YAML rules from
data/sigma_rules/rules/windows/, compiles Sigma field matchers, modifiers, and
boolean condition expressions, evaluates them against
data/processed/stage2_lineage.parquet, and produces:
  - data/processed/stage3_sigma_labeled.parquet
  - reports/stage3_sigma_report.json
  - reports/stage3_ttp_distribution.csv
"""

from __future__ import annotations

import base64
import fnmatch
import ipaddress
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import yaml

# Sigma rules/windows subdirectories compatible with host Sysmon telemetry
SYSMON_RULE_DIRS = (
    "process_creation",
    "file",
    "registry",
    "network_connection",
    "dns_query",
    "image_load",
    "pipe_created",
    "create_remote_thread",
    "process_access",
    "driver_load",
    "raw_access_thread",
    "create_stream_hash",
    "process_tampering",
    "sysmon",
)

# Map Sigma logsource.category -> Sysmon event_id(s)
CATEGORY_TO_EVENT_IDS: dict[str, tuple[int, ...]] = {
    "process_creation": (1,),
    "file_change": (2,),
    "network_connection": (3,),
    "sysmon_status": (4, 16),
    "process_termination": (5,),
    "driver_load": (6,),
    "image_load": (7,),
    "create_remote_thread": (8,),
    "raw_access_thread": (9,),
    "process_access": (10,),
    "file_event": (11,),
    "registry_add": (12,),
    "registry_set": (13,),
    "registry_delete": (12, 13),
    "registry_event": (12, 13),
    "create_stream_hash": (15,),
    "pipe_created": (17, 18),
    "dns_query": (22,),
    "process_tampering": (25,),
    "file_delete": (26,),
    "file_executable_detected": (27,),
}

# Map Sigma field names -> Stage 2 canonical columns (or virtual synthesized fields)
SIGMA_TO_STAGE2_FIELD: dict[str, str] = {
    "Image": "image",
    "CommandLine": "command_line",
    "OriginalFileName": "original_filename",
    "TargetObject": "target_object",
    "TargetFilename": "target_filename",
    "FileName": "_virt_filename",
    "ParentImage": "parent_image",
    "Details": "details",
    "ImageLoaded": "image_loaded",
    "Description": "description",
    "ParentCommandLine": "parent_command_line",
    "SourceImage": "source_image",
    "TargetImage": "target_image",
    "PipeName": "pipe_name",
    "Product": "product",
    "Hashes": "_virt_hashes",
    "Hash": "_virt_hashes",
    "Initiated": "initiated",
    "QueryName": "query_name",
    "QueryResults": "query_results",
    "QueryStatus": "query_status",
    "DestinationHostname": "dest_hostname",
    "IntegrityLevel": "integrity_level",
    "DestinationIp": "dst_ip",
    "User": "user",
    "GrantedAccess": "_virt_granted_access",
    "DestinationPort": "dst_port",
    "CallTrace": "call_trace",
    "Company": "company",
    "Signed": "signed",
    "CurrentDirectory": "current_directory",
    "EventType": "registry_event_type",
    "SignatureStatus": "signature_status",
    "Protocol": "protocol",
    "Contents": "contents",
    "ParentUser": "parent_user",
    "EventID": "event_id",
    "NewName": "new_name",
    "LogonId": "logon_id",
    "SourcePort": "src_port",
    "Signature": "signature",
    "StartFunction": "start_function",
    "FileVersion": "file_version",
    "SourceIp": "src_ip",
    "StartModule": "start_module",
    "SourceHostname": "source_hostname",
    "SourceIsIpv6": "source_is_ipv6",
    "DestinationIsIpv6": "dest_is_ipv6",
    "StartAddress": "start_address",
    "SourceUser": "source_user",
    "Device": "device",
    "Type": "type_field",
    "Provider_Name": "event_id_source",
    "RuleName": "rule_name",
    "TerminalSessionId": "terminal_session_id",
}

SEVERITY_ORDER = {
    "none": 0,
    "informational": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
}

ATTACK_TTP_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
TOKEN_RE = re.compile(
    r"\(|\)|\b(?:1|all)\s+of\s+[A-Za-z0-9_*]+|\band\b|\bor\b|\bnot\b|[A-Za-z0-9_]+",
    re.IGNORECASE,
)


def _sigma_wildcard_to_regex(pat: str, anchor_start: bool, anchor_end: bool) -> re.Pattern[str]:
    """Convert Sigma wildcard (* / ?) string into a compiled case-insensitive regex."""
    parts: list[str] = []
    i = 0
    n = len(pat)
    while i < n:
        ch = pat[i]
        if ch == "\\" and i + 1 < n and pat[i + 1] in ("*", "?", "\\"):
            parts.append(re.escape(pat[i + 1]))
            i += 2
        elif ch == "*":
            parts.append(".*")
            i += 1
        elif ch == "?":
            parts.append(".")
            i += 1
        else:
            parts.append(re.escape(ch))
            i += 1
    body = "".join(parts)
    if anchor_start:
        body = "^" + body
    if anchor_end:
        body = body + "$"
    return re.compile(body, re.IGNORECASE | re.DOTALL)


def _windash_variants(val: str) -> list[str]:
    """Generate Sigma |windash variants (- <-> /)."""
    # Replace flag prefixes at start or after whitespace
    v_slash = re.sub(r"(^|\s)-([A-Za-z])", r"\1/\2", val)
    v_dash = re.sub(r"(^|\s)/([A-Za-z])", r"\1-\2", val)
    variants = {val, v_slash, v_dash}
    return list(variants)


def _base64_offset_variants(val: str) -> list[str]:
    """Generate 3 Sigma |base64offset substrings for byte alignments 0, 1, 2."""
    raw = val.encode("utf-8", errors="ignore")
    out: list[str] = []
    for offset in (0, 1, 2):
        padded = (b"\x00" * offset) + raw
        enc = base64.b64encode(padded).decode("ascii")
        # Trim leading/trailing chars affected by padding alignment
        start_trim = {0: 0, 1: 2, 2: 3}[offset]
        rem = len(padded) % 3
        end_trim = {0: 0, 1: 3, 2: 2}[rem]
        sub = enc[start_trim : len(enc) - end_trim if end_trim else None]
        if sub:
            out.append(sub)
    return out


def _build_single_matcher(val: Any, mods: set[str]) -> Callable[[str | None], bool]:
    """Compile a single literal/regex/cidr Sigma value predicate on a string field."""
    if val is None:
        return lambda fv: fv is None or fv == ""

    if "cidr" in mods:
        try:
            net = ipaddress.ip_network(str(val).strip(), strict=False)
        except ValueError:
            return lambda _fv: False

        def match_cidr(fv: str | None) -> bool:
            if not fv:
                return False
            try:
                return ipaddress.ip_address(fv.strip()) in net
            except ValueError:
                return False

        return match_cidr

    if "re" in mods:
        flags = re.DOTALL if "(?-i)" in str(val) else (re.DOTALL | re.IGNORECASE)
        try:
            rx = re.compile(str(val), flags)
        except re.error:
            return lambda _fv: False
        return lambda fv: bool(fv is not None and rx.search(fv))

    sval = str(val)
    if isinstance(val, bool):
        sval = "true" if val else "false"

    candidates = _base64_offset_variants(sval) if "base64offset" in mods else (
        _windash_variants(sval) if "windash" in mods else [sval]
    )

    is_contains = "contains" in mods or "base64offset" in mods
    is_starts = "startswith" in mods
    is_ends = "endswith" in mods

    regex_preds: list[re.Pattern[str]] = []
    fast_low_preds: list[Callable[[str], bool]] = []
    for cand in candidates:
        if ("*" in cand) or ("?" in cand):
            regex_preds.append(
                _sigma_wildcard_to_regex(
                    cand,
                    anchor_start=not is_contains and not is_ends,
                    anchor_end=not is_contains and not is_starts,
                )
            )
        else:
            cand_low = cand.lower()
            if is_contains:
                fast_low_preds.append(lambda fv_low, c=cand_low: c in fv_low)
            elif is_starts and is_ends:
                fast_low_preds.append(lambda fv_low, c=cand_low: fv_low == c)
            elif is_starts:
                fast_low_preds.append(lambda fv_low, c=cand_low: fv_low.startswith(c))
            elif is_ends:
                fast_low_preds.append(lambda fv_low, c=cand_low: fv_low.endswith(c))
            else:
                fast_low_preds.append(lambda fv_low, c=cand_low: fv_low == c)

    def match_str(fv: str | None) -> bool:
        if fv is None:
            return False
        fv_low = fv.lower()
        for fn in fast_low_preds:
            if fn(fv_low):
                return True
        for rx in regex_preds:
            if rx.search(fv):
                return True
        return False

    return match_str


def compile_field_clause(field_expr: str, raw_val: Any) -> tuple[set[str], Callable[[dict[str, str | None]], bool]]:
    """Compile one `FieldName|mod1|mod2: value_or_list` clause."""
    parts = str(field_expr).split("|")
    sigma_field = parts[0]
    mods = {m.lower() for m in parts[1:]}
    col = SIGMA_TO_STAGE2_FIELD.get(sigma_field)
    if col is None:
        return set(), lambda _row: False

    used_cols = {col}
    if "fieldref" in mods:
        ref_col = SIGMA_TO_STAGE2_FIELD.get(str(raw_val).strip())
        if ref_col is None:
            return used_cols, lambda _row: False
        used_cols.add(ref_col)

        def match_fieldref(row: dict[str, str | None], c1: str = col, c2: str = ref_col) -> bool:
            v1 = row.get(c1)
            v2 = row.get(c2)
            return v1 is not None and v2 is not None and v1.lower() == v2.lower()

        return used_cols, match_fieldref

    vals = raw_val if isinstance(raw_val, list) else [raw_val]
    matchers = [_build_single_matcher(v, mods) for v in vals]
    require_all = "all" in mods

    if require_all:
        def eval_all(row: dict[str, str | None], c: str = col, ms: list[Callable[[str | None], bool]] = matchers) -> bool:
            fv = row.get(c)
            return all(m(fv) for m in ms)
        return used_cols, eval_all

    def eval_any(row: dict[str, str | None], c: str = col, ms: list[Callable[[str | None], bool]] = matchers) -> bool:
        fv = row.get(c)
        return any(m(fv) for m in ms)

    return used_cols, eval_any


def compile_selection_block(block: Any) -> tuple[set[str], Callable[[dict[str, str | None]], bool]]:
    """Compile a Sigma detection block (dict, list of dicts, or keyword list)."""
    used_cols: set[str] = set()

    if isinstance(block, dict):
        clauses = []
        for fk, fv in block.items():
            cols, fn = compile_field_clause(fk, fv)
            used_cols |= cols
            clauses.append(fn)
        return used_cols, lambda row, cs=clauses: all(fn(row) for fn in cs)

    if isinstance(block, list):
        if all(isinstance(x, dict) for x in block):
            sub_fns = []
            for d in block:
                cols, fn = compile_selection_block(d)
                used_cols |= cols
                sub_fns.append(fn)
            return used_cols, lambda row, fns=sub_fns: any(fn(row) for fn in fns)
        # Keyword list fallback
        kws = [str(x).lower() for x in block if x is not None]
        kw_cols = {"command_line", "image", "target_object", "target_filename", "details", "query_name", "pipe_name"}
        used_cols |= kw_cols

        def match_kw(row: dict[str, str | None], words: list[str] = kws, cols: set[str] = kw_cols) -> bool:
            blob = " ".join((row.get(c) or "") for c in cols).lower()
            return any(w in blob for w in words)

        return used_cols, match_kw

    return used_cols, lambda _row: False


def parse_condition_ast(cond_str: str, block_names: list[str]) -> Callable[[dict[str, bool]], bool]:
    """Parse Sigma condition expression into a callable over block_name -> bool."""
    tokens = TOKEN_RE.findall(cond_str)
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def consume() -> str:
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def parse_or() -> Callable[[dict[str, bool]], bool]:
        left = parse_and()
        while peek() is not None and peek().lower() == "or":
            consume()
            right = parse_and()
            left = (lambda l, r: lambda m: l(m) or r(m))(left, right)
        return left

    def parse_and() -> Callable[[dict[str, bool]], bool]:
        left = parse_not()
        while peek() is not None and peek().lower() == "and":
            consume()
            right = parse_not()
            left = (lambda l, r: lambda m: l(m) and r(m))(left, right)
        return left

    def parse_not() -> Callable[[dict[str, bool]], bool]:
        if peek() is not None and peek().lower() == "not":
            consume()
            sub = parse_not()
            return lambda m, s=sub: not s(m)
        return parse_primary()

    def parse_primary() -> Callable[[dict[str, bool]], bool]:
        tok = peek()
        if tok is None:
            return lambda _m: False
        if tok == "(":
            consume()
            expr = parse_or()
            if peek() == ")":
                consume()
            return expr
        consume()
        low = tok.lower()
        m_of = re.match(r"^(1|all)\s+of\s+([\w\*]+)$", low)
        if m_of:
            quant, pat = m_of.groups()
            if pat == "them":
                targets = [b for b in block_names if not b.startswith("filter")]
                if not targets:
                    targets = list(block_names)
            else:
                targets = [b for b in block_names if fnmatch.fnmatchcase(b.lower(), pat)]
            if not targets:
                return lambda _m: False
            if quant == "1":
                return lambda m, ts=targets: any(m.get(t, False) for t in ts)
            return lambda m, ts=targets: all(m.get(t, False) for t in ts)
        return lambda m, name=tok: m.get(name, False)

    expr = parse_or()
    if pos != len(tokens):
        raise ValueError(f"Unparsed condition tokens in {cond_str!r}: {tokens[pos:]}")
    return expr


@dataclass
class CompiledRule:
    rule_id: str
    title: str
    level: str
    category: str
    event_ids: tuple[int, ...]
    ttps: tuple[str, ...]
    used_cols: set[str]
    blocks: dict[str, Callable[[dict[str, str | None]], bool]]
    condition_fn: Callable[[dict[str, bool]], bool]

    def matches(self, row: dict[str, str | None]) -> bool:
        block_res = {name: fn(row) for name, fn in self.blocks.items()}
        return self.condition_fn(block_res)


def load_sigma_rules(sigma_root: Path) -> tuple[list[CompiledRule], dict[str, Any]]:
    """Load and compile all Sysmon-compatible SigmaHQ YAML rules."""
    compiled: list[CompiledRule] = []
    skipped_unmapped = 0
    parse_errors = 0
    total_yaml = 0
    category_counts: Counter[str] = Counter()

    for subdir in SYSMON_RULE_DIRS:
        dp = sigma_root / subdir
        if not dp.exists():
            continue
        for yml_path in sorted(dp.rglob("*.yml")):
            total_yaml += 1
            try:
                doc = yaml.safe_load(yml_path.read_text(encoding="utf-8"))
            except Exception:
                parse_errors += 1
                continue
            if not isinstance(doc, dict):
                parse_errors += 1
                continue

            ls = doc.get("logsource") or {}
            cat = ls.get("category")
            det = doc.get("detection") or {}

            if cat in CATEGORY_TO_EVENT_IDS:
                event_ids = CATEGORY_TO_EVENT_IDS[cat]
            elif ls.get("service") == "sysmon":
                # Check if EventID is explicitly specified in selection
                explicit_eids: set[int] = set()
                for k, v in det.items():
                    if k in ("condition", "timeframe"):
                        continue
                    items = v if isinstance(v, list) else ([v] if isinstance(v, dict) else [])
                    for it in items:
                        if isinstance(it, dict) and "EventID" in it:
                            ev = it["EventID"]
                            for x in (ev if isinstance(ev, list) else [ev]):
                                if isinstance(x, int) or str(x).isdigit():
                                    explicit_eids.add(int(x))
                event_ids = tuple(sorted(explicit_eids)) if explicit_eids else (4, 16)
                cat = cat or "sysmon_service"
            else:
                skipped_unmapped += 1
                continue

            cond_str = det.get("condition")
            if not cond_str or isinstance(cond_str, list):
                skipped_unmapped += 1
                continue

            blocks: dict[str, Callable[[dict[str, str | None]], bool]] = {}
            used_cols: set[str] = set()
            for k, v in det.items():
                if k in ("condition", "timeframe"):
                    continue
                b_cols, b_fn = compile_selection_block(v)
                blocks[k] = b_fn
                used_cols |= b_cols

            cond_fn = parse_condition_ast(str(cond_str), list(blocks.keys()))

            ttps: list[str] = []
            seen_ttps: set[str] = set()
            for tag in doc.get("tags") or []:
                m = ATTACK_TTP_RE.match(str(tag).strip())
                if m:
                    ttp = m.group(1).upper()
                    if ttp not in seen_ttps:
                        seen_ttps.add(ttp)
                        ttps.append(ttp)

            level = str(doc.get("level") or "informational").lower()
            if level not in SEVERITY_ORDER:
                level = "informational"

            compiled.append(
                CompiledRule(
                    rule_id=str(doc.get("id") or yml_path.stem),
                    title=str(doc.get("title") or yml_path.stem),
                    level=level,
                    category=str(cat),
                    event_ids=event_ids,
                    ttps=tuple(sorted(ttps)),
                    used_cols=used_cols,
                    blocks=blocks,
                    condition_fn=cond_fn,
                )
            )
            category_counts[str(cat)] += 1

    meta = {
        "total_yaml_files_scanned": total_yaml,
        "parse_errors": parse_errors,
        "skipped_unmapped_category": skipped_unmapped,
        "compiled_rules_evaluated": len(compiled),
        "rules_with_mitre_ttp_tags": sum(1 for r in compiled if r.ttps),
        "rules_by_category": dict(category_counts.most_common()),
    }
    return compiled, meta


def _format_str(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, float):
        if pd.isna(val):
            return None
        return str(int(val)) if val.is_integer() else str(val)
    if isinstance(val, bool):
        return "true" if val else "false"
    s = str(val)
    return s if s else None


def _build_virt_fields(df: pd.DataFrame) -> pd.DataFrame:
    """Add virtual normalized string columns needed by Sigma rules (temporary in-memory)."""
    # _virt_hashes: prefer raw hash if meaningful, else synthesize MD5=...,SHA256=...,IMPHASH=...
    hashes_out: list[str | None] = []
    for h_raw, m, s, imp in zip(df["hash"], df["md5"], df["sha256"], df["imphash"]):
        if isinstance(h_raw, str) and h_raw and h_raw != "Unknown":
            hashes_out.append(h_raw)
        else:
            parts = []
            if isinstance(m, str) and m:
                parts.append(f"MD5={m}")
            if isinstance(s, str) and s:
                parts.append(f"SHA256={s}")
            if isinstance(imp, str) and imp:
                parts.append(f"IMPHASH={imp}")
            hashes_out.append(",".join(parts) if parts else None)
    df["_virt_hashes"] = hashes_out

    # _virt_granted_access: decimal -> hex 0x... (Sysmon/Sigma native hex format)
    ga_out: list[str | None] = []
    for ga in df["granted_access"]:
        if isinstance(ga, str) and ga:
            try:
                ga_out.append(f"0x{int(ga):x}")
            except ValueError:
                ga_out.append(ga)
        else:
            ga_out.append(None)
    df["_virt_granted_access"] = ga_out

    # _virt_filename: target_filename for file events, fallback image_loaded for driver_load
    df["_virt_filename"] = df["target_filename"].where(df["target_filename"].notna(), df["image_loaded"])
    return df


def run_stage3(in_parquet: Path, sigma_root: Path, out_parquet: Path, reports_dir: Path) -> dict[str, Any]:
    reports_dir.mkdir(parents=True, exist_ok=True)
    out_parquet.parent.mkdir(parents=True, exist_ok=True)

    print(f"Loading SigmaHQ rules from {sigma_root} ...")
    rules, rule_meta = load_sigma_rules(sigma_root)
    print(f"Loaded {rule_meta['compiled_rules_evaluated']} rules ({rule_meta['rules_with_mitre_ttp_tags']} with ATT&CK TTP tags).")

    # Group rules by Sysmon event_id
    rules_by_eid: dict[int, list[CompiledRule]] = defaultdict(list)
    for r in rules:
        for eid in r.event_ids:
            rules_by_eid[eid].append(r)

    df = pd.read_parquet(in_parquet)
    n_rows = len(df)
    print(f"Loaded {n_rows:,} rows from {in_parquet}")

    df = _build_virt_fields(df)

    # Prepare output arrays
    matched_titles_arr: list[list[str]] = [[] for _ in range(n_rows)]
    matched_ttps_arr: list[set[str]] = [set() for _ in range(n_rows)]
    max_sev_num: list[int] = [0] * n_rows
    sev_names = {v: k for k, v in SEVERITY_ORDER.items()}

    # Evaluate per event_id bucket using unique field-signature deduplication for speed
    for eid, eid_rules in sorted(rules_by_eid.items()):
        mask = df["event_id"] == eid
        idx_arr = df.index[mask].to_numpy()
        if len(idx_arr) == 0:
            continue

        used_cols = sorted({c for r in eid_rules for c in r.used_cols if c in df.columns})
        if not used_cols:
            continue

        # Convert needed columns to normalized string tuples once
        sub = df.loc[idx_arr, used_cols]
        col_lists = [[_format_str(v) for v in sub[c].tolist()] for c in used_cols]
        n_sub = len(idx_arr)

        sig_to_rows: dict[tuple[str | None, ...], list[int]] = defaultdict(list)
        for pos in range(n_sub):
            sig = tuple(col_lists[ci][pos] for ci in range(len(used_cols)))
            sig_to_rows[sig].append(int(idx_arr[pos]))

        for sig, orig_indices in sig_to_rows.items():
            row_dict = dict(zip(used_cols, sig))
            hits_titles: list[str] = []
            hits_ttps: set[str] = set()
            best_sev = 0
            for rule in eid_rules:
                if rule.matches(row_dict):
                    hits_titles.append(rule.title)
                    hits_ttps.update(rule.ttps)
                    s_val = SEVERITY_ORDER[rule.level]
                    if s_val > best_sev:
                        best_sev = s_val
            if hits_titles:
                for ri in orig_indices:
                    matched_titles_arr[ri].extend(hits_titles)
                    matched_ttps_arr[ri].update(hits_ttps)
                    if best_sev > max_sev_num[ri]:
                        max_sev_num[ri] = best_sev

        print(f"  Evaluated Event ID {eid:2d}: {n_sub:6d} rows ({len(sig_to_rows):5d} unique sigs) x {len(eid_rules):4d} rules")

    # Drop temporary virtual columns before saving
    df = df.drop(columns=["_virt_hashes", "_virt_granted_access", "_virt_filename"])

    # Deduplicate rule titles per row (preserving order) & sort TTP IDs
    sigma_matched = [len(t) > 0 for t in matched_titles_arr]
    sigma_rule_count = [len(dict.fromkeys(t)) for t in matched_titles_arr]
    sigma_rule_titles = [json.dumps(list(dict.fromkeys(t))) for t in matched_titles_arr]
    sigma_ttp_ids = [json.dumps(sorted(ttps)) for ttps in matched_ttps_arr]
    sigma_max_severity = [sev_names[s] for s in max_sev_num]

    df["sigma_matched"] = sigma_matched
    df["sigma_rule_count"] = pd.Series(sigma_rule_count, dtype="int32")
    df["sigma_rule_titles"] = sigma_rule_titles
    df["sigma_ttp_ids"] = sigma_ttp_ids
    df["sigma_max_severity"] = sigma_max_severity

    orig_schema = pq.read_schema(in_parquet)
    out_schema = pa.schema(
        list(orig_schema)
        + [
            pa.field("sigma_matched", pa.bool_()),
            pa.field("sigma_rule_count", pa.int32()),
            pa.field("sigma_rule_titles", pa.string()),
            pa.field("sigma_ttp_ids", pa.string()),
            pa.field("sigma_max_severity", pa.string()),
        ]
    )
    table = pa.Table.from_pandas(df, schema=out_schema, preserve_index=False)
    pq.write_table(table, out_parquet, compression="zstd")

    # Build reports/stage3_ttp_distribution.csv
    ttp_counts: dict[str, Counter[str]] = defaultdict(Counter)
    for lbl, ttps_set in zip(df["lineage_label"], matched_ttps_arr):
        for ttp in ttps_set:
            ttp_counts[ttp]["total"] += 1
            ttp_counts[ttp][str(lbl)] += 1

    ttp_rows = []
    for ttp, cnts in ttp_counts.items():
        mal_h = cnts["malware_lineage"]
        ben_h = cnts["benign_background"]
        unr_h = cnts["unresolved"]
        denom = mal_h + ben_h
        prec_proxy = round(mal_h / denom, 4) if denom > 0 else None
        ttp_rows.append(
            {
                "ttp_id": ttp,
                "total_hits": cnts["total"],
                "malware_lineage_hits": mal_h,
                "benign_background_hits": ben_h,
                "unresolved_hits": unr_h,
                "precision_proxy": prec_proxy,
            }
        )
    ttp_df = pd.DataFrame(ttp_rows).sort_values(["total_hits", "ttp_id"], ascending=[False, True])
    ttp_csv_path = reports_dir / "stage3_ttp_distribution.csv"
    ttp_df.to_csv(ttp_csv_path, index=False)

    # Build reports/stage3_sigma_report.json
    lineage_summary: dict[str, Any] = {}
    for lbl in ("malware_lineage", "injected_target", "benign_background", "unresolved"):
        sub = df[df["lineage_label"] == lbl]
        tot = len(sub)
        m_cnt = int(sub["sigma_matched"].sum())
        t_cnt = int((sub["sigma_ttp_ids"] != "[]").sum())
        lineage_summary[lbl] = {
            "total_rows": tot,
            "sigma_matched_rows": m_cnt,
            "sigma_match_rate_pct": round(100.0 * m_cnt / tot, 2) if tot > 0 else 0.0,
            "ttp_tagged_rows": t_cnt,
            "ttp_tag_rate_pct": round(100.0 * t_cnt / tot, 2) if tot > 0 else 0.0,
        }

    per_family: dict[str, Any] = {}
    for fam, grp in df.groupby("family_name"):
        mal_grp = grp[grp["lineage_label"] == "malware_lineage"]
        mal_tot = len(mal_grp)
        mal_m = int(mal_grp["sigma_matched"].sum())
        mal_ttp_rows = int((mal_grp["sigma_ttp_ids"] != "[]").sum())
        unique_ttps = sorted({t for s in mal_grp["sigma_ttp_ids"] for t in json.loads(s)})
        per_family[str(fam)] = {
            "total_rows": int(len(grp)),
            "total_sigma_matched": int(grp["sigma_matched"].sum()),
            "malware_lineage_rows": mal_tot,
            "malware_lineage_sigma_matched": mal_m,
            "malware_lineage_match_rate_pct": round(100.0 * mal_m / mal_tot, 2) if mal_tot > 0 else 0.0,
            "malware_lineage_ttp_rows": mal_ttp_rows,
            "distinct_malware_ttps": unique_ttps,
        }

    fams_with_mal = [f for f, v in per_family.items() if v["malware_lineage_rows"] > 0]
    fams_with_ttp = [f for f, v in per_family.items() if len(v["distinct_malware_ttps"]) > 0]
    fams_zero_ttp = sorted(f for f in per_family if len(per_family[f]["distinct_malware_ttps"]) == 0)

    total_matched = int(df["sigma_matched"].sum())
    report = {
        "input_parquet": str(in_parquet),
        "output_parquet": str(out_parquet),
        "sigma_rules_meta": rule_meta,
        "total_rows": n_rows,
        "total_sigma_matched_rows": total_matched,
        "overall_match_rate_pct": round(100.0 * total_matched / n_rows, 2),
        "distinct_ttps_detected": len(ttp_df),
        "by_lineage_label": lineage_summary,
        "families_total": len(per_family),
        "families_with_malware_ttp_match": len(fams_with_ttp),
        "families_with_zero_malware_ttp_match": fams_zero_ttp,
        "per_family": per_family,
    }
    report_path = reports_dir / "stage3_sigma_report.json"
    with open(report_path, "w", encoding="utf-8") as rf:
        json.dump(report, rf, indent=2)

    # Print requested verification summary
    print("\n=== STAGE 3 SIGMA BASELINE SUMMARY ===")
    print(f"Rules scanned: {rule_meta['total_yaml_files_scanned']} | Evaluated: {rule_meta['compiled_rules_evaluated']} | With ATT&CK TTP tags: {rule_meta['rules_with_mitre_ttp_tags']}")
    print(f"Total rows matched: {total_matched:,} / {n_rows:,} ({report['overall_match_rate_pct']:.2f}%) | Distinct TTPs detected: {len(ttp_df)}")

    print("\n=== MATCH RATES BY LINEAGE LABEL ===")
    for lbl in ("malware_lineage", "benign_background", "unresolved"):
        v = lineage_summary[lbl]
        print(
            f"  {lbl:18s}: {v['sigma_matched_rows']:6d} / {v['total_rows']:6d} "
            f"({v['sigma_match_rate_pct']:6.2f}%) | TTP-tagged: {v['ttp_tagged_rows']:6d} ({v['ttp_tag_rate_pct']:6.2f}%)"
        )

    print("\n=== TOP 20 DETECTED MITRE ATT&CK TTPs ===")
    for _, r in ttp_df.head(20).iterrows():
        pp = f"{r['precision_proxy']:.4f}" if pd.notna(r["precision_proxy"]) else "N/A"
        print(
            f"  {r['ttp_id']:10s} | total={int(r['total_hits']):6d} | mal={int(r['malware_lineage_hits']):6d} | "
            f"benign={int(r['benign_background_hits']):5d} | unres={int(r['unresolved_hits']):4d} | prec_proxy={pp}"
        )

    print(
        f"\nFamilies with >=1 malware_lineage Sigma TTP match: {len(fams_with_ttp)} / {len(per_family)} "
        f"(0 matches: {len(fams_zero_ttp)} -> {fams_zero_ttp})"
    )
    return report


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    run_stage3(
        in_parquet=root / "data" / "processed" / "stage2_lineage.parquet",
        sigma_root=root / "data" / "sigma_rules" / "rules" / "windows",
        out_parquet=root / "data" / "processed" / "stage3_sigma_labeled.parquet",
        reports_dir=root / "reports",
    )
