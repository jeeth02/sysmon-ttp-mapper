"""
Stage 2: Process-Lineage Tree Reconstruction & 4-Class Attribution.

Reads data/processed/stage1_sysmon_clean.parquet, builds directed parent-child
process trees per (capture_name, hostname) using normalized parent_process_guid
-> process_guid from Sysmon Event ID 1, seeds root malware processes, propagates
malware_lineage down child trees and owned events, separates injected_target
processes targeted via Event ID 8 / 10, and classifies remaining rows into
benign_background or unresolved.

Outputs:
  - data/processed/stage2_lineage.parquet (all 96 cols + 4 attribution cols)
  - reports/stage2_lineage_report.json
  - reports/stage2_root_seeds.csv
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

# Strict 12 constituent family keywords for shared_apt_goad_12
SHARED_12_FAMILY_TOKENS = (
    "plugx",
    "zebroxy",
    "qusarrat",
    "quasarrat",
    "stonefly",
    "phantomnet",
    "gamaraedon",
    "agent_tesla",
    "agenttesla",
    "flagpro",
    "blindeagle",
    "darktrack",
    "wellmess",
    "rokrat",
)

# Core Windows / AD infrastructure + known lab/analysis tools never seeded as roots
NEVER_SEED_BASENAMES = {
    "sysmon64.exe",
    "sysmon.exe",
    "svchost.exe",
    "lsass.exe",
    "msmpeng.exe",
    "mpcmdrun.exe",
    "servermanager.exe",
    "dns.exe",
    "sihost.exe",
    "conhost.exe",
    "taskhostw.exe",
    "smss.exe",
    "explorer.exe",
    "csrss.exe",
    "services.exe",
    "wininit.exe",
    "winlogon.exe",
    "spoolsv.exe",
    "compattelrunner.exe",
    "wmiadap.exe",
    "wmiprvse.exe",
    "trustedinstaller.exe",
    "tiworker.exe",
    "dismhost.exe",
    "cleanmgr.exe",
    "vssvc.exe",
    "slui.exe",
    "sppsvc.exe",
    "installagent.exe",
    "ngentask.exe",
    "werfault.exe",
    "wermgr.exe",
    "sdiagnhost.exe",
    "lockapphost.exe",
    "logonui.exe",
    "userinit.exe",
    "dllhost.exe",
    "runtimebroker.exe",
    "searchui.exe",
    "systemsettings.exe",
    "taskmgr.exe",
    "onedrivestandaloneupdater.exe",
    "onedrive.exe",
    "filecoauth.exe",
    "microsoftedgeupdate.exe",
    "msedge.exe",
    "msedgewebview2.exe",
    "iexplore.exe",
    "velociraptor.exe",
    "processmonitorportable.exe",
    "procmon64.exe",
    "procmon.exe",
    "processhacker.exe",
    "wireshark.exe",
    "wireshark-win64-3.2.13.exe",
    "dumpcap.exe",
    "7zg.exe",
    "7zfm.exe",
    "7z2600-x64.exe",
}

LOLBIN_BASENAMES = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "schtasks.exe",
    "msiexec.exe",
    "wmic.exe",
}

NON_OS_DROP_FRAGMENTS = (
    "\\users\\",
    "\\appdata\\",
    "\\temp\\",
    "\\tmp\\",
    "\\programdata\\",
    "\\public\\",
    "\\recovery\\",
)

STANDARD_BENIGN_PATH_PREFIXES = (
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "c:\\windows\\",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
)

# Known benign OS/lab command patterns for LOLBins (avoid seeding routine OS maintenance)
BENIGN_LOLBIN_CMD_PATTERNS = (
    "write-host 'final result: 1'",
    "sc.exe start sysmon64",
    "shell32.dll,shcreatelocalserverrundll",
    "inetcpl.cpl,clearmytracksbyprocess",
    "pcasvc.dll,pcapatchsdbtask",
    "sysmain.dll,pfsvwsswapassessmenttask",
    "startupscan.dll,susruntask",
    "dfdts.dll,dfdgetdefaultpolicyandsmart",
    "windows.storage.applicationdata.dll,cleanuptemporarystate",
    "windows.staterepositoryclient.dll,",
    "generaltel.dll,runinusercxt",
    "checkstatus.bat",
    "silcollector.cmd",
    "softwareinventorylogging",
    "sc.exe qc npcap",
    "reg query \"hklm\\software\\wow6432node\\npcap\"",
    "-addstore -f root .\\lab_c2.cer",
    "start pushtoinstall registration",
    "start wuauserv",
    "start w32time task_started",
)

SUSPICIOUS_CMD_PATTERNS = (
    "-enc ",
    "-encodedcommand",
    "-exec bypass",
    "-executionpolicy bypass",
    "-windowstyle hidden",
    " -w h ",
    "add-mppreference",
    "certutil -decode",
    "certutil.exe\" -decode",
    " -urlcache ",
    "invoke-expression",
    "downloadstring",
    "get-ciminstance",
    "antivirusproduct",
    "infpub.dat",
    "bcdedit",
    "shutdown.exe /r",
    "currentversion\\run",
    "\\users\\",
    "\\appdata\\",
    "\\programdata\\",
    "\\temp\\",
    "desktop\\",
    ".ocx",
    ".vbs",
    ".vbe",
    ".jse",
    ".wsf",
    ".hta",
    ".bat",
    ".js\"",
    ".js ",
    "c:\\windows\\ca8784e8fe5b0",
    "c:\\recovery\\",
    "c:\\temp\\",
)

SHA256_EXE_RE = re.compile(r"[0-9a-f]{32,64}\.(?:exe|dll|ocx|tmp|dat)$", re.IGNORECASE)


def strip_win_prefix(path: str) -> str:
    low = path.strip().lower()
    if low.startswith("\\\\?\\"):
        low = low[4:]
    return low


def get_basename(path: str | None) -> str:
    if not path:
        return ""
    return strip_win_prefix(path).rsplit("\\", 1)[-1]


def family_tokens(family_name: str, capture_name: str) -> list[str]:
    """Derive normalized search tokens from family_name/capture_name (ignoring numeric suffixes)."""
    tokens: set[str] = set()
    for raw in (family_name, capture_name):
        s = (raw or "").strip().lower()
        if not s:
            continue
        base = re.sub(r"(?:_[12]f|\d+[a-z]?)$", "", s)
        for cand in (s, base):
            # Ignore very short ambiguous substrings (<4 chars) like 'ear', 'nw', 'gm'
            if len(cand) >= 4:
                tokens.add(cand)
    return sorted(tokens)


def is_benign_tool_or_os(image_low: str, base: str, parent_base: str, cmd_low: str) -> bool:
    """Return True if an Event 1 process is clearly a known Windows/lab-tool process."""
    # Masquerading ShellExperienceHost outside SystemApps (e.g., DCRat) must NOT be treated as benign
    if base == "shellexperiencehost.exe":
        return "\\windows\\systemapps\\" in image_low

    if base in NEVER_SEED_BASENAMES:
        return True

    # Windows Servicing / Defender / Velociraptor / .NET / WinSxS
    if any(
        image_low.startswith(p)
        for p in (
            "c:\\windows\\winsxs\\",
            "c:\\windows\\servicing\\",
            "c:\\windows\\microsoft.net\\",
            "c:\\windows\\systemapps\\",
            "c:\\windows\\adws\\",
            "c:\\program files\\windows defender\\",
            "c:\\program files\\velociraptor\\",
            "c:\\program files\\wireshark\\",
            "c:\\program files\\7-zip\\",
            "c:\\program files\\process hacker 2\\",
            "c:\\program files (x86)\\microsoft\\edge\\",
            "c:\\program files (x86)\\microsoft\\edgeupdate\\",
            "c:\\program files (x86)\\microsoft\\edgewebview\\",
            "c:\\program files\\internet explorer\\",
            "c:\\program files (x86)\\internet explorer\\",
        )
    ):
        return True

    # Benign System32 binaries outside LOLBins
    if image_low.startswith(("c:\\windows\\system32\\", "c:\\windows\\syswow64\\")) and base not in LOLBIN_BASENAMES:
        return True

    # Known benign LOLBin invocations
    if base in LOLBIN_BASENAMES:
        if any(pat in cmd_low for pat in BENIGN_LOLBIN_CMD_PATTERNS):
            return True
        if parent_base in ("svchost.exe", "compattelrunner.exe", "velociraptor.exe") and not any(
            susp in cmd_low for susp in ("\\programdata\\", "\\users\\", "\\temp\\", "-enc", "certutil -decode", "infpub.dat")
        ):
            return True
        # Bare interactive shells from explorer/RuntimeBroker without malicious arguments
        stripped_cmd = cmd_low.strip().strip('"')
        if base in ("cmd.exe", "powershell.exe") and stripped_cmd == image_low and parent_base in ("explorer.exe", "runtimebroker.exe"):
            return True

    return False


def evaluate_root_seed(row: dict[str, Any]) -> str | None:
    """Determine if an Event 1 row is a root malware seed and return lineage_reason (or None)."""
    capture_name = row["capture_name"]
    family_name = row["family_name"]
    img_low = strip_win_prefix(row["image"] or "")
    base = get_basename(img_low)
    parent_base = get_basename(row["parent_image"] or "")
    orig_low = (row["original_filename"] or "").strip().lower()
    cmd_low = (row["command_line"] or "").strip().lower()
    combined_meta = f"{img_low} | {orig_low} | {cmd_low}"

    # Strict seeding mode for shared_apt_goad_12
    if capture_name == "shared_apt_goad_12":
        if base in NEVER_SEED_BASENAMES:
            return None
        if img_low.startswith(("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\")):
            # Only seed if explicit constituent family name appears
            if any(tok in combined_meta for tok in SHARED_12_FAMILY_TOKENS):
                return "strict_shared12_family_match"
            return None
        if any(tok in combined_meta for tok in SHARED_12_FAMILY_TOKENS):
            return "strict_shared12_family_match"
        if any(frag in img_low for frag in NON_OS_DROP_FRAGMENTS) and not is_benign_tool_or_os(img_low, base, parent_base, cmd_low):
            return "strict_shared12_non_os_drop"
        return None

    # Standard captures
    if is_benign_tool_or_os(img_low, base, parent_base, cmd_low):
        return None

    # 1) Explicit family/capture token match
    toks = family_tokens(family_name, capture_name)
    if any(tok in combined_meta for tok in toks):
        return "family_token_match"

    # 2) Non-system drop directories or root C:\Windows\ malware payloads/masquerades
    if any(frag in img_low for frag in NON_OS_DROP_FRAGMENTS):
        return "non_system_drop_path"

    if SHA256_EXE_RE.search(base):
        return "sha256_payload_binary"

    # Non-standard executables directly in C:\Windows\ (e.g., dispci.exe, PSEXESVC.EXE, *.ocx, *.dat, *.tmp)
    if img_low.startswith("c:\\windows\\") and not img_low.startswith(
        ("c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\windows\\winsxs\\", "c:\\windows\\servicing\\", "c:\\windows\\microsoft.net\\", "c:\\windows\\systemapps\\", "c:\\windows\\adws\\", "c:\\windows\\immersivecontrolpanel\\")
    ):
        return "windows_root_dropped_binary"

    # Masqueraded system binary outside canonical Windows folder (e.g., DCRat ShellExperienceHost)
    if base == "shellexperiencehost.exe" and "\\windows\\systemapps\\" not in img_low:
        return "masqueraded_binary_path"

    # 3) Suspicious LOLBin / script execution
    if base in LOLBIN_BASENAMES:
        if any(pat in cmd_low for pat in SUSPICIOUS_CMD_PATTERNS):
            return "suspicious_lolbin_execution"
        if base in ("wscript.exe", "cscript.exe", "mshta.exe"):
            return "suspicious_script_host"
        if parent_base in ("wmiprvse.exe",) and base in ("cmd.exe", "powershell.exe", "regsvr32.exe", "rundll32.exe"):
            return "suspicious_wmi_lolbin"

    return None


def is_standard_benign_path(image: str | None) -> bool:
    if not image:
        return False
    low = strip_win_prefix(image)
    if low == "system":
        return True
    if low == "<unknown process>":
        return False
    return low.startswith(STANDARD_BENIGN_PATH_PREFIXES)


def run_stage2(in_parquet: Path, out_parquet: Path, reports_dir: Path) -> dict[str, Any]:
    reports_dir.mkdir(parents=True, exist_ok=True)
    out_parquet.parent.mkdir(parents=True, exist_ok=True)

    df = pd.read_parquet(in_parquet)
    n_rows = len(df)
    print(f"Loaded {n_rows:,} rows from {in_parquet}")

    # Normalize grouping key (capture_name, hostname_norm)
    host_norm = df["hostname"].fillna("__none__").astype(str)
    df["_host_norm"] = host_norm

    # Extract Event 1 rows for process tree construction and seeding
    e1 = df[df["event_id"] == 1]

    # Pre-index Event 1 graphs per (capture_name, _host_norm)
    # children[(cap, host)][parent_guid] -> list of child_guids
    children: dict[tuple[str, str], dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    e1_info: dict[tuple[str, str, str], dict[str, Any]] = {}
    candidate_roots: dict[tuple[str, str], dict[str, str]] = defaultdict(dict)

    for row in e1[
        [
            "capture_name",
            "family_name",
            "_host_norm",
            "process_guid",
            "parent_process_guid",
            "image",
            "parent_image",
            "original_filename",
            "command_line",
        ]
    ].to_dict("records"):
        cap = row["capture_name"]
        host = row["_host_norm"]
        pguid = row["process_guid"]
        ppguid = row["parent_process_guid"]
        if not pguid:
            continue
        key = (cap, host)
        if (cap, host, pguid) not in e1_info:
            e1_info[(cap, host, pguid)] = row
        if ppguid and ppguid != pguid:
            if pguid not in children[key][ppguid]:
                children[key][ppguid].append(pguid)
        reason = evaluate_root_seed(row)
        if reason is not None and pguid not in candidate_roots[key]:
            candidate_roots[key][pguid] = reason

    # Also check non-Event-1 pre-existing dropped malware binaries (e.g., relocated SHA256 exe without Event 1)
    e1_guid_set = set(e1["process_guid"].dropna().unique())
    non_e1_candidates = df[
        (df["event_id"] != 1)
        & (df["process_guid"].notna())
        & (~df["process_guid"].isin(e1_guid_set))
    ]
    for row in non_e1_candidates[["capture_name", "family_name", "_host_norm", "process_guid", "image"]].drop_duplicates(
        subset=["capture_name", "_host_norm", "process_guid"]
    ).to_dict("records"):
        cap = row["capture_name"]
        host = row["_host_norm"]
        pguid = row["process_guid"]
        img_low = strip_win_prefix(row["image"] or "")
        base = get_basename(img_low)
        if base in NEVER_SEED_BASENAMES or is_standard_benign_path(row["image"]) or img_low == "<unknown process>":
            continue
        if cap == "shared_apt_goad_12":
            if any(tok in img_low for tok in SHARED_12_FAMILY_TOKENS):
                candidate_roots[(cap, host)][pguid] = "strict_shared12_non_eid1_family"
                e1_info[(cap, host, pguid)] = {**row, "command_line": None}
        else:
            if SHA256_EXE_RE.search(base) or (
                any(frag in img_low for frag in NON_OS_DROP_FRAGMENTS)
                and base not in NEVER_SEED_BASENAMES
            ):
                candidate_roots[(cap, host)][pguid] = "non_eid1_drop_binary"
                e1_info[(cap, host, pguid)] = {**row, "command_line": None}

    # Filter out candidate roots that are already descendants of another candidate root (keep minimal top-level roots)
    top_roots: dict[tuple[str, str], dict[str, str]] = defaultdict(dict)
    for key, cands in candidate_roots.items():
        adj = children.get(key, {})
        # Find all descendants reachable from any candidate (excluding self)
        reachable_from_other: set[str] = set()
        for root_guid in cands:
            q = deque(adj.get(root_guid, []))
            visited = {root_guid}
            while q:
                nxt = q.popleft()
                if nxt in visited:
                    continue
                visited.add(nxt)
                reachable_from_other.add(nxt)
                for ch in adj.get(nxt, []):
                    if ch not in visited:
                        q.append(ch)
        for root_guid, reason in cands.items():
            if root_guid not in reachable_from_other:
                top_roots[key][root_guid] = reason

    # Propagate malware_lineage via BFS from minimal top_roots
    # guid_attr[(cap, host, guid)] = (root_guid, depth, reason)
    guid_attr: dict[tuple[str, str, str], tuple[str, int, str]] = {}
    for key, roots in top_roots.items():
        cap, host = key
        adj = children.get(key, {})
        for root_guid, root_reason in roots.items():
            if (cap, host, root_guid) in guid_attr:
                continue
            guid_attr[(cap, host, root_guid)] = (root_guid, 0, root_reason)
            q = deque([(root_guid, 0)])
            while q:
                curr, depth = q.popleft()
                for ch in adj.get(curr, []):
                    if (cap, host, ch) not in guid_attr:
                        nd = depth + 1
                        ch_reason = "child_of_root" if nd == 1 else f"descendant_depth_{nd}"
                        guid_attr[(cap, host, ch)] = (root_guid, nd, ch_reason)
                        q.append((ch, nd))

    # Identify injected_target processes via Event 8 & Event 10 where source is malware_lineage and source != target
    # injected_attr[(cap, host, target_guid)] = (root_guid, depth, reason)
    injected_attr: dict[tuple[str, str, str], tuple[str, int, str]] = {}
    inj_rows = df[df["event_id"].isin([8, 10])]
    for row in inj_rows[
        ["capture_name", "_host_norm", "event_id", "source_process_guid", "target_process_guid"]
    ].to_dict("records"):
        cap = row["capture_name"]
        host = row["_host_norm"]
        src = row["source_process_guid"]
        tgt = row["target_process_guid"]
        if not src or not tgt or src == tgt:
            continue
        src_info = guid_attr.get((cap, host, src))
        if src_info is None:
            continue
        root_guid, src_depth, _ = src_info
        if (cap, host, tgt) in guid_attr:
            # Target is already part of malware_lineage (e.g., self-tree interaction)
            continue
        if (cap, host, tgt) not in injected_attr:
            eid = int(row["event_id"])
            reason = f"targeted_by_event_{eid}"
            injected_attr[(cap, host, tgt)] = (root_guid, src_depth, reason)

    # Assign 4-class labels to every row
    labels: list[str] = [""] * n_rows
    root_guids: list[str | None] = [None] * n_rows
    depths: list[int | None] = [None] * n_rows
    reasons: list[str] = [""] * n_rows

    records = df[
        [
            "capture_name",
            "_host_norm",
            "event_id",
            "process_guid",
            "source_process_guid",
            "target_process_guid",
            "image",
            "source_image",
        ]
    ].to_dict("records")

    for i, r in enumerate(records):
        cap = r["capture_name"]
        host = r["_host_norm"]
        eid = int(r["event_id"])
        pguid = r["process_guid"]
        sguid = r["source_process_guid"]
        tguid = r["target_process_guid"]

        # Event 8 / 10 attribution uses source_process_guid / target_process_guid
        if eid in (8, 10):
            src_hit = guid_attr.get((cap, host, sguid)) if sguid else None
            if src_hit is not None:
                labels[i] = "malware_lineage"
                root_guids[i] = src_hit[0]
                depths[i] = src_hit[1]
                reasons[i] = f"injection_action_event_{eid}"
                continue
            inj_src_hit = injected_attr.get((cap, host, sguid)) if sguid else None
            if inj_src_hit is not None:
                labels[i] = "injected_target"
                root_guids[i] = inj_src_hit[0]
                depths[i] = inj_src_hit[1]
                reasons[i] = f"{inj_src_hit[2]}_event_{eid}"
                continue
            owning_img = r["image"] or r["source_image"]
            if is_standard_benign_path(owning_img):
                labels[i] = "benign_background"
                reasons[i] = "standard_windows_or_app_path"
            else:
                labels[i] = "unresolved"
                reasons[i] = "orphan_or_non_system_event"
            continue

        # Standard Sysmon events owned by process_guid
        if pguid:
            mal_hit = guid_attr.get((cap, host, pguid))
            if mal_hit is not None:
                labels[i] = "malware_lineage"
                root_guids[i] = mal_hit[0]
                depths[i] = mal_hit[1]
                reasons[i] = mal_hit[2] if eid == 1 else f"event_owned_by_{mal_hit[2]}"
                continue
            inj_hit = injected_attr.get((cap, host, pguid))
            if inj_hit is not None:
                labels[i] = "injected_target"
                root_guids[i] = inj_hit[0]
                depths[i] = inj_hit[1]
                reasons[i] = inj_hit[2]
                continue

        if is_standard_benign_path(r["image"]):
            labels[i] = "benign_background"
            reasons[i] = "standard_windows_or_app_path"
        else:
            labels[i] = "unresolved"
            reasons[i] = "missing_guid_or_non_system" if not pguid or not r["image"] else "unlinked_non_system_process"

    df = df.drop(columns=["_host_norm"])
    df["lineage_label"] = labels
    df["root_malware_guid"] = root_guids
    df["lineage_depth"] = pd.Series(depths, dtype="Int32")
    df["lineage_reason"] = reasons

    # Preserve exact original Arrow types for the 96 Stage 1 columns + append 4 attribution cols
    orig_schema = pq.read_schema(in_parquet)
    out_schema = pa.schema(
        list(orig_schema)
        + [
            pa.field("lineage_label", pa.string()),
            pa.field("root_malware_guid", pa.string()),
            pa.field("lineage_depth", pa.int32()),
            pa.field("lineage_reason", pa.string()),
        ]
    )
    table = pa.Table.from_pandas(df, schema=out_schema, preserve_index=False)
    pq.write_table(table, out_parquet, compression="zstd")

    # Build reports/stage2_root_seeds.csv
    desc_counts = Counter(
        (cap, rguid)
        for cap, rguid, lbl in zip(df["capture_name"], df["root_malware_guid"], df["lineage_label"])
        if lbl == "malware_lineage" and rguid
    )
    seed_rows = []
    for (cap, host), roots in top_roots.items():
        for rguid, rreason in roots.items():
            info = e1_info[(cap, host, rguid)]
            seed_rows.append(
                {
                    "capture_name": cap,
                    "family_name": info["family_name"],
                    "hostname": None if host == "__none__" else host,
                    "process_guid": rguid,
                    "image": info["image"],
                    "command_line": info.get("command_line"),
                    "lineage_reason": rreason,
                    "total_lineage_rows": desc_counts.get((cap, rguid), 0),
                }
            )
    seeds_df = pd.DataFrame(seed_rows).sort_values(
        ["total_lineage_rows", "capture_name"], ascending=[False, True]
    )
    seeds_csv_path = reports_dir / "stage2_root_seeds.csv"
    seeds_df.to_csv(seeds_csv_path, index=False)

    # Build reports/stage2_lineage_report.json
    class_order = ["malware_lineage", "injected_target", "benign_background", "unresolved"]
    overall_counts = {c: int((df["lineage_label"] == c).sum()) for c in class_order}
    overall_pcts = {c: round(100.0 * overall_counts[c] / n_rows, 4) for c in class_order}

    per_family: dict[str, Any] = {}
    for fam, grp in df.groupby("family_name"):
        tot = len(grp)
        counts = {c: int((grp["lineage_label"] == c).sum()) for c in class_order}
        pcts = {c: round(100.0 * counts[c] / tot, 2) for c in class_order}
        per_family[str(fam)] = {"total_rows": int(tot), "counts": counts, "percentages": pcts}

    per_capture: dict[str, Any] = {}
    for cap, grp in df.groupby("capture_name"):
        tot = len(grp)
        counts = {c: int((grp["lineage_label"] == c).sum()) for c in class_order}
        pcts = {c: round(100.0 * counts[c] / tot, 2) for c in class_order}
        per_capture[str(cap)] = {"total_rows": int(tot), "counts": counts, "percentages": pcts}

    report = {
        "input_parquet": str(in_parquet),
        "output_parquet": str(out_parquet),
        "total_rows": n_rows,
        "output_columns": len(df.columns),
        "total_root_seeds": len(seeds_df),
        "overall_counts": overall_counts,
        "overall_percentages": overall_pcts,
        "zero_malware_lineage_families": sorted(
            f for f, v in per_family.items() if v["counts"]["malware_lineage"] == 0
        ),
        "per_family": per_family,
        "per_capture": per_capture,
    }
    report_path = reports_dir / "stage2_lineage_report.json"
    with open(report_path, "w", encoding="utf-8") as rf:
        json.dump(report, rf, indent=2)

    # Print requested verification summary
    print("\n=== STAGE 2 OVERALL ATTRIBUTION ===")
    for c in class_order:
        print(f"  {c:18s}: {overall_counts[c]:7d} ({overall_pcts[c]:6.2f}%)")

    print("\n=== PER-FAMILY COUNTS ===")
    for fam in sorted(per_family, key=lambda x: -per_family[x]["counts"]["malware_lineage"]):
        v = per_family[fam]
        c = v["counts"]
        print(
            f"  {fam:20s} | total={v['total_rows']:6d} | mal={c['malware_lineage']:6d} | "
            f"inj={c['injected_target']:4d} | benign={c['benign_background']:6d} | unres={c['unresolved']:5d}"
        )

    print("\nFamilies with 0 malware_lineage rows:", report["zero_malware_lineage_families"])

    print(f"\n=== TOP 25 ROOT SEEDS (out of {len(seeds_df)} total) ===")
    for _, s in seeds_df.head(25).iterrows():
        print(
            f"  {s['capture_name']:18s} | rows={s['total_lineage_rows']:5d} | "
            f"reason={s['lineage_reason']:28s} | img={s['image']}"
        )

    return report


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    run_stage2(
        in_parquet=root / "data" / "processed" / "stage1_sysmon_clean.parquet",
        out_parquet=root / "data" / "processed" / "stage2_lineage.parquet",
        reports_dir=root / "reports",
    )
