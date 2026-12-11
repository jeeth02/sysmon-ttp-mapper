"""
Stage 4: Leak-Free Family-Grouped ML Bouncer (malware_lineage vs. benign_background).

Performs a 5-fold StratifiedGroupKFold split grouped by family_name (selecting
Fold 0 as the 80/20 Train/Test split), engineers zero-leakage behavioral and
TF-IDF features (fit strictly on Train), caps Train malware_lineage rows at 2,000
per family (leaving Test completely unaltered), and benchmarks Logistic Regression,
Random Forest, and LightGBM against the Stage 3 Sigma baseline on the exact
held-out Test set.

Outputs:
  - reports/stage4_split_manifest.json
  - reports/stage4_ml_report.json
  - reports/stage4_test_family_comparison.csv
  - data/models/best_bouncer_pipeline.joblib
  - data/models/stage4_test_predictions.parquet
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

try:
    from lightgbm import LGBMClassifier

    HAS_LIGHTGBM = True
except ImportError:
    HAS_LIGHTGBM = False

TRAIN_MAL_CAP_PER_FAMILY = 2000
RANDOM_STATE = 42

STANDARD_BENIGN_PREFIXES = (
    "c:\\windows\\",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
)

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
    "reg.exe",
    "sc.exe",
    "net.exe",
    "net1.exe",
    "whoami.exe",
    "nltest.exe",
    "bcdedit.exe",
    "vssadmin.exe",
}

SCRIPT_ENGINE_BASENAMES = {
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "cmd.exe",
}

SCRIPT_EXT_RE = re.compile(r"\.(?:ps1|vbs|vbe|js|jse|wsf|bat|cmd|hta)\b", re.IGNORECASE)
ENCODED_CMD_PATTERNS = (
    "-enc",
    "-encodedcommand",
    "frombase64string",
    "-windowstyle hidden",
    " -w h ",
    " -w hidden",
    "-exec bypass",
    "-executionpolicy bypass",
    "invoke-expression",
    ";iex(",
    "downloadstring",
    "downloadfile",
    "certutil -decode",
    "certutil.exe\" -decode",
    "add-mppreference",
)
HEX_HASH_RE = re.compile(r"\b[0-9a-f]{32,64}\b", re.IGNORECASE)
GUID_RE = re.compile(
    r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?",
    re.IGNORECASE,
)


def shannon_entropy(text: str) -> float:
    """Compute character-level Shannon entropy in bits."""
    if not text:
        return 0.0
    n = len(text)
    counts = Counter(text)
    return float(-sum((c / n) * math.log2(c / n) for c in counts.values()))


def normalize_behavioral_text(val: Any) -> str:
    """Normalize text for TF-IDF while preventing family-hash memorization."""
    if val is None or (isinstance(val, float) and pd.isna(val)):
        return ""
    s = str(val).strip().lower()
    if not s:
        return ""
    if s.startswith("\\\\?\\"):
        s = s[4:]
    s = HEX_HASH_RE.sub(" __hexhash__ ", s)
    s = GUID_RE.sub(" __guid__ ", s)
    return s


def build_feature_frame(df: pd.DataFrame) -> pd.DataFrame:
    """Extract strictly leak-free behavioral features from Stage 3 rows."""
    # For Event ID 8/10 where image is null, use acting source_image
    eff_img = df["image"].where(df["image"].notna(), df["source_image"]).fillna("").astype(str)
    parent_img = df["parent_image"].fillna("").astype(str)
    cmd = df["command_line"].fillna("").astype(str)
    tgt_file = df["target_filename"].fillna("").astype(str)
    tgt_obj = df["target_object"].fillna("").astype(str)
    qname = df["query_name"].fillna("").astype(str)

    eff_img_low = eff_img.str.strip().str.lower().str.replace(r"^\\\\\?\\", "", regex=True)
    basenames = eff_img_low.str.rsplit("\\", n=1).str[-1]
    cmd_low = cmd.str.strip().str.lower()

    is_non_sys = (
        (eff_img_low != "")
        & (eff_img_low != "system")
        & (~eff_img_low.str.startswith(STANDARD_BENIGN_PREFIXES))
    ).astype(np.int8)

    has_cmd = (cmd.str.strip() != "").astype(np.int8)
    is_lolbin = basenames.isin(LOLBIN_BASENAMES).astype(np.int8)
    is_script = (
        basenames.isin(SCRIPT_ENGINE_BASENAMES) | cmd_low.str.contains(SCRIPT_EXT_RE, regex=True)
    ).astype(np.int8)

    enc_rx = re.compile("|".join(re.escape(p) for p in ENCODED_CMD_PATTERNS), re.IGNORECASE)
    has_encoded = cmd_low.str.contains(enc_rx, regex=True).astype(np.int8)

    has_net = (df["dst_ip"].notna() | df["dst_port"].notna()).astype(np.int8)
    has_reg = (tgt_obj.str.strip() != "").astype(np.int8)
    cmd_len = cmd.str.len().astype(np.float32)
    cmd_ent = pd.Series([shannon_entropy(s) for s in cmd.tolist()], index=df.index, dtype=np.float32)

    dst_port_num = pd.to_numeric(df["dst_port"], errors="coerce").fillna(-1.0).astype(np.float32)
    event_id_num = pd.to_numeric(df["event_id"], errors="coerce").fillna(-1).astype(np.int32)

    init_str = df["initiated"].map({True: "true", False: "false"}).fillna("missing").astype(str)
    proto_str = df["protocol"].fillna("missing").astype(str).str.lower()
    integ_str = df["integrity_level"].fillna("missing").astype(str).str.lower()

    return pd.DataFrame(
        {
            # Numeric / structural
            "event_id": event_id_num.astype(np.float32),
            "destination_port": dst_port_num,
            "is_non_system_path": is_non_sys,
            "has_command_line": has_cmd,
            "is_lolbin_image": is_lolbin,
            "is_script_engine": is_script,
            "has_encoded_cmd": has_encoded,
            "has_network_dest": has_net,
            "has_registry_target": has_reg,
            "cmd_length": cmd_len,
            "cmd_entropy": cmd_ent,
            # Categorical (one-hot encoded)
            "event_id_cat": event_id_num.astype(str),
            "integrity_level": integ_str,
            "protocol": proto_str,
            "initiated": init_str,
            # Normalized text fields
            "image_txt": [normalize_behavioral_text(v) for v in eff_img.tolist()],
            "parent_image_txt": [normalize_behavioral_text(v) for v in parent_img.tolist()],
            "command_line_txt": [normalize_behavioral_text(v) for v in cmd.tolist()],
            "target_filename_txt": [normalize_behavioral_text(v) for v in tgt_file.tolist()],
            "target_object_txt": [normalize_behavioral_text(v) for v in tgt_obj.tolist()],
            "query_name_txt": [normalize_behavioral_text(v) for v in qname.tolist()],
        },
        index=df.index,
    )


def build_preprocessor() -> ColumnTransformer:
    """Create behavioral ColumnTransformer (fit strictly on Train)."""
    numeric_cols = [
        "event_id",
        "destination_port",
        "is_non_system_path",
        "has_command_line",
        "is_lolbin_image",
        "is_script_engine",
        "has_encoded_cmd",
        "has_network_dest",
        "has_registry_target",
        "cmd_length",
        "cmd_entropy",
    ]
    cat_cols = ["event_id_cat", "integrity_level", "protocol", "initiated"]

    tok_pat = r"(?u)[A-Za-z0-9_.\-]{2,}"
    return ColumnTransformer(
        transformers=[
            ("num", "passthrough", numeric_cols),
            ("cat", OneHotEncoder(handle_unknown="ignore"), cat_cols),
            (
                "tfidf_image",
                TfidfVectorizer(max_features=1200, ngram_range=(1, 2), min_df=2, sublinear_tf=True, token_pattern=tok_pat),
                "image_txt",
            ),
            (
                "tfidf_parent",
                TfidfVectorizer(max_features=600, ngram_range=(1, 2), min_df=2, sublinear_tf=True, token_pattern=tok_pat),
                "parent_image_txt",
            ),
            (
                "tfidf_cmd",
                TfidfVectorizer(max_features=1500, ngram_range=(1, 2), min_df=2, sublinear_tf=True, token_pattern=tok_pat),
                "command_line_txt",
            ),
            (
                "tfidf_file",
                TfidfVectorizer(max_features=1000, ngram_range=(1, 2), min_df=2, sublinear_tf=True, token_pattern=tok_pat),
                "target_filename_txt",
            ),
            (
                "tfidf_reg",
                TfidfVectorizer(max_features=1000, ngram_range=(1, 2), min_df=2, sublinear_tf=True, token_pattern=tok_pat),
                "target_object_txt",
            ),
            (
                "tfidf_dns",
                TfidfVectorizer(max_features=500, ngram_range=(1, 2), min_df=2, sublinear_tf=True, token_pattern=tok_pat),
                "query_name_txt",
            ),
        ],
        sparse_threshold=0.3,
    )


def compute_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_score: np.ndarray,
    test_families: pd.Series,
    sigma_missed_families: set[str],
) -> dict[str, Any]:
    """Compute binary classification metrics + family detection coverage."""
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    benign_fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    # Family-level detection (any TP in family's malware_lineage rows)
    mal_mask = y_true == 1
    det_fams = set(test_families[mal_mask & (y_pred == 1)].unique())
    total_mal_fams = set(test_families[mal_mask].unique())
    missed_caught = sorted(det_fams & sigma_missed_families)

    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_score)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_score)), 4),
        "benign_fpr": round(benign_fpr, 6),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
        "test_families_detected": len(det_fams),
        "test_families_with_malware": len(total_mal_fams),
        "sigma_missed_families_caught": len(missed_caught),
        "sigma_missed_families_caught_list": missed_caught,
    }


def extract_top_features(
    model_name: str,
    model_obj: Any,
    feature_names: list[str],
    top_k: int = 15,
) -> list[dict[str, Any]]:
    """Extract top K most important features from the winning model."""
    if model_name == "LogisticRegression":
        clf = model_obj.named_steps["clf"]
        importances = np.abs(clf.coef_[0])
        signed = clf.coef_[0]
        order = np.argsort(-importances)[:top_k]
        return [
            {
                "feature": feature_names[i],
                "importance": round(float(importances[i]), 6),
                "coef": round(float(signed[i]), 6),
            }
            for i in order
        ]
    if hasattr(model_obj, "feature_importances_"):
        imps = np.asarray(model_obj.feature_importances_, dtype=float)
        order = np.argsort(-imps)[:top_k]
        return [
            {"feature": feature_names[i], "importance": round(float(imps[i]), 6)}
            for i in order
        ]
    return []


def run_stage4(in_parquet: Path, reports_dir: Path, models_dir: Path) -> dict[str, Any]:
    reports_dir.mkdir(parents=True, exist_ok=True)
    models_dir.mkdir(parents=True, exist_ok=True)

    df_raw = pd.read_parquet(in_parquet)
    df = df_raw[df_raw["lineage_label"].isin(["malware_lineage", "benign_background"])].reset_index(drop=True)
    y_all = (df["lineage_label"] == "malware_lineage").astype(int).to_numpy()
    groups = df["family_name"].astype(str)

    # Leak-free 5-fold StratifiedGroupKFold split, Fold 0
    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=RANDOM_STATE)
    train_idx, test_idx = next(sgkf.split(df, y_all, groups))

    train_full_df = df.iloc[train_idx].copy()
    test_df = df.iloc[test_idx].copy()

    # Verify zero family overlap
    train_fams = set(train_full_df["family_name"].unique())
    test_fams = set(test_df["family_name"].unique())
    assert len(train_fams & test_fams) == 0, "Data leakage: family overlap between Train and Test!"

    # Cap malware_lineage per family in Train ONLY (max 2,000); never alter Test
    train_parts = []
    train_capped_details: dict[str, dict[str, int]] = {}
    for fam, grp in train_full_df.groupby("family_name", sort=True):
        mal_grp = grp[grp["lineage_label"] == "malware_lineage"]
        ben_grp = grp[grp["lineage_label"] == "benign_background"]
        raw_mal = len(mal_grp)
        if raw_mal > TRAIN_MAL_CAP_PER_FAMILY:
            mal_grp = mal_grp.sample(n=TRAIN_MAL_CAP_PER_FAMILY, random_state=RANDOM_STATE)
        train_parts.append(ben_grp)
        train_parts.append(mal_grp)
        train_capped_details[str(fam)] = {
            "raw_malware": int(raw_mal),
            "kept_malware": int(len(mal_grp)),
            "benign_background": int(len(ben_grp)),
        }
    train_df = pd.concat(train_parts, axis=0).sort_values("row_uid").reset_index(drop=True)
    test_df = test_df.sort_values("row_uid").reset_index(drop=True)

    # Identify Sigma-detected vs Sigma-missed Test families
    test_sigma_detected: list[str] = []
    test_sigma_missed: list[str] = []
    test_family_stats: dict[str, Any] = {}
    for fam in sorted(test_fams):
        f_grp = test_df[test_df["family_name"] == fam]
        f_mal = f_grp[f_grp["lineage_label"] == "malware_lineage"]
        f_ben = f_grp[f_grp["lineage_label"] == "benign_background"]
        sig_mal_hits = int(f_mal["sigma_matched"].sum())
        sig_ben_hits = int(f_ben["sigma_matched"].sum())
        if sig_mal_hits > 0:
            test_sigma_detected.append(fam)
        else:
            test_sigma_missed.append(fam)
        test_family_stats[fam] = {
            "total_rows": int(len(f_grp)),
            "malware_lineage": int(len(f_mal)),
            "benign_background": int(len(f_ben)),
            "sigma_mal_hits": sig_mal_hits,
            "sigma_benign_fp": sig_ben_hits,
        }

    split_manifest = {
        "split_method": "StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42) -> Fold 0",
        "excluded_unresolved_rows": int((df_raw["lineage_label"] == "unresolved").sum()),
        "train_malware_cap_per_family": TRAIN_MAL_CAP_PER_FAMILY,
        "family_overlap_count": 0,
        "train": {
            "families_count": len(train_fams),
            "families": sorted(train_fams),
            "raw_rows": int(len(train_full_df)),
            "capped_rows": int(len(train_df)),
            "capped_malware_lineage": int((train_df["lineage_label"] == "malware_lineage").sum()),
            "benign_background": int((train_df["lineage_label"] == "benign_background").sum()),
            "per_family_counts": train_capped_details,
        },
        "test": {
            "families_count": len(test_fams),
            "families": sorted(test_fams),
            "total_rows": int(len(test_df)),
            "malware_lineage": int((test_df["lineage_label"] == "malware_lineage").sum()),
            "benign_background": int((test_df["lineage_label"] == "benign_background").sum()),
            "sigma_detected_families": sorted(test_sigma_detected),
            "sigma_missed_families": sorted(test_sigma_missed),
            "per_family_counts": test_family_stats,
        },
    }
    with open(reports_dir / "stage4_split_manifest.json", "w", encoding="utf-8") as f:
        json.dump(split_manifest, f, indent=2)

    print("=== STAGE 4 SPLIT SUMMARY (FOLD 0) ===")
    print(
        f"Train: {len(train_fams)} families | raw={len(train_full_df):,} -> capped={len(train_df):,} "
        f"(mal={split_manifest['train']['capped_malware_lineage']:,}, ben={split_manifest['train']['benign_background']:,})"
    )
    print(
        f"Test : {len(test_fams)} families | rows={len(test_df):,} "
        f"(mal={split_manifest['test']['malware_lineage']:,}, ben={split_manifest['test']['benign_background']:,})"
    )
    print(f"  Sigma-detected Test families ({len(test_sigma_detected)}): {test_sigma_detected}")
    print(f"  Sigma-missed Test families   ({len(test_sigma_missed)}): {test_sigma_missed}")

    # Build leak-free behavioral feature frames
    print("\nBuilding behavioral features (zero leakage) ...")
    X_train_df = build_feature_frame(train_df)
    X_test_df = build_feature_frame(test_df)
    y_train = (train_df["lineage_label"] == "malware_lineage").astype(int).to_numpy()
    y_test = (test_df["lineage_label"] == "malware_lineage").astype(int).to_numpy()

    preprocessor = build_preprocessor()
    X_train = preprocessor.fit_transform(X_train_df)
    X_test = preprocessor.transform(X_test_df)
    feature_names = list(preprocessor.get_feature_names_out())
    print(f"Feature matrix shapes: X_train={X_train.shape}, X_test={X_test.shape}")

    # Stage 3 Sigma Baseline on exact same held-out Test set
    sigma_missed_set = set(test_sigma_missed)
    y_pred_sigma = test_df["sigma_matched"].astype(int).to_numpy()
    y_score_sigma = test_df["sigma_rule_count"].astype(float).to_numpy()
    results: dict[str, dict[str, Any]] = {}
    results["Sigma Baseline"] = compute_metrics(
        y_test, y_pred_sigma, y_score_sigma, test_df["family_name"], sigma_missed_set
    )

    # Train 3 ML Bouncer models
    lgb_label = "LightGBM" if HAS_LIGHTGBM else "HistGradientBoosting"
    models: dict[str, Any] = {
        "LogisticRegression": Pipeline(
            [
                ("scaler", StandardScaler(with_mean=False)),
                (
                    "clf",
                    LogisticRegression(
                        class_weight="balanced",
                        max_iter=2000,
                        C=1.0,
                        random_state=RANDOM_STATE,
                    ),
                ),
            ]
        ),
        "RandomForest": RandomForestClassifier(
            n_estimators=300,
            class_weight="balanced",
            random_state=RANDOM_STATE,
            n_jobs=-1,
        ),
    }
    if HAS_LIGHTGBM:
        models[lgb_label] = LGBMClassifier(
            n_estimators=400,
            learning_rate=0.05,
            num_leaves=31,
            class_weight="balanced",
            random_state=RANDOM_STATE,
            n_jobs=-1,
            verbose=-1,
        )
    else:
        models[lgb_label] = HistGradientBoostingClassifier(
            max_iter=300,
            learning_rate=0.05,
            class_weight="balanced",
            random_state=RANDOM_STATE,
        )

    pred_probs: dict[str, np.ndarray] = {}
    pred_labels: dict[str, np.ndarray] = {}

    for name, clf in models.items():
        print(f"Training {name} ...")
        X_tr_use = X_train
        X_te_use = X_test
        if name == "HistGradientBoosting":
            X_tr_use = X_train.toarray()
            X_te_use = X_test.toarray()
        elif name == "LightGBM" and not sparse.issparse(X_train):
            X_tr_use = sparse.csr_matrix(X_train)
            X_te_use = sparse.csr_matrix(X_test)

        clf.fit(X_tr_use, y_train)
        probs = clf.predict_proba(X_te_use)[:, 1]
        preds = (probs >= 0.5).astype(int)
        pred_probs[name] = probs
        pred_labels[name] = preds
        results[name] = compute_metrics(y_test, preds, probs, test_df["family_name"], sigma_missed_set)

    # Select best model by Test F1 (tie-break PR-AUC)
    ml_names = [k for k in results if k != "Sigma Baseline"]
    best_model_name = max(ml_names, key=lambda k: (results[k]["f1"], results[k]["pr_auc"]))
    best_model_obj = models[best_model_name]
    top_features = extract_top_features(best_model_name, best_model_obj, feature_names, top_k=15)

    # Save best model pipeline bundle
    best_bundle = {
        "model_name": best_model_name,
        "preprocessor": preprocessor,
        "classifier": best_model_obj,
        "feature_names": feature_names,
        "threshold": 0.5,
    }
    joblib.dump(best_bundle, models_dir / "best_bouncer_pipeline.joblib")

    # Save Test predictions Parquet
    pred_df = test_df[
        ["row_uid", "capture_name", "family_name", "event_id", "image", "command_line", "lineage_label", "sigma_matched", "sigma_ttp_ids"]
    ].copy()
    pred_df["y_true"] = y_test
    for name in ml_names:
        slug = name.lower().replace(" ", "_")
        pred_df[f"prob_{slug}"] = pred_probs[name]
        pred_df[f"pred_{slug}"] = pred_labels[name]
    pred_df.to_parquet(models_dir / "stage4_test_predictions.parquet", index=False)

    # Per-family Test comparison CSV
    fam_rows = []
    for fam in sorted(test_fams):
        f_mask = (test_df["family_name"] == fam).to_numpy()
        f_y = y_test[f_mask]
        mal_n = int((f_y == 1).sum())
        ben_n = int((f_y == 0).sum())
        row_entry: dict[str, Any] = {
            "family_name": fam,
            "total_rows": int(f_mask.sum()),
            "malware_rows": mal_n,
            "benign_rows": ben_n,
            "sigma_missed_family": fam in sigma_missed_set,
            "sigma_tp": int(((f_y == 1) & (y_pred_sigma[f_mask] == 1)).sum()),
            "sigma_recall": round(float(((f_y == 1) & (y_pred_sigma[f_mask] == 1)).sum() / mal_n), 4) if mal_n else 0.0,
            "sigma_benign_fp": int(((f_y == 0) & (y_pred_sigma[f_mask] == 1)).sum()),
        }
        for name in ml_names:
            slug = name.lower()
            p_arr = pred_labels[name][f_mask]
            tp_m = int(((f_y == 1) & (p_arr == 1)).sum())
            fp_m = int(((f_y == 0) & (p_arr == 1)).sum())
            row_entry[f"{slug}_tp"] = tp_m
            row_entry[f"{slug}_recall"] = round(float(tp_m / mal_n), 4) if mal_n else 0.0
            row_entry[f"{slug}_benign_fp"] = fp_m
            row_entry[f"{slug}_benign_fpr"] = round(float(fp_m / ben_n), 6) if ben_n else 0.0
        fam_rows.append(row_entry)

    fam_comp_df = pd.DataFrame(fam_rows).sort_values(["sigma_missed_family", "malware_rows"], ascending=[False, False])
    fam_comp_df.to_csv(reports_dir / "stage4_test_family_comparison.csv", index=False)

    # Save Stage 4 ML JSON report
    ml_report = {
        "input_parquet": str(in_parquet),
        "best_model": best_model_name,
        "feature_count": len(feature_names),
        "test_metrics": results,
        "top_15_features": top_features,
    }
    with open(reports_dir / "stage4_ml_report.json", "w", encoding="utf-8") as f:
        json.dump(ml_report, f, indent=2)

    # Print requested verification tables
    print("\n=== SIDE-BY-SIDE HELD-OUT TEST COMPARISON ===")
    hdr = f"{'Model':20s} | {'Prec':>6s} | {'Rec':>6s} | {'F1':>6s} | {'ROC-AUC':>7s} | {'PR-AUC':>7s} | {'BenignFPR':>9s} | {'FamsDet':>7s} | {'MissedCaught':>12s}"
    print(hdr)
    print("-" * len(hdr))
    for model_key in ["Sigma Baseline"] + ml_names:
        m = results[model_key]
        print(
            f"{model_key:20s} | {m['precision']:6.4f} | {m['recall']:6.4f} | {m['f1']:6.4f} | "
            f"{m['roc_auc']:7.4f} | {m['pr_auc']:7.4f} | {m['benign_fpr']:9.6f} | "
            f"{m['test_families_detected']:2d}/{m['test_families_with_malware']:<4d} | "
            f"{m['sigma_missed_families_caught']:2d}/{len(sigma_missed_set):<9d}"
        )

    print("\n=== PER-FAMILY RECALL ON SIGMA-MISSED TEST FAMILIES ===")
    missed_df = fam_comp_df[fam_comp_df["sigma_missed_family"]]
    for _, r in missed_df.iterrows():
        ml_str = " | ".join(
            f"{n}: {int(r[f'{n.lower()}_tp'])}/{int(r['malware_rows'])} ({r[f'{n.lower()}_recall']*100:.1f}%)"
            for n in ml_names
        )
        print(f"  {r['family_name']:20s} | mal={int(r['malware_rows']):3d} | Sigma: 0/{int(r['malware_rows']):<3d} | {ml_str}")

    print(f"\n=== TOP 15 MOST IMPORTANT FEATURES ({best_model_name}) ===")
    for rank, feat in enumerate(top_features, 1):
        extra = f" (coef={feat['coef']:+.4f})" if "coef" in feat else ""
        print(f"  {rank:2d}. {feat['feature']:48s} | imp={feat['importance']:.6f}{extra}")

    return ml_report


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    run_stage4(
        in_parquet=root / "data" / "processed" / "stage3_sigma_labeled.parquet",
        reports_dir=root / "reports",
        models_dir=root / "data" / "models",
    )
