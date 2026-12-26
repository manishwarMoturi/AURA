"""
Phase 1 & 2: Download CERT-SLM-Dataset-v1 splits, inspect them, validate
the provider's user-disjoint split, check for leakage, and save
memory-efficient Parquet files for downstream training.
"""

import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

from common import (
    DATA_PROCESSED,
    DATASET_NAME,
    DTYPE_MAP,
    FEATURE_COLUMNS,
    METADATA_COLUMNS,
    LABEL_COLUMN,
    REPORTS_DIR,
    save_json,
)

sys.stdout.reconfigure(encoding="utf-8")

SPLITS = ["train", "validation", "test"]


def download_split(split_name):
    from huggingface_hub import hf_hub_download

    filename = f"{split_name}.csv"
    path = hf_hub_download(
        repo_id=DATASET_NAME, filename=filename, repo_type="dataset"
    )
    return path


def load_and_cast(csv_path):
    df = pd.read_csv(csv_path)
    for col, dtype in DTYPE_MAP.items():
        if col in df.columns:
            df[col] = df[col].astype(dtype)
    return df


def inspect_split(name, df):
    info = {
        "split": name,
        "n_records": int(len(df)),
        "n_unique_users": int(df["user"].nunique()),
        "class_distribution": {
            str(k): int(v) for k, v in df[LABEL_COLUMN].value_counts().sort_index().items()
        },
        "suspicious_rate": float((df[LABEL_COLUMN] == 1).mean()),
        "scenario_distribution": {
            str(k): int(v) for k, v in df["scenario"].value_counts().sort_index().items()
        },
        "date_range": [str(df["date"].min()), str(df["date"].max())],
        "missing_values": {
            col: int(df[col].isna().sum()) for col in df.columns if df[col].isna().sum() > 0
        },
        "duplicate_records": int(df.duplicated().sum()),
        "duplicate_records_ignoring_identity": int(
            df.duplicated(subset=FEATURE_COLUMNS + [LABEL_COLUMN]).sum()
        ),
        "feature_summary": {
            col: {
                "mean": float(df[col].mean()),
                "std": float(df[col].std()),
                "min": float(df[col].min()),
                "max": float(df[col].max()),
                "median": float(df[col].median()),
            }
            for col in FEATURE_COLUMNS
        },
    }
    return info


def main():
    print("=" * 70)
    print("PHASE 1 & 2: DATASET PREPARATION")
    print("=" * 70)

    DATA_PROCESSED.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    dfs = {}
    for split in SPLITS:
        print(f"\nDownloading {split}.csv ...")
        t0 = time.time()
        path = download_split(split)
        df = load_and_cast(path)
        dfs[split] = df
        print(f"  {split}: {len(df):,} rows loaded in {time.time() - t0:.1f}s")

    report_lines = ["# CERT-SLM-Dataset-v1 — Dataset Analysis\n"]
    all_info = {}

    for split in SPLITS:
        info = inspect_split(split, dfs[split])
        all_info[split] = info

        report_lines.append(f"## Split: {split}\n")
        report_lines.append(f"- Records: {info['n_records']:,}")
        report_lines.append(f"- Unique users: {info['n_unique_users']:,}")
        report_lines.append(f"- Class distribution: {info['class_distribution']}")
        report_lines.append(f"- Suspicious rate: {info['suspicious_rate']:.5%}")
        report_lines.append(f"- Scenario distribution: {info['scenario_distribution']}")
        report_lines.append(f"- Date range: {info['date_range'][0]} to {info['date_range'][1]}")
        report_lines.append(f"- Missing values by column: {info['missing_values'] or 'none'}")
        report_lines.append(f"- Fully duplicate records: {info['duplicate_records']}")
        report_lines.append(
            f"- Duplicate records ignoring user/date identity "
            f"(same features+label from different user/day): "
            f"{info['duplicate_records_ignoring_identity']}\n"
        )

    # ------------------------------------------------------------
    # Leakage checks across splits
    # ------------------------------------------------------------
    print("\nChecking for cross-split leakage...")

    user_sets = {s: set(dfs[s]["user"].unique()) for s in SPLITS}
    overlaps = {}
    for i, a in enumerate(SPLITS):
        for b in SPLITS[i + 1 :]:
            inter = user_sets[a] & user_sets[b]
            overlaps[f"{a}_vs_{b}"] = len(inter)

    report_lines.append("## Cross-split leakage checks\n")
    report_lines.append(f"- User overlap between splits: {overlaps}")
    report_lines.append(
        "  (0 confirms the provider's user-disjoint split claim; this "
        "project did not re-split by hand, it validates the provided "
        "splits.)\n"
    )

    date_ranges = {s: (dfs[s]["date"].min(), dfs[s]["date"].max()) for s in SPLITS}
    report_lines.append(f"- Date ranges per split: { {k: [str(v[0]), str(v[1])] for k, v in date_ranges.items()} }")
    report_lines.append(
        "  Splits overlap in calendar time (the split is user-disjoint, "
        "not time-disjoint). A pure chronological holdout was not used "
        "because it is not how the provider split the data; evaluating "
        "on provider-defined, user-disjoint splits still prevents "
        "a model from memorizing a specific user's baseline behavior "
        "and being tested on that same user.\n"
    )

    # Row-level cross-split exact duplicate check on feature+label tuples
    train_feat_tuples = set(
        map(tuple, dfs["train"][FEATURE_COLUMNS + [LABEL_COLUMN]].to_numpy())
    )
    for split in ["validation", "test"]:
        other_tuples = set(
            map(tuple, dfs[split][FEATURE_COLUMNS + [LABEL_COLUMN]].to_numpy())
        )
        overlap_count = len(train_feat_tuples & other_tuples)
        pct = overlap_count / len(dfs[split]) if len(dfs[split]) else 0
        report_lines.append(
            f"- Exact feature+label row overlap between train and {split}: "
            f"{overlap_count:,} rows ({pct:.2%} of {split}). With only 15 "
            f"low-cardinality integer features, some incidental overlap "
            f"is expected even for genuinely different user-days and is "
            f"not itself proof of leakage; user-level disjointness is the "
            f"relevant leakage guard here.\n"
        )

    # ------------------------------------------------------------
    # Save processed Parquet files (metadata retained, not used as
    # model input features)
    # ------------------------------------------------------------
    for split in SPLITS:
        out_path = DATA_PROCESSED / f"{split}.parquet"
        dfs[split].to_parquet(out_path, index=False)
        print(f"Saved {out_path} ({out_path.stat().st_size / 1e6:.1f} MB)")

    save_json(all_info, REPORTS_DIR / "dataset_inspection.json")
    save_json(overlaps, REPORTS_DIR / "dataset_user_overlap.json")

    with open(REPORTS_DIR / "dataset_analysis.md", "w", encoding="utf-8") as f:
        f.write("\n".join(report_lines))

    print("\nSaved reports/dataset_analysis.md")
    print("Saved reports/dataset_inspection.json")
    print("\nDone.")


if __name__ == "__main__":
    main()
