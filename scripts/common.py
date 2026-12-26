"""Shared configuration for the AURA tabular insider-threat pipeline."""

import json
import random
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
DATA_PROCESSED = ROOT / "data" / "processed"
MODELS_TABULAR = ROOT / "models" / "tabular"
REPORTS_DIR = ROOT / "reports"

DATASET_NAME = "mdhuzaifa12/CERT-SLM-Dataset-v1"

RANDOM_SEED = 42

FEATURE_COLUMNS = [
    "logon_count",
    "logoff_count",
    "after_hours_logon",
    "weekend_logon",
    "distinct_pcs",
    "usb_connect",
    "usb_disconnect",
    "usb_connect_after_hours",
    "http_visits",
    "http_after_hours",
    "http_job_sites",
    "http_leak_sites",
    "http_cloud_storage",
    "day_of_week",
    "is_weekend",
]

METADATA_COLUMNS = ["user", "date", "scenario"]
LABEL_COLUMN = "label"

ALL_COLUMNS = FEATURE_COLUMNS + METADATA_COLUMNS + [LABEL_COLUMN]

DTYPE_MAP = {
    "user": "category",
    "date": "string",
    "logon_count": "int32",
    "logoff_count": "int32",
    "after_hours_logon": "int8",
    "weekend_logon": "int8",
    "distinct_pcs": "int16",
    "usb_connect": "int32",
    "usb_disconnect": "int32",
    "usb_connect_after_hours": "int32",
    "http_visits": "int32",
    "http_after_hours": "int32",
    "http_job_sites": "int32",
    "http_leak_sites": "int32",
    "http_cloud_storage": "int32",
    "day_of_week": "int8",
    "is_weekend": "int8",
    "label": "int8",
    "scenario": "int16",
}


def set_global_seed(seed=RANDOM_SEED):
    random.seed(seed)
    np.random.seed(seed)


def load_split(split_name):
    """Load a prepared split (train/validation/test) from Parquet."""
    import pandas as pd

    path = DATA_PROCESSED / f"{split_name}.parquet"
    return pd.read_parquet(path)


def save_json(obj, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False, default=str)


def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)
