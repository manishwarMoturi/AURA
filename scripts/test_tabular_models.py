"""
Phase 7: Test harness for the TabularInferenceEngine against real
held-out normal and suspicious records from the test split, and
against deliberately invalid input.
"""

import sys
import json

import numpy as np

from common import FEATURE_COLUMNS, LABEL_COLUMN, load_split
from inference import TabularInferenceEngine, InvalidFeatureInput

sys.stdout.reconfigure(encoding="utf-8")


def main():
    print("=" * 70)
    print("PHASE 7: INFERENCE MODULE TEST")
    print("=" * 70)

    print("\nLoading inference engine (models loaded once)...")
    engine = TabularInferenceEngine()
    print("Engine ready.")

    test_df = load_split("test")
    normal_rows = test_df[test_df[LABEL_COLUMN] == 0].head(3)
    suspicious_rows = test_df[test_df[LABEL_COLUMN] == 1].head(3)

    print("\n--- Held-out NORMAL records ---")
    for _, row in normal_rows.iterrows():
        feat = {c: row[c] for c in FEATURE_COLUMNS}
        result = engine.predict(feat)
        print(json.dumps(result, indent=2, default=str))

    print("\n--- Held-out SUSPICIOUS records ---")
    for _, row in suspicious_rows.iterrows():
        feat = {c: row[c] for c in FEATURE_COLUMNS}
        result = engine.predict(feat)
        print(json.dumps(result, indent=2, default=str))

    print("\n--- Invalid input handling ---")
    try:
        bad = {c: 0 for c in FEATURE_COLUMNS[:-1]}  # missing one feature
        engine.predict(bad)
        print("FAILED: missing-feature input was not rejected")
    except InvalidFeatureInput as e:
        print(f"OK: missing-feature input correctly rejected: {e}")

    try:
        bad = {c: 0 for c in FEATURE_COLUMNS}
        bad["logon_count"] = "not_a_number"
        engine.predict(bad)
        print("FAILED: non-numeric input was not rejected")
    except InvalidFeatureInput as e:
        print(f"OK: non-numeric input correctly rejected: {e}")

    try:
        bad = {c: 0 for c in FEATURE_COLUMNS}
        bad["logon_count"] = float("nan")
        engine.predict(bad)
        print("FAILED: NaN input was not rejected")
    except InvalidFeatureInput as e:
        print(f"OK: NaN input correctly rejected: {e}")

    print("\nDone.")


if __name__ == "__main__":
    main()
