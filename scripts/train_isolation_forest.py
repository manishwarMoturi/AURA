"""
Phase 3: Train an Isolation Forest as an unsupervised anomaly-detection
candidate. Trained on normal-only training records (novelty-detection
style), never shown labels during fitting.
"""

import sys
import time

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score

from common import (
    FEATURE_COLUMNS,
    LABEL_COLUMN,
    MODELS_TABULAR,
    RANDOM_SEED,
    load_split,
    save_json,
    set_global_seed,
)

sys.stdout.reconfigure(encoding="utf-8")

# Small bounded candidate grid, evaluated by how well the resulting
# anomaly score separates known suspicious validation records from
# normal ones (labels used only for model *selection*, never for
# fitting the Isolation Forest itself).
CANDIDATE_PARAMS = [
    {"n_estimators": 100, "max_samples": 256, "contamination": "auto"},
    {"n_estimators": 200, "max_samples": 1024, "contamination": "auto"},
    {"n_estimators": 200, "max_samples": 256, "contamination": 0.002},
]


def main():
    set_global_seed()
    MODELS_TABULAR.mkdir(parents=True, exist_ok=True)

    print("Loading training and validation splits...")
    train_df = load_split("train")
    val_df = load_split("validation")

    normal_train = train_df[train_df[LABEL_COLUMN] == 0]
    X_train_normal = normal_train[FEATURE_COLUMNS].to_numpy()

    X_val = val_df[FEATURE_COLUMNS].to_numpy()
    y_val = val_df[LABEL_COLUMN].to_numpy()

    print(
        f"Fitting on {len(X_train_normal):,} normal-only training rows "
        f"(novelty detection; suspicious rows withheld from fitting)."
    )

    best = None
    trials = []

    for params in CANDIDATE_PARAMS:
        t0 = time.time()
        model = IsolationForest(
            random_state=RANDOM_SEED,
            n_jobs=4,
            **params,
        )
        model.fit(X_train_normal)
        fit_time = time.time() - t0

        # Higher score_samples = more normal; invert so higher = more
        # anomalous, matching the "suspicious" positive class direction.
        anomaly_score = -model.score_samples(X_val)
        ap = average_precision_score(y_val, anomaly_score)

        trial = {
            "params": params,
            "fit_time_sec": fit_time,
            "val_average_precision": float(ap),
        }
        trials.append(trial)
        print(f"  params={params} -> val AP={ap:.4f} (fit {fit_time:.1f}s)")

        if best is None or ap > best["val_average_precision"]:
            best = trial
            best_model = model

    print(f"\nBest params by validation AP: {best['params']}")

    model_path = MODELS_TABULAR / "isolation_forest.joblib"
    joblib.dump(best_model, model_path)
    print(f"Saved model to {model_path} ({model_path.stat().st_size / 1e6:.2f} MB)")

    save_json(
        {
            "model": "IsolationForest",
            "trained_on": "normal-only training records",
            "trials": trials,
            "best_params": best["params"],
            "best_val_average_precision": best["val_average_precision"],
            "train_n_samples": int(len(X_train_normal)),
            "random_seed": RANDOM_SEED,
            "note": (
                "Validation labels were used only to select among "
                "candidate hyperparameters, never to fit the model. "
                "Anomaly score is -score_samples (higher = more "
                "anomalous)."
            ),
        },
        MODELS_TABULAR / "isolation_forest_train_info.json",
    )

    print("\nDone.")


if __name__ == "__main__":
    main()
