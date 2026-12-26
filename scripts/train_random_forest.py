"""Phase 3: Train a class-weighted Random Forest supervised baseline."""

import sys
import time

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedKFold, GridSearchCV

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


def main():
    set_global_seed()
    MODELS_TABULAR.mkdir(parents=True, exist_ok=True)

    print("Loading training split...")
    train_df = load_split("train")
    X_train = train_df[FEATURE_COLUMNS].to_numpy()
    y_train = train_df[LABEL_COLUMN].to_numpy()

    print(f"Train shape: {X_train.shape}, positive rate: {y_train.mean():.5%}")

    param_grid = {
        "n_estimators": [150, 300],
        "max_depth": [10, 16],
    }

    base_model = RandomForestClassifier(
        class_weight="balanced_subsample",
        random_state=RANDOM_SEED,
        n_jobs=4,
        min_samples_leaf=2,
    )

    cv = StratifiedKFold(n_splits=3, shuffle=True, random_state=RANDOM_SEED)

    search = GridSearchCV(
        base_model,
        param_grid,
        scoring="average_precision",
        cv=cv,
        n_jobs=1,
        refit=True,
        verbose=1,
    )

    print("Running bounded grid search (3-fold CV, average precision)...")
    t0 = time.time()
    search.fit(X_train, y_train)
    train_time = time.time() - t0

    print(f"Best params: {search.best_params_}")
    print(f"Best CV average precision: {search.best_score_:.4f}")
    print(f"Grid search + refit time: {train_time:.1f}s")

    model = search.best_estimator_

    model_path = MODELS_TABULAR / "random_forest.joblib"
    joblib.dump(model, model_path)
    print(f"Saved model to {model_path} ({model_path.stat().st_size / 1e6:.2f} MB)")

    save_json(
        {
            "model": "RandomForestClassifier",
            "best_params": search.best_params_,
            "cv_best_average_precision": float(search.best_score_),
            "train_time_sec": train_time,
            "train_n_samples": int(len(y_train)),
            "train_positive_rate": float(y_train.mean()),
            "feature_importances": dict(
                zip(FEATURE_COLUMNS, [float(x) for x in model.feature_importances_])
            ),
            "random_seed": RANDOM_SEED,
        },
        MODELS_TABULAR / "random_forest_train_info.json",
    )

    print("\nDone.")


if __name__ == "__main__":
    main()
