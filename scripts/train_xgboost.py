"""Phase 3: Train an XGBoost classifier with positive-class weighting."""

import sys
import time

import numpy as np
import xgboost as xgb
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

    scale_pos_weight = float((y_train == 0).sum() / (y_train == 1).sum())
    print(f"Train shape: {X_train.shape}, scale_pos_weight: {scale_pos_weight:.2f}")

    param_grid = {
        "max_depth": [4, 6],
        "n_estimators": [150, 300],
    }

    base_model = xgb.XGBClassifier(
        tree_method="hist",
        n_jobs=4,
        random_state=RANDOM_SEED,
        scale_pos_weight=scale_pos_weight,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        eval_metric="aucpr",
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

    model_path = MODELS_TABULAR / "xgboost.json"
    model.save_model(str(model_path))
    print(f"Saved model to {model_path} ({model_path.stat().st_size / 1e6:.2f} MB)")

    save_json(
        {
            "model": "XGBClassifier",
            "best_params": search.best_params_,
            "scale_pos_weight": scale_pos_weight,
            "cv_best_average_precision": float(search.best_score_),
            "train_time_sec": train_time,
            "train_n_samples": int(len(y_train)),
            "train_positive_rate": float(y_train.mean()),
            "feature_importances": dict(
                zip(FEATURE_COLUMNS, [float(x) for x in model.feature_importances_])
            ),
            "random_seed": RANDOM_SEED,
        },
        MODELS_TABULAR / "xgboost_train_info.json",
    )

    print("\nDone.")


if __name__ == "__main__":
    main()
