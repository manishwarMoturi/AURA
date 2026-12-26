"""Shared helpers for the risk scoring test scripts (synthetic fixtures + result recording)."""

from __future__ import annotations

import json
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")

import numpy as np  # noqa: E402

from backend.services.risk_scoring.configuration import UEBA_GROUP_NAMES, ScoringConfig  # noqa: E402
from backend.services.risk_scoring.normalization import NormalizationTables, PercentileMap  # noqa: E402

RESULTS = ROOT / "reports" / "risk_scoring_test_results.json"


class Recorder:
    def __init__(self, suite: str):
        self.suite, self.rows, self.t0 = suite, [], time.time()

    def test(self, name: str, category: str = "synthetic_unit"):
        def deco(fn):
            t = time.time()
            try:
                detail = fn()
                ok, status = True, "PASS"
            except Exception as exc:  # noqa: BLE001
                ok, status, detail = False, "FAIL", f"{type(exc).__name__}: {exc}\n{traceback.format_exc()[-600:]}"
            self.rows.append({"test": name, "category": category, "status": status,
                              "detail": None if detail is None else str(detail)[:400],
                              "ms": round(1000 * (time.time() - t), 1)})
            print(f"  [{status}] ({category}) {name}" + ("" if ok else f" -- {str(detail)[:300]}"))
            return fn
        return deco

    def blocked(self, name, reason, category="cert_integration"):
        self.rows.append({"test": name, "category": category, "status": "BLOCKED", "detail": reason, "ms": 0})
        print(f"  [BLOCKED] ({category}) {name} -- {reason}")

    def save(self, extra: dict | None = None):
        data = json.loads(RESULTS.read_text(encoding="utf-8")) if RESULTS.exists() else {"suites": {}}
        c = {s: sum(r["status"] == s for r in self.rows) for s in ("PASS", "FAIL", "BLOCKED")}
        data["suites"][self.suite] = {"counts": c, "elapsed_sec": round(time.time() - self.t0, 2),
                                      "tests": self.rows, **(extra or {})}
        tot = {s: sum(v["counts"][s] for v in data["suites"].values()) for s in ("PASS", "FAIL", "BLOCKED")}
        data["totals"] = tot
        RESULTS.write_text(json.dumps(data, indent=1), encoding="utf-8")
        print(f"\n{self.suite}: {c['PASS']} pass / {c['FAIL']} fail / {c['BLOCKED']} blocked -> {RESULTS}")
        return c


def check(cond, msg="assertion failed"):
    if not cond:
        raise AssertionError(msg)


def expect_raises(exc_types, fn, contains: str | None = None):
    try:
        fn()
    except exc_types as e:  # noqa: PERF203
        if contains and contains not in str(e):
            raise AssertionError(f"raised {type(e).__name__} without {contains!r}: {e}") from e
        return str(e)[:160]
    raise AssertionError("expected an exception")


def synthetic_config(**over) -> ScoringConfig:
    d = dict(
        scoring_version="risk_test_v1", aggregation_method="weighted_mean_corroboration",
        sources={"xgboost": {"weight": 1.0, "required": True, "cutoff": 0.5},
                 "ueba": {"weight": 1.0, "required": True, "cutoff": 0.5},
                 "isolation_forest": {"weight": 0.0, "required": False, "cutoff": 0.5},
                 "semantic_reviewed": {"weight": 0.5, "required": False, "cutoff": 0.5}},
        normalization={"artifact": "n/a", "version": "norm_test", "sha256": None,
                       "tail_start": {"xgboost": 0.9, "isolation_forest": 0.9}, "semantic_similarity_floor": 0.9},
        ueba={"group_weights": {g: 1.0 for g in UEBA_GROUP_NAMES}, "k": 4.0,
              "ordinary_groups": ["after_hours_logon", "weekend_activity", "usb", "job_sites"],
              "ordinary_only_cap": 0.5},
        corroboration={"require_for_high": True, "extreme_single_source": 0.99, "overlap_rule": "each_unique",
                       "corroborating_sources": ["xgboost", "ueba", "isolation_forest", "semantic_reviewed"],
                       "max_bonus": 0.5},
        coverage={"min_required_coverage": 0.5},
        bands={"medium": 20.0, "high": 50.0, "critical": 90.0}, band_basis="daily",
        temporal={"half_life_days": 7.0, "evidence_floor": 20.0, "gain": 1.0, "max_gap_days": 30},
        bands_accumulated=None, provenance={"test": True})
    d.update(over)
    return ScoringConfig(**d)


def synthetic_norm() -> NormalizationTables:
    rng = np.random.default_rng(0)
    x = rng.beta(0.5, 20, 5000)                        # mostly tiny scores, like normal XGBoost days
    i = rng.normal(0.4, 0.05, 5000)
    return NormalizationTables("norm_test", {"xgboost": PercentileMap.fit(x, "xgboost", "synthetic"),
                                             "isolation_forest": PercentileMap.fit(i, "isolation_forest", "synthetic")})


def ueba_json(metrics: list[dict], n_insufficient=0, n_missing=0) -> str:
    """Synthetic UEBA output in the shape stored by prepare_risk_evaluation.py."""
    full = [{"metric": m["metric"], "status": m.get("status", "ok"), "current_value": m.get("current", 1),
             "z_score": m.get("z"), "direction": m.get("direction", "increase"), "band": None,
             "notable": m.get("notable", True), "method": "robust_z",
             "empirical_exceedance": None, "delta_vs_median": m.get("delta")} for m in metrics]
    n_scored = sum(m["status"] == "ok" for m in full)
    return json.dumps({"summary": {"n_scored": n_scored, "n_insufficient_history": n_insufficient,
                                   "n_stream_missing": n_missing}, "metrics": full})


def signal(score=0.01, if_score=0.4, ueba=None, date="2010-06-10", shap=None, emp="E1", reviewed=None):
    return {"employee_id": emp, "activity_date": date, "xgboost_score": score,
            "xgboost_classification": "suspicious" if (score or 0) >= 0.9271 else "normal",
            "xgboost_threshold": 0.927122175693512,
            "shap_top": shap if shap is not None else [{"feature": "usb_connect", "value": 3, "shap_value": 1.2},
                                                       {"feature": "after_hours_logon", "value": 1, "shap_value": 0.6}],
            "isolation_forest_score": if_score, "ueba": ueba if ueba is not None else ueba_json([]),
            "semantic_reviewed": reviewed, "versions": {}}
