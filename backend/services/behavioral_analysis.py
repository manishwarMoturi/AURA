"""
Integrated behavioral analysis for one employee-day.

Combines, side by side and WITHOUT merging into a single risk score:
  * XGBoost supervised score + classification at the existing, unchanged,
    validation-derived threshold (scripts/inference.py)
  * experimental Isolation Forest anomaly score
  * SHAP explanation of the XGBoost score
  * personalised UEBA deviations vs the employee's own history
  * historical context (statistical memory)
  * semantically similar earlier activity (MiniLM memory)
  * evidence references, data-completeness warnings, versions

No employment or disciplinary decision is made or implied. An optional
alert is only a request for human review (status 'open', risk_score NULL).
"""

from __future__ import annotations

import json
import time
from datetime import date, timedelta

from backend.core.config import (
    BASELINE_VERSION, FEATURE_EXTRACTION_VERSION, IMPERFECT_HTTP_FEATURES, MODEL_VERSION, SOURCE_DATASET_R42,
    THRESHOLD_VERSION, UEBA_VERSION, EMBEDDING_MODEL_VERSION, ensure_scripts_on_path,
)
from backend.core.access import AccessContext
from backend.database.repositories import FEATURE_COLUMNS, AuraRepository, effective_feedback_cutoff
from backend.services.baseline_service import BaselineService
from backend.services.semantic_memory import SemanticMemory, build_summary
from backend.services.ueba_service import UebaService

# Import torch (via sentence-transformers) BEFORE xgboost/shap. On Windows the
# two libraries ship different OpenMP runtimes; initialising xgboost's first
# and torch's later intermittently deadlocked the process (observed in
# test_ueba.py: idle with 50 threads). torch-first is the order the seeding
# pipeline always used, and it has never hung.
import torch  # noqa: E402,F401

ensure_scripts_on_path()
from inference import InvalidFeatureInput, TabularInferenceEngine  # noqa: E402  (existing, unchanged module)

STREAMS = ("logon", "device", "http", "email", "file")
CONTEXT_METRICS = ("logon_count", "after_hours_logon", "usb_connect", "http_visits", "emails_sent",
                   "external_recipient_count", "removable_media_file_copies")


def _loads(v):
    return json.loads(v) if isinstance(v, str) else v


class BehavioralAnalysisService:
    _engine: TabularInferenceEngine | None = None

    def __init__(self, repo: AuraRepository, semantic: SemanticMemory | None = None,
                 baseline_service: BaselineService | None = None, ueba: UebaService | None = None,
                 source_dataset: str = SOURCE_DATASET_R42, access: AccessContext | None = None):
        self.repo = repo
        self.semantic = semantic or SemanticMemory(repo, source_dataset)
        self.baselines = baseline_service or BaselineService(repo)
        self.ueba = ueba or UebaService()
        self.source_dataset = source_dataset
        # Who the backend is acting for. The secret key bypasses RLS, so this is
        # the authorisation boundary for backend calls (Task 1.4).
        self.access = access or AccessContext.service()
        # Load both models once, in a fixed order (torch/MiniLM first, then XGBoost).
        SemanticMemory.model()
        self.engine()

    @classmethod
    def engine(cls) -> TabularInferenceEngine:
        if cls._engine is None:
            cls._engine = TabularInferenceEngine()  # loads RF / XGB / IF + SHAP once
        return cls._engine

    # ------------------------------------------------------------------
    def _supervised(self, row: dict, warnings: list) -> dict:
        comp = row.get("data_completeness") or {}
        missing_for_model = [s for s in ("logon", "device", "http") if comp.get(s) is not True]
        if missing_for_model:
            warnings.append(f"XGBoost not scored: required stream(s) {missing_for_model} not ingested "
                            "(missing values are never imputed as zero).")
            return {"status": "not_scored", "reason": "missing_required_streams", "missing_streams": missing_for_model}
        if not row.get("activity_present") or (row.get("logon_count") or 0) == 0 and (row.get("http_visits") or 0) == 0:
            return {"status": "not_scored", "reason": "no_activity_day",
                    "note": "The model was trained on active user-days (99.95% of training rows have logons); "
                            "a day with no recorded activity is outside its training distribution."}
        feats = {c: row.get(c) for c in FEATURE_COLUMNS}
        try:
            res = self.engine().predict(feats)
        except InvalidFeatureInput as exc:
            warnings.append(f"XGBoost not scored: feature validation failed ({exc}).")
            return {"status": "not_scored", "reason": "invalid_features", "detail": str(exc)}
        if (row.get("logon_count") or 0) == 0:
            warnings.append("Active day without logon events: rare in the training data (0.05% of rows); "
                            "interpret the supervised score with extra caution.")
        x = res["supervised"]["xgboost"]
        return {
            "status": "scored",
            "xgboost": {"score": x["suspicious_probability"], "classification": x["predicted_label"],
                        "threshold": x["threshold_used"],
                        "score_note": "Model output at the validation-tuned ~1% FPR threshold; "
                                      "not a calibrated probability of malicious intent."},
            "isolation_forest_experimental": res["anomaly"]["isolation_forest"],
            "benchmark_random_forest": res["supervised"]["random_forest"],
            "shap": res["explanation"],
            "inference_latency_sec": res["inference_latency_sec"],
        }

    def _historical_context(self, baselines: dict) -> dict:
        ctx = {}
        for w in (7, 30, 90):
            b = baselines.get((w, "all"))
            if not b:
                continue
            entry = {"n_observations": b["n_observations"], "status": b["status"], "metrics": {}}
            for m in CONTEXT_METRICS:
                s = b["metrics"].get(m, {})
                if s.get("status") in ("ok", "zero_variance"):
                    entry["metrics"][m] = {"mean": round(s["mean"], 2), "median": s["median"],
                                           "trend": s.get("trend_direction", "insufficient_points")}
            ctx[f"{w}d"] = entry
        return ctx

    def analyze(self, employee_id: str, activity_date, persist: bool = True, create_alert: bool = False,
                k_similar: int = 3, persist_baselines: bool | None = None, feedback_cutoff=None,
                alert_created_at: str | None = None) -> dict:
        """feedback_cutoff: for historical replay, analyst outcomes recorded at
        or after this instant are invisible. It is always clamped to the start
        (UTC) of the evaluated day, so a replay can never use feedback that
        did not exist yet."""
        t0 = time.perf_counter()
        ed = activity_date if isinstance(activity_date, date) else date.fromisoformat(str(activity_date)[:10])
        employee = self.repo.get_employee_by_id(employee_id)
        if employee is None:
            raise ValueError(f"unknown employee {employee_id}")
        self.access.require_dataset(employee["source_dataset"])
        if employee["source_dataset"] != self.source_dataset:
            raise ValueError(f"employee belongs to {employee['source_dataset']!r}, service configured for "
                             f"{self.source_dataset!r}")
        cutoff = effective_feedback_cutoff(ed, feedback_cutoff)
        rows = self.repo.get_daily_features(employee_id, ed, ed + timedelta(days=1), FEATURE_EXTRACTION_VERSION)
        if not rows:
            raise ValueError(f"no daily activity record for {employee['source_user_id']} on {ed}")
        row = rows[0]
        warnings: list[str] = []

        comp = _loads(row.get("data_completeness")) or {}
        row["data_completeness"] = comp
        missing = [s for s in STREAMS if comp.get(s) is not True]
        if missing:
            warnings.append(f"Activity stream(s) not ingested for this day: {missing}. Their metrics are "
                            "reported as missing, not zero.")
        warnings.append("Partially verified feature mapping: " + ", ".join(
            f"{k} ({v:.1%} exact match on validated raw r4.2 days)" for k, v in IMPERFECT_HTTP_FEATURES.items())
            + ". These feed the XGBoost model; treat their contributions with caution.")
        warnings.append("Raw CERT r4.2 and the model's training dataset share provenance; these results are "
                        "not independent external validation.")
        compat = {"feature_extraction_version": row.get("feature_extraction_version"),
                  "matches_service_version": row.get("feature_extraction_version") == FEATURE_EXTRACTION_VERSION,
                  "imperfect_features": IMPERFECT_HTTP_FEATURES,
                  "original_training_definitions": "unavailable; compatibility verified only on 10/15 features "
                                                   "exactly and 2 more at 96.9%"}

        t_model = time.perf_counter()
        supervised = self._supervised(row, warnings)
        t_model = time.perf_counter() - t_model

        t_base = time.perf_counter()
        history = self.baselines.fetch_history(employee_id, ed)
        baselines = self.baselines.build(employee_id, ed, history=history,
                                         persist=persist if persist_baselines is None else persist_baselines)
        ueba = self.ueba.evaluate(row, baselines)
        if len(history) < self.baselines.memory.config.min_history[30]:
            warnings.append(f"Cold start: only {len(history)} prior day(s) on record (30-day baseline needs "
                            f"{self.baselines.memory.config.min_history[30]}); personalised deviations are "
                            "limited or unavailable.")
        t_base = time.perf_counter() - t_base

        t_sem = time.perf_counter()
        kw = {"before_date": ed, "access": self.access, "feedback_cutoff": cutoff}
        similar = {"same_employee": self.semantic.find_similar(row, scope="same_employee", employee_id=employee_id,
                                                               k=k_similar, **kw),
                   "feedback_cutoff_utc": cutoff.isoformat()}
        if self.access.can_view_cross_employee(self.source_dataset):
            similar["reviewed_incidents"] = self.semantic.find_similar(row, scope="reviewed_incidents", k=k_similar, **kw)
            similar["historical_patterns"] = [
                r for r in self.semantic.find_similar(row, scope="historical_patterns", k=k_similar + 3, **kw)
                if r["employee_id"] != employee_id][:k_similar]
        else:
            similar["cross_employee"] = "not authorised for this caller"
        t_sem = time.perf_counter() - t_sem

        xgb = supervised.get("xgboost") if supervised["status"] == "scored" else None
        classification = xgb["classification"] if xgb else "not_scored"
        result = {
            "employee": {"employee_id": employee_id, "source_dataset": employee["source_dataset"],
                         "source_user_id": employee["source_user_id"], "role": employee.get("role"),
                         "department": employee.get("department")},
            "activity_date": ed.isoformat(),
            "current_features": {c: row.get(c) for c in FEATURE_COLUMNS},
            "email_evidence": _loads(row.get("email_evidence")),
            "file_evidence": _loads(row.get("file_evidence")),
            "data_completeness": {"streams": comp, "status": row.get("completeness_status"),
                                  "activity_present": row.get("activity_present")},
            "supervised": supervised,
            "classification": classification,
            "threshold": {"value": xgb["threshold"] if xgb else None, "version": THRESHOLD_VERSION},
            "behavioral_deviations": ueba,
            "historical_context": self._historical_context(baselines),
            "similar_historical_activity": similar,
            "activity_summary": build_summary(row),
            "evidence_references": _loads(row.get("supporting_event_refs")),
            "data_quality_warnings": warnings,
            "feature_compatibility": compat,
            "versions": {"model": MODEL_VERSION, "threshold": THRESHOLD_VERSION, "baseline": BASELINE_VERSION,
                         "ueba": UEBA_VERSION, "feature_extraction": FEATURE_EXTRACTION_VERSION,
                         "embedding_model": EMBEDDING_MODEL_VERSION},
            "separation_note": ("XGBoost, Isolation Forest, UEBA deviations and semantic similarity are reported "
                                "separately and are NOT combined into a risk score. Outputs support human review "
                                "only; they are not evidence of intent and must not drive employment or "
                                "disciplinary decisions."),
            "timing_sec": {"model": round(t_model, 4), "baselines_and_ueba": round(t_base, 4),
                           "semantic_retrieval": round(t_sem, 4), "total": round(time.perf_counter() - t0, 4)},
        }

        if persist:
            det = self.repo.upsert_detection({
                "employee_id": employee_id, "activity_date": ed.isoformat(),
                "daily_feature_id": row.get("id") if isinstance(row.get("id"), int) else None,
                "xgboost_score": xgb["score"] if xgb else None,
                "classification": classification,
                "threshold_value": xgb["threshold"] if xgb else None,
                "isolation_forest_score": supervised["isolation_forest_experimental"]["anomaly_score"] if xgb else None,
                "shap_explanations": supervised.get("shap"),
                "behavioral_deviations": {"summary": ueba["summary"],
                                          "metrics": [{k: m.get(k) for k in ("metric", "status", "current_value",
                                                                             "z_score", "band", "notable",
                                                                             "empirical_exceedance", "direction",
                                                                             "delta_vs_median", "method")}
                                                      for m in ueba["metrics"]]},
                "feature_extraction_version": FEATURE_EXTRACTION_VERSION,
                "model_version": MODEL_VERSION, "threshold_version": THRESHOLD_VERSION,
                "baseline_version": BASELINE_VERSION, "data_quality_warnings": warnings,
            })
            result["detection_id"] = det["id"]
            if create_alert and classification == "suspicious":
                alert = self.repo.create_alert({**({"created_at": alert_created_at} if alert_created_at else {}),
                    "employee_id": employee_id, "detection_id": det["id"], "status": "open",
                    "alert_source": "xgboost_threshold", "risk_score": None,
                    "supporting_evidence": {
                        "xgboost_score": xgb["score"], "threshold": xgb["threshold"],
                        "top_shap": supervised["shap"]["top_contributing_features"][:3],
                        "ueba_notable_metrics": ueba["summary"]["notable_metrics"],
                        "event_refs_available": True,
                        "note": "Queued for human review; not a finding of wrongdoing."},
                })
                result["alert_id"] = alert["id"]
                result["alert_created"] = alert.get("created", True)
        return result
