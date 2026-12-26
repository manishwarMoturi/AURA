"""
Persist risk assessments and link them to alerts (Task 8, migration 004).

* The scoring configuration is published once as an immutable versioned
  record (same version + same content = no-op; different content = error).
* Temporal state comes only from the latest STORED assessment strictly
  before the evaluated day with the same scoring version (no look-ahead,
  no carry-over across versions).
* Assessments are insert-if-absent on (employee, date, extraction version,
  model version, scoring version): re-running never overwrites a result,
  and a new scoring version is stored alongside the old one.
* alerts.risk_score is only ever copied from a persisted assessment. An
  existing alert keeps its review status; a score from another scoring
  version is never silently replaced.
* A review alert (alert_source = risk_engine) is opened when the engine
  bands a day high/critical that XGBoost did not flag. It prioritises
  human review; it is not a finding of wrongdoing.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from backend.database.repositories import AuraRepository, risk_assessment_row
from backend.services.risk_scoring.engine import (RiskScoringEngine, signal_bundle_from_analysis,
                                                   signal_bundle_from_detection)
from backend.services.risk_scoring.temporal import TemporalState

REVIEW_BANDS = ("high", "critical")


class RiskAssessmentService:
    def __init__(self, repo: AuraRepository, engine: RiskScoringEngine | None = None):
        self.repo = repo
        self.engine = engine or RiskScoringEngine()
        self._published = False

    def publish_config(self) -> dict:
        cfg = self.engine.config
        out = self.repo.publish_risk_config(cfg.to_json(), cfg.content_sha256())
        self._published = True
        return out

    def previous_state(self, employee_id: str, activity_date) -> TemporalState | None:
        d = str(activity_date)[:10]
        rows = self.repo.get_risk_assessments(employee_id, end_date_exclusive=d,
                                              scoring_version=self.engine.config.scoring_version)
        rows = [r for r in rows if str(r["activity_date"])[:10] < d and r.get("accumulated_score") is not None]
        if not rows:
            return None
        last = max(rows, key=lambda r: str(r["activity_date"]))
        return TemporalState(last["scoring_version"], str(last["activity_date"])[:10], float(last["accumulated_score"]))

    def assess_and_store(self, analysis: dict, *, persist: bool = True, open_review_alert: bool = True,
                         alert_created_at: str | None = None) -> dict:
        """analysis = BehavioralAnalysisService.analyze(..., persist=True) output."""
        if persist and not self._published:
            self.publish_config()
        sig = signal_bundle_from_analysis(analysis)
        emp_id = sig["employee_id"]
        prev = self.previous_state(emp_id, sig["activity_date"]) if persist else None
        assessment, _ = self.engine.assess(sig, prev)
        out = {"assessment": assessment.to_dict(), "stored": None, "alert": None}
        if not persist:
            return out
        v = analysis.get("versions", {})
        row = risk_assessment_row(assessment, employee_id=emp_id, detection_id=analysis.get("detection_id"),
                                  feature_extraction_version=v.get("feature_extraction"),
                                  model_version=v.get("model"), baseline_version=v.get("baseline"))
        stored = self.repo.insert_risk_assessment(row)
        out["stored"] = {"id": stored["id"], "created": stored["created"]}
        det_id = analysis.get("detection_id")
        if det_id is None:
            return out
        alert = next((a for a in self.repo.get_alerts(employee_id=emp_id) if a.get("detection_id") == det_id), None)
        xgb_flagged = sig.get("xgboost_classification") == "suspicious"
        if alert is None and open_review_alert and not xgb_flagged and stored.get("risk_band") in REVIEW_BANDS:
            created_at = alert_created_at or _replay_alert_time(sig["activity_date"])
            alert = self.repo.create_alert({
                "employee_id": emp_id, "detection_id": det_id, "status": "open", "alert_source": "risk_engine",
                "created_at": created_at,
                "supporting_evidence": {"reason": "risk engine band " + stored["risk_band"] + " on a day XGBoost did "
                                        "not flag; review priority only, not a finding of wrongdoing",
                                        "risk_assessment_id": stored["id"],
                                        "scoring_version": stored["scoring_version"]}})
        if alert is not None:
            linked = self.repo.attach_alert_risk(alert["id"], stored)
            out["alert"] = {"id": alert["id"], "source": alert.get("alert_source"), "status": linked.get("status"),
                            "risk_score": linked.get("risk_score"), "attached": linked.get("attached"),
                            "reason": linked.get("reason"), "created": alert.get("created", False)}
        return out


    def assess_employee(self, employee_id: str, *, feature_extraction_version: str, model_version: str,
                        daily_by_date: dict | None = None, open_review_alert: bool = True,
                        signal_fn=None) -> dict:
        """Assess every STORED detection of one employee in date order and persist the results.
        The temporal chain starts from the latest stored assessment before the first day and then
        follows the stored rows, so a re-run reproduces (and never overwrites) the same chain."""
        if not self._published:
            self.publish_config()
        dets = self.repo.get_detections(employee_id, feature_extraction_version, model_version)
        alerts = {a["detection_id"]: a for a in self.repo.get_alerts(employee_id=employee_id)}
        prev = self.previous_state(employee_id, dets[0]["activity_date"]) if dets else None
        stats = {"days": 0, "created": 0, "existing": 0, "bands": {}, "status": {}, "alerts_attached": 0,
                 "alerts_already_scored": 0, "review_alerts_created": 0, "mismatch_on_rerun": 0}
        for det in dets:
            d = str(det["activity_date"])[:10]
            if signal_fn is None:
                sig = signal_bundle_from_detection(det, (daily_by_date or {}).get(d))
            else:   # e.g. a fresh BehavioralAnalysisService.analyze(persist=False) of the stored day
                sig = signal_fn(det)
                sig["detection_id"] = det["id"]
                sig["versions"] = {"feature_extraction": det["feature_extraction_version"],
                                   "model": det["model_version"], "baseline": det.get("baseline_version")}
                if det.get("xgboost_score") is not None and sig.get("xgboost_score") is not None \
                        and abs(float(det["xgboost_score"]) - float(sig["xgboost_score"])) > 1e-4:
                    stats["xgb_mismatch_vs_stored"] = stats.get("xgb_mismatch_vs_stored", 0) + 1
            assessment, _ = self.engine.assess(sig, prev)
            row = risk_assessment_row(assessment, employee_id=employee_id, detection_id=det["id"],
                                      feature_extraction_version=det["feature_extraction_version"],
                                      model_version=det["model_version"],
                                      baseline_version=det.get("baseline_version") or "unknown")
            stored = self.repo.insert_risk_assessment(row)
            if not stored["created"]:
                stats["existing"] += 1
                same = (stored.get("risk_band") == row["risk_band"]
                        and abs(float(stored["accumulated_score"]) - row["accumulated_score"]) < 1e-3)
                stats["mismatch_on_rerun"] += not same
            else:
                stats["created"] += 1
            prev = TemporalState(stored["scoring_version"], d, float(stored["accumulated_score"]))
            stats["days"] += 1
            b = stored.get("risk_band") or "none (" + stored["assessment_status"] + ")"
            stats["bands"][b] = stats["bands"].get(b, 0) + 1
            stats["status"][stored["assessment_status"]] = stats["status"].get(stored["assessment_status"], 0) + 1
            alert = alerts.get(det["id"])
            if (alert is None and open_review_alert and det.get("classification") != "suspicious"
                    and stored.get("risk_band") in REVIEW_BANDS):
                alert = self.repo.create_alert({
                    "employee_id": employee_id, "detection_id": det["id"], "status": "open",
                    "alert_source": "risk_engine", "created_at": _replay_alert_time(d),
                    "supporting_evidence": {"reason": f"risk engine band {stored['risk_band']} on a day XGBoost did "
                                            "not flag; review priority only, not a finding of wrongdoing",
                                            "risk_assessment_id": stored["id"],
                                            "scoring_version": stored["scoring_version"]}})
                stats["review_alerts_created"] += bool(alert.get("created"))
                alerts[det["id"]] = alert
            if alert is not None:
                linked = self.repo.attach_alert_risk(alert["id"], stored)
                if linked.get("attached"):
                    stats["alerts_attached"] += 1
                else:
                    stats["alerts_already_scored"] += 1
        return stats


def _replay_alert_time(activity_date) -> str:
    """Historical replay: an alert for day D becomes available the next morning."""
    d = date.fromisoformat(str(activity_date)[:10]) + timedelta(days=1)
    return datetime(d.year, d.month, d.day, 9, 0, tzinfo=timezone.utc).isoformat()
