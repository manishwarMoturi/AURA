"""
Loads ONE employee-day context for all four agents:
  * one BehavioralAnalysisService.analyze(persist=False) call (ML inference, SHAP,
    baselines + UEBA, semantic retrieval) — or a precomputed analysis passed in;
  * the stored risk_v1.0 assessment for the same employee, day and versions (read only).
Temporal cutoff is enforced again here: memory/reviews dated on or after the
evaluated day, or reviewed after the feedback cutoff, are dropped with a warning.
The result is deep-frozen (read-only) and shared by the agents.
"""

from __future__ import annotations

import time
from datetime import date, timedelta

from backend.core.config import FEATURE_EXTRACTION_VERSION, MODEL_VERSION
from backend.services.agents.contracts import AgentContext, deep_freeze


class ContextError(ValueError):
    pass


def _d(x) -> str:
    return str(x)[:10]


def enforce_cutoff(analysis: dict, activity_date: str) -> tuple[dict, list[str]]:
    sim = dict(analysis.get("similar_historical_activity") or {})
    cutoff = sim.get("feedback_cutoff_utc") or f"{activity_date}T00:00:00+00:00"
    warnings, dropped = [], 0
    for scope in ("same_employee", "reviewed_incidents", "historical_patterns"):
        kept = []
        for m in sim.get(scope) or []:
            if _d(m.get("activity_date")) >= activity_date:
                dropped += 1
                continue
            if m.get("reviewed_at") and str(m["reviewed_at"]) >= str(cutoff):
                m = {**m, "review_outcome": None, "reviewed_at": None, "review_hidden_after_cutoff": True}
                dropped += 1
            kept.append(m)
        if scope in sim:
            sim[scope] = kept
    if dropped:
        warnings.append(f"temporal cutoff: {dropped} memory/review item(s) dated on or after {activity_date} "
                        "were excluded")
    return {**analysis, "similar_historical_activity": sim}, warnings


def assessment_view(a: dict | None) -> dict:
    if not a:
        return {}
    keep = ("id", "daily_score", "accumulated_score", "risk_band", "assessment_status", "coverage",
            "scoring_version", "activity_date", "employee_id")
    out = {k: a.get(k) for k in keep}
    # read-only summary of the engine's own sources and corroboration (what drove the band)
    out["sources"] = [{"source": c.get("source"), "status": c.get("status"), "contribution": c.get("contribution"),
                       "evidence_domains": list(c.get("evidence_domains") or [])}
                      for c in (a.get("contributions") or [])]
    corr = a.get("corroboration") or {}
    out["corroboration"] = {k: corr.get(k) for k in ("corroborated", "n_sources_above_cutoff", "extreme_single_source",
                                                     "band_capped_no_corroboration", "agreement_on_shared_evidence_only")}
    return out


class AgentContextLoader:
    def __init__(self, repo, analysis_service=None, scoring_version: str = "risk_v1.0",
                 feature_extraction_version: str = FEATURE_EXTRACTION_VERSION, model_version: str = MODEL_VERSION):
        self.repo = repo
        self.svc = analysis_service
        self.scoring_version = scoring_version
        self.fx = feature_extraction_version
        self.model = model_version
        self._band_basis = None
        self.n_analyze_calls = 0
        self.n_assessment_reads = 0

    def band_basis(self):
        if self._band_basis is None:
            cfg = self.repo.get_risk_config(self.scoring_version) if hasattr(self.repo, "get_risk_config") else None
            self._band_basis = (cfg or {}).get("band_basis")
        return self._band_basis

    def stored_assessment(self, employee_id: str, activity_date: str) -> dict | None:
        self.n_assessment_reads += 1
        d = date.fromisoformat(activity_date)
        rows = self.repo.get_risk_assessments(employee_id, d, d + timedelta(days=1), self.scoring_version)
        rows = [r for r in rows if r.get("feature_extraction_version") == self.fx and r.get("model_version") == self.model]
        if len(rows) > 1:
            raise ContextError("more than one assessment for the same employee, day and versions")
        return rows[0] if rows else None

    def load(self, employee_id: str, activity_date: str, *, analysis: dict | None = None,
             assessment: dict | None = None) -> AgentContext:
        t0 = time.perf_counter()
        activity_date = _d(activity_date)
        if analysis is None:
            if self.svc is None:
                raise ContextError("no analysis supplied and no BehavioralAnalysisService configured")
            self.n_analyze_calls += 1
            analysis = self.svc.analyze(employee_id, activity_date, persist=False)
        if _d(analysis.get("activity_date")) != activity_date:
            raise ContextError("analysis is for a different day")
        if (analysis.get("employee") or {}).get("employee_id") not in (None, employee_id):
            raise ContextError("analysis is for a different employee")
        if assessment is None:
            assessment = self.stored_assessment(employee_id, activity_date)
        if assessment is not None:
            if assessment.get("employee_id") != employee_id or _d(assessment.get("activity_date")) != activity_date:
                raise ContextError("assessment belongs to another employee or day")
            if assessment.get("scoring_version") != self.scoring_version:
                raise ContextError("assessment has another scoring version")
        analysis, warnings = enforce_cutoff(analysis, activity_date)
        # the agents need no personal attributes: role / department are removed before sharing
        emp = dict(analysis.get("employee") or {})
        analysis = {**analysis, "employee": {"employee_id": emp.get("employee_id"),
                                             "source_dataset": emp.get("source_dataset")}}
        bd = analysis.get("behavioral_deviations") or {}
        is_weekend = (analysis.get("current_features") or {}).get("is_weekend")
        day_type = bd.get("day_type") or ("weekend" if is_weekend else "weekday")
        return AgentContext(
            employee_id=employee_id, source_dataset=emp.get("source_dataset") or "unknown",
            activity_date=activity_date, day_type=day_type if day_type in ("weekday", "weekend") else "weekday",
            feature_extraction_version=self.fx, model_version=self.model, scoring_version=self.scoring_version,
            risk_assessment_id=(assessment or {}).get("id"), assessment=deep_freeze(assessment_view(assessment)),
            analysis=deep_freeze(analysis), band_basis=self.band_basis(), cutoff_warnings=tuple(warnings),
            load_ms=(time.perf_counter() - t0) * 1000)
