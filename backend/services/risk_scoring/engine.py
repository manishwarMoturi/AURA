"""
Adaptive risk scoring engine (Tasks 3-7).

`RiskScoringEngine.assess()` turns one employee-day signal bundle into a
`RiskAssessment` using the same vectorised functions as the offline
evaluation (adapters -> aggregate -> bands -> temporal step).

`signal_bundle_from_analysis()` adapts the output of the existing
BehavioralAnalysisService, so XGBoost, UEBA, Isolation Forest and
semantic memory are reused, not reimplemented. Scores remain separate in
the stored contributions; the combined score is a review-priority signal,
not a probability of malicious intent.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np

from backend.core.config import BASELINE_VERSION, FEATURE_EXTRACTION_VERSION, MODEL_VERSION, PROJECT_ROOT
from backend.services.risk_scoring.adapters import DOMAIN_BIT, build_contributions
from backend.services.risk_scoring.aggregation import aggregate, assign_bands, final_bands
from backend.services.risk_scoring.configuration import ScoringConfig
from backend.services.risk_scoring.contracts import RiskAssessment
from backend.services.risk_scoring.normalization import NormalizationTables
from backend.services.risk_scoring.temporal import TemporalState, step

RISK_DIR = PROJECT_ROOT / "models" / "risk_scoring"


def signal_bundle_from_analysis(result: dict) -> dict:
    """BehavioralAnalysisService.analyze() output -> adapter input."""
    sup = result.get("supervised") or {}
    xgb = sup.get("xgboost") if sup.get("status") == "scored" else None
    sim = result.get("similar_historical_activity") or {}
    reviewed = sim.get("reviewed_incidents")
    return {
        "employee_id": result["employee"]["employee_id"],
        "activity_date": result["activity_date"],
        "xgboost_score": xgb["score"] if xgb else None,
        "xgboost_classification": xgb["classification"] if xgb else "not_scored",
        "xgboost_threshold": xgb["threshold"] if xgb else None,
        "xgboost_not_scored_reason": None if xgb else sup.get("reason"),
        "xgboost_warnings": [w for w in result.get("data_quality_warnings", []) if "XGBoost" in w],
        "shap_top": (sup.get("shap") or {}).get("top_contributing_features", []),
        "isolation_forest_score": (sup.get("isolation_forest_experimental") or {}).get("anomaly_score") if xgb else None,
        "ueba": result.get("behavioral_deviations"),
        "email_evidence": result.get("email_evidence"),
        "file_evidence": result.get("file_evidence"),
        "semantic_reviewed": reviewed if isinstance(reviewed, list) else None,
        "detection_id": result.get("detection_id"),
        "versions": result.get("versions", {}),
    }


def _js(v):
    if isinstance(v, str):
        import json
        return json.loads(v)
    return v


def signal_bundle_from_detection(det: dict, daily: dict | None = None, semantic_reviewed=None) -> dict:
    """A STORED detection_results row (+ its daily record for email/file evidence) -> adapter input.
    Reuses the persisted XGBoost / SHAP / Isolation Forest / UEBA outputs; nothing is recomputed."""
    scored = det.get("classification") != "not_scored" and det.get("xgboost_score") is not None
    shap = _js(det.get("shap_explanations")) or {}
    warns = _js(det.get("data_quality_warnings")) or []
    return {
        "employee_id": det["employee_id"], "activity_date": str(det["activity_date"])[:10],
        "xgboost_score": float(det["xgboost_score"]) if scored else None,
        "xgboost_classification": det.get("classification"),
        "xgboost_threshold": det.get("threshold_value"),
        "xgboost_not_scored_reason": None if scored else "XGBoost did not score this day (see data-quality warnings)",
        "xgboost_warnings": [w for w in warns if "XGBoost" in w or "feature" in w],
        "shap_top": shap.get("top_contributing_features", []),
        "isolation_forest_score": det.get("isolation_forest_score") if scored else None,
        "ueba": _js(det.get("behavioral_deviations")),
        "email_evidence": _js((daily or {}).get("email_evidence")),
        "file_evidence": _js((daily or {}).get("file_evidence")),
        "semantic_reviewed": semantic_reviewed,
        "detection_id": det.get("id"),
        "versions": {"feature_extraction": det["feature_extraction_version"], "model": det["model_version"],
                     "baseline": det.get("baseline_version") or BASELINE_VERSION},
    }


class RiskScoringEngine:
    def __init__(self, config: ScoringConfig | None = None, normalization: NormalizationTables | None = None):
        self.config = config or ScoringConfig.load(RISK_DIR / "scoring_config_v1.json")
        if normalization is None:
            n = self.config.normalization
            normalization = NormalizationTables.load(PROJECT_ROOT / n["artifact"], n.get("sha256"))
        if normalization.version != self.config.normalization.get("version"):
            raise ValueError("normalization artifact version does not match the scoring configuration")
        self.norm = normalization
        self.names = list(self.config.sources)

    def assess(self, sig: dict, prev_state: TemporalState | None = None) -> tuple[RiskAssessment, TemporalState | None]:
        cfg = self.config
        contribs = build_contributions(sig, cfg, self.norm)
        by = {c.source: c for c in contribs}
        C = np.array([[by[s].contribution if by[s].available else np.nan for s in self.names]], dtype=np.float64)
        bits = np.array([[sum(DOMAIN_BIT[d] for d in by[s].evidence_domains) for s in self.names]], dtype=np.int64)
        score, cov, status, corr = aggregate(C, bits, self.names, cfg)
        daily_band, capped, withheld = assign_bands(score, status, corr, cfg)
        st = str(status[0])
        daily = None if np.isnan(score[0]) else round(float(score[0]), 4)
        acc, tinfo = step(prev_state, sig["activity_date"], daily, cfg.scoring_version, cfg.temporal)
        band = final_bands(daily_band, np.array([acc]), status, cfg)[0]

        warnings = []
        for c in contribs:
            if not c.available:
                req = cfg.sources[c.source]["required"]
                warnings.append(f"{'required' if req else 'optional'} source {c.source}: {c.status} ({c.finding})")
            warnings += [f"{c.source}: {w}" for w in c.data_quality_warnings]
        if st == "incomplete":
            warnings.append("Incomplete assessment: a required source is unavailable; "
                            + ("no low band is shown for an incomplete assessment." if withheld[0] else
                               "the band reflects available sources only."))
        if st == "not_assessed":
            warnings.append("Not assessed: insufficient evidence for a risk score; this is not a low-risk result.")
        if capped[0]:
            warnings.append("Daily band capped at medium: high bands need corroboration from non-duplicated "
                            "evidence or an extreme single-source finding.")
        if corr["extreme_single_source"][0] and not corr["corroborated"][0]:
            warnings.append("Extreme single-source finding: prioritised for human review; not established by "
                            "independent evidence.")
        if tinfo.get("reset"):
            warnings.append(f"Temporal accumulation restarted: {tinfo['reset']}")

        assessment = RiskAssessment(
            employee_id=sig.get("employee_id"), activity_date=str(sig["activity_date"])[:10],
            scoring_version=cfg.scoring_version, status=st, daily_score=daily if st != "not_assessed" else None,
            accumulated_score=round(acc, 4), band=band if st != "not_assessed" else None,
            band_basis=cfg.band_basis, coverage=round(float(cov[0]), 4),
            contributions=[c.to_dict() for c in contribs],
            corroboration={"corroborated": bool(corr["corroborated"][0]),
                           "agreement_on_shared_evidence_only": bool(corr["agreement_on_shared_evidence_only"][0]),
                           "extreme_single_source": bool(corr["extreme_single_source"][0]),
                           "n_sources_above_cutoff": int(corr["n_above_cutoff"][0]),
                           "band_capped_no_corroboration": bool(capped[0]),
                           "overlap_rule": cfg.corroboration.get("overlap_rule", "each_unique")},
            temporal=tinfo, warnings=warnings,
            versions={"scoring": cfg.scoring_version, "config_sha256": cfg.content_sha256(),
                      "normalization": self.norm.version, "model": MODEL_VERSION,
                      "feature_extraction": (sig.get("versions") or {}).get("feature_extraction",
                                                                              FEATURE_EXTRACTION_VERSION),
                      "baseline": (sig.get("versions") or {}).get("baseline", BASELINE_VERSION),
                      "aggregation_method": cfg.aggregation_method})
        new_state = TemporalState(cfg.scoring_version, assessment.activity_date, acc)
        return assessment, new_state


def config_path(version_file: str = "scoring_config_v1.json") -> Path:
    return RISK_DIR / version_file
