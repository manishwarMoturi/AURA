"""
Signal adapters (Task 4): existing outputs -> Contribution objects.

Every parameterised transform is a vectorised function used by both the
per-assessment engine and the offline evaluation, so there is a single
implementation.

* XGBoost: upper-tail empirical percentile among normal tuning days. The
  original score, classification, the unchanged 0.9271 threshold and SHAP
  are carried in `details`.
* UEBA: bounded transform of notable personal increases, one value per
  correlated metric group (e.g. USB total and USB after hours count once).
  When every notable group is an ordinary-activity group (after-hours
  work, weekend work, USB use, job-site browsing), the contribution is
  capped: such activity alone cannot establish concern.
* Isolation Forest: upper-tail percentile; experimental, default weight 0.
* Semantic reviewed incidents: only confirmed true_positive reviews that
  were available before the cutoff; otherwise not_available. Even then it
  contributes only if the configuration sets sources.semantic_reviewed.
  activated = true (risk_v1.0 does not: the weight is unevaluated).
* Email/file evidence enters only through UEBA (no second counting).
"""

from __future__ import annotations

import json

import numpy as np

from backend.core.config import MODEL_VERSION, UEBA_VERSION
from backend.services.risk_scoring.configuration import GROUP_DOMAIN, UEBA_GROUP_NAMES, UEBA_GROUPS, ScoringConfig
from backend.services.risk_scoring.contracts import DOMAINS, Contribution
from backend.services.risk_scoring.normalization import NormalizationTables, tail_contribution
from backend.services.ueba_service import UEBA_METRICS, Z_CAP

FEATURE_DOMAIN = {
    "logon_count": "logon", "logoff_count": "logon", "after_hours_logon": "logon", "weekend_logon": "logon",
    "distinct_pcs": "logon", "usb_connect": "device", "usb_disconnect": "device", "usb_connect_after_hours": "device",
    "http_visits": "http", "http_after_hours": "http", "http_job_sites": "http", "http_leak_sites": "http",
    "http_cloud_storage": "http",
}
DOMAIN_BIT = {d: 1 << i for i, d in enumerate(DOMAINS)}
SCALE_FLOOR = {m.name: m.scale_floor for m in UEBA_METRICS}
GROUP_INDEX = {g: i for i, g in enumerate(UEBA_GROUP_NAMES)}
SHAP_DOMAIN_SHARE = 0.25


def domains_from_bits(bits: int) -> tuple:
    return tuple(d for d, b in DOMAIN_BIT.items() if int(bits) & b)


def xgb_driving_domains(top_features: list) -> int:
    """Domains carrying >= 25% of the POSITIVE SHAP mass among the top-5
    features (by |SHAP|, as returned by the inference engine). Bitmask."""
    top = sorted(top_features, key=lambda f: -abs(f["shap_value"]))[:5]
    pos = {}
    for f in top:
        d = FEATURE_DOMAIN.get(f["feature"])
        if d and f["shap_value"] > 0:
            pos[d] = pos.get(d, 0.0) + f["shap_value"]
    total = sum(pos.values())
    bits = 0
    for d, v in pos.items():
        if total > 0 and v / total >= SHAP_DOMAIN_SHARE:
            bits |= DOMAIN_BIT[d]
    return bits


# ---------------------------------------------------------------------------
# UEBA: per-row group deviations (computed once), parameterised transform
# ---------------------------------------------------------------------------
def ueba_row_features(ueba: dict | str | None) -> dict:
    """Notable-increase deviation per correlated group + status of the UEBA run."""
    if ueba is None:
        return {"status": "not_available", "dev": np.zeros(len(UEBA_GROUP_NAMES)), "n_scored": 0,
                "notable_metrics": []}
    if isinstance(ueba, str):
        ueba = json.loads(ueba)
    dev = np.zeros(len(UEBA_GROUP_NAMES))
    notable = []
    for m in ueba["metrics"]:
        if m.get("status") == "ok" and m.get("notable") and "direction" not in m:
            # compact stored form without direction / delta: it cannot be scored, and must not become zero
            raise ValueError("UEBA output lacks 'direction'/'delta_vs_median' (compact stored form); re-run the "
                             "behavioral analysis to score this day")
        if m.get("status") != "ok" or not m.get("notable") or m.get("direction") != "increase":
            continue
        if m.get("z_score") is not None:
            d = min(float(m["z_score"]), Z_CAP)
        else:   # novel vs constant history: express the jump in scale-floor units, capped
            d = min(Z_CAP, float(m.get("delta_vs_median") or 0.0) / SCALE_FLOOR[m["metric"]])
        g = GROUP_INDEX[UEBA_GROUPS[m["metric"]]]
        dev[g] = max(dev[g], d)
        notable.append(m["metric"])
    s = ueba["summary"]
    if s["n_scored"] > 0:
        status = "ok"
    elif s["n_insufficient_history"] > 0:
        status = "insufficient_history"
    else:
        status = "not_available"
    return {"status": status, "dev": dev, "n_scored": s["n_scored"], "notable_metrics": notable,
            "n_insufficient_history": s["n_insufficient_history"], "n_stream_missing": s["n_stream_missing"]}


def ueba_contribution(dev: np.ndarray, cfg_ueba: dict) -> tuple[np.ndarray, np.ndarray]:
    """dev: (n, G) group deviations. Returns (contribution in [0,1], domain bitmask)."""
    dev = np.atleast_2d(np.asarray(dev, dtype=np.float64))
    w = np.array([cfg_ueba["group_weights"].get(g, 0.0) for g in UEBA_GROUP_NAMES])
    s = dev @ w
    c = 1.0 - np.exp(-s / cfg_ueba["k"])
    active = (dev > 0) & (w > 0)
    ordinary = np.array([g in cfg_ueba.get("ordinary_groups", []) for g in UEBA_GROUP_NAMES])
    only_ordinary = active.any(axis=1) & ~(active & ~ordinary).any(axis=1)
    c = np.where(only_ordinary, np.minimum(c, cfg_ueba["ordinary_only_cap"]), c)
    gbits = np.array([DOMAIN_BIT[GROUP_DOMAIN[g]] for g in UEBA_GROUP_NAMES])
    bits = np.bitwise_or.reduce(np.where(active, gbits, 0), axis=1) if active.size else np.zeros(len(c), int)
    return np.clip(c, 0.0, 1.0), bits.astype(np.int64)


# ---------------------------------------------------------------------------
# Contribution builders (single assessment)
# ---------------------------------------------------------------------------
def xgboost_contribution(sig: dict, cfg: ScoringConfig, norm: NormalizationTables) -> Contribution:
    score = sig.get("xgboost_score")
    if score is None:
        return Contribution("xgboost", MODEL_VERSION, "not_available",
                            finding=sig.get("xgboost_not_scored_reason") or "XGBoost did not score this day",
                            data_quality_warnings=list(sig.get("xgboost_warnings", [])))
    p = float(norm.maps["xgboost"].percentile(score))
    c = float(tail_contribution(p, cfg.normalization["tail_start"]["xgboost"]))
    bits = xgb_driving_domains(sig.get("shap_top", []))
    return Contribution(
        "xgboost", MODEL_VERSION, "ok", c, None,
        finding=(f"XGBoost score {score:.4f} ({sig.get('xgboost_classification')} at the unchanged threshold "
                 f"{sig.get('xgboost_threshold')}); percentile {p:.4f} among normal tuning days"),
        evidence_refs={"shap_top": sig.get("shap_top", [])},
        evidence_domains=domains_from_bits(bits),
        data_quality_warnings=list(sig.get("xgboost_warnings", [])),
        details={"raw_score": score, "classification": sig.get("xgboost_classification"),
                 "threshold": sig.get("xgboost_threshold"), "percentile": p,
                 "note": "percentile among normal days, not a probability of malicious intent"})


def isolation_forest_contribution(sig: dict, cfg: ScoringConfig, norm: NormalizationTables) -> Contribution:
    score = sig.get("isolation_forest_score")
    if score is None:
        return Contribution("isolation_forest", "isolation_forest_v1 (experimental)", "not_available",
                            finding="Isolation Forest did not score this day")
    p = float(norm.maps["isolation_forest"].percentile(score))
    c = float(tail_contribution(p, cfg.normalization["tail_start"]["isolation_forest"]))
    return Contribution("isolation_forest", "isolation_forest_v1 (experimental)", "ok", c, None,
                        finding=f"Experimental anomaly score {score:.4f}; percentile {p:.4f} among normal tuning days",
                        evidence_domains=("logon", "device", "http"),
                        details={"raw_score": score, "percentile": p, "experimental": True})


def ueba_contribution_one(sig: dict, cfg: ScoringConfig) -> Contribution:
    f = ueba_row_features(sig.get("ueba"))
    if f["status"] != "ok":
        return Contribution("ueba", UEBA_VERSION, f["status"],
                            finding=("Cold start: not enough personal history to judge deviations"
                                     if f["status"] == "insufficient_history" else "UEBA unavailable"),
                            data_quality_warnings=["personal baseline unavailable; not treated as normal"])
    c, bits = ueba_contribution(f["dev"][None, :], cfg.ueba)
    warns = []
    if f.get("n_insufficient_history"):
        warns.append(f"{f['n_insufficient_history']} UEBA metric(s) lacked history")
    if f.get("n_stream_missing"):
        warns.append(f"{f['n_stream_missing']} UEBA metric(s) had a missing stream")
    groups = sorted({UEBA_GROUPS[m] for m in f["notable_metrics"]})
    return Contribution(
        "ueba", UEBA_VERSION, "ok", float(c[0]), None,
        finding=("No notable personal deviations" if not groups else
                 f"Notable increases vs own history in: {', '.join(groups)} (statistical deviation, not evidence "
                 "of wrongdoing)"),
        evidence_refs={"notable_metrics": f["notable_metrics"], "email_evidence": sig.get("email_evidence"),
                       "file_evidence": sig.get("file_evidence")},
        evidence_domains=domains_from_bits(int(bits[0])),
        data_quality_warnings=warns,
        details={"group_deviation": {g: round(float(v), 3) for g, v in zip(UEBA_GROUP_NAMES, f["dev"]) if v > 0},
                 "n_scored_metrics": f["n_scored"]})


def semantic_contribution(sig: dict, cfg: ScoringConfig) -> Contribution:
    """sig['semantic_reviewed'] = matches from SemanticMemory.find_similar(scope='reviewed_incidents'),
    already restricted to feedback available before the cutoff; None if retrieval was not permitted."""
    matches = sig.get("semantic_reviewed")
    ver = "semantic_reviewed_v1"
    if matches is None:
        return Contribution("semantic_reviewed", ver, "not_available",
                            finding="reviewed-incident retrieval not available for this caller")
    tp = [m for m in matches if m.get("review_outcome") == "true_positive"]
    if not tp:
        return Contribution("semantic_reviewed", ver, "not_available",
                            finding="no confirmed (true_positive) reviewed incident available before the cutoff; "
                                    "absence of reviews is not evidence of low risk")
    best = max(tp, key=lambda m: m["similarity"])
    floor = cfg.normalization.get("semantic_similarity_floor", 0.9)
    c = float(np.clip((best["similarity"] - floor) / (1 - floor), 0, 1))
    if not cfg.sources.get("semantic_reviewed", {}).get("activated", False):
        # Activation gate: the weight of this source has never been evaluated, so a configuration
        # must opt in explicitly (a separately versioned and evaluated one). The match is reported
        # to analysts as context but does not enter the score.
        return Contribution("semantic_reviewed", ver, "not_available",
                            finding=f"Similar ({best['similarity']:.3f}) to a confirmed reviewed incident on "
                                    f"{best['activity_date']}, shown as context only: this source is not activated "
                                    "in this scoring version (its weight has not been evaluated)",
                            evidence_refs={"memory_id": best.get("memory_id"), "reviewed_at": best.get("reviewed_at")},
                            details={"inactive_reference_contribution": c, "n_true_positive_matches": len(tp),
                                     "activated": False})
    return Contribution("semantic_reviewed", ver, "ok", c, None,
                        finding=f"Similar ({best['similarity']:.3f}) to a confirmed reviewed incident on "
                                f"{best['activity_date']}",
                        evidence_refs={"memory_id": best.get("memory_id"), "reviewed_at": best.get("reviewed_at")},
                        evidence_domains=(), details={"n_true_positive_matches": len(tp)})


def build_contributions(sig: dict, cfg: ScoringConfig, norm: NormalizationTables) -> list:
    out = []
    for name, fn in (("xgboost", lambda: xgboost_contribution(sig, cfg, norm)),
                     ("ueba", lambda: ueba_contribution_one(sig, cfg)),
                     ("isolation_forest", lambda: isolation_forest_contribution(sig, cfg, norm)),
                     ("semantic_reviewed", lambda: semantic_contribution(sig, cfg))):
        if name not in cfg.sources:
            continue
        try:
            out.append(fn())
        except Exception as exc:  # noqa: BLE001 - a failing adapter is reported, never scored as zero
            out.append(Contribution(name, "unknown", "failed", finding=f"adapter failed: {type(exc).__name__}: {exc}",
                                    data_quality_warnings=["source failed; not treated as a negative finding"]))
    return out
