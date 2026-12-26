"""
Aggregation methods, coverage, corroboration and banding (Tasks 5 and 7).

Vectorised over rows; the engine calls the same functions with one row.

Inputs
  C    (n, S) contributions in [0, 1]; NaN = source not available
  bits (n, S) evidence-domain bitmasks per source
  names        source names in column order

Coverage  = available REQUIRED weight / total REQUIRED weight. Optional
            sources (semantic memory, a zero-weight Isolation Forest) never
            make an assessment incomplete.
Status    = complete (coverage 1) | incomplete (>= min_required_coverage)
            | not_assessed (no score, no band).

Methods (none is a calibrated probability; noisy-OR in particular is NOT,
because the inputs are neither probabilities nor independent):
  weighted_mean_corroboration  sum(w c) / sum(w) over available sources
  noisy_or                     1 - prod(1 - w' c), w' = w / max(w)
  max_corroboration_bonus      t + bonus * best corroborating other * (1 - t), t = max(w' c)

Corroboration: two weighted sources both at or above their cut-offs whose
evidence is not duplicated. Rule "each_unique" (default) requires that each
source has an evidence domain the other lacks; "any_difference" only that
the domain sets differ. Agreement built on the same evidence is not
independent corroboration.

Banding: score -> band via configured cut-offs. If corroboration is
required, a day that is neither corroborated nor an extreme single-source
finding is capped at medium, and an extreme single-source finding is
capped at high: critical always needs corroboration from non-duplicated
evidence (`band_capped_no_corroboration`). An incomplete assessment is never shown
as low: its band is withheld instead.
"""

from __future__ import annotations

import numpy as np

from backend.services.risk_scoring.configuration import ScoringConfig

BAND_ORDER = ("low", "medium", "high", "critical")


def coverage_and_status(C: np.ndarray, names: list, cfg: ScoringConfig):
    req = np.array([cfg.sources[s]["required"] for s in names])
    w = np.array([cfg.weight(s) for s in names])
    avail = ~np.isnan(C)
    total_req = (w * req).sum()
    cov = (avail * (w * req)).sum(axis=1) / total_req
    weighted_avail = (avail & (w > 0)).any(axis=1)
    status = np.where(np.isclose(cov, 1.0), "complete",
                      np.where(cov >= cfg.coverage["min_required_coverage"] - 1e-12, "incomplete", "not_assessed"))
    status = np.where(weighted_avail, status, "not_assessed")
    return cov, status


def _pair_non_redundant(a: np.ndarray, b: np.ndarray, rule: str) -> np.ndarray:
    a_only = (a & ~b) != 0
    b_only = (b & ~a) != 0
    if rule == "each_unique":
        return a_only & b_only
    if rule == "any_difference":
        return a_only | b_only
    if rule == "ignore_overlap":                 # ablation only
        return np.ones_like(a_only, dtype=bool)
    raise ValueError(f"unknown overlap rule {rule}")


def corroboration(C: np.ndarray, bits: np.ndarray, names: list, cfg: ScoringConfig) -> dict:
    co = cfg.corroboration
    w = np.array([cfg.weight(s) for s in names])
    cut = np.array([cfg.sources[s]["cutoff"] for s in names])
    corr_src = np.array([s in co.get("corroborating_sources", names) for s in names]) & (w > 0)
    Cz = np.nan_to_num(C, nan=-1.0)
    above = (Cz >= cut) & corr_src
    rule = co.get("overlap_rule", "each_unique")
    n, S = C.shape
    corroborated = np.zeros(n, bool)
    shared_only = np.zeros(n, bool)                 # agreement exists but evidence is duplicated
    for i in range(S):
        for j in range(i + 1, S):
            both = above[:, i] & above[:, j]
            nr = _pair_non_redundant(bits[:, i], bits[:, j], rule)
            corroborated |= both & nr
            shared_only |= both & ~nr
    extreme = ((Cz >= co["extreme_single_source"]) & (w > 0)).any(axis=1)
    return {"corroborated": corroborated, "agreement_on_shared_evidence_only": shared_only & ~corroborated,
            "extreme_single_source": extreme, "n_above_cutoff": above.sum(axis=1)}


def aggregate(C: np.ndarray, bits: np.ndarray, names: list, cfg: ScoringConfig, method: str | None = None):
    """Returns (score 0..100 with NaN for not_assessed, coverage, status, corroboration dict)."""
    method = method or cfg.aggregation_method
    C = np.atleast_2d(np.asarray(C, dtype=np.float64))
    bits = np.atleast_2d(np.asarray(bits, dtype=np.int64))
    w = np.array([cfg.weight(s) for s in names])
    cov, status = coverage_and_status(C, names, cfg)
    corr = corroboration(C, bits, names, cfg)
    avail = ~np.isnan(C) & (w > 0)
    Cz = np.nan_to_num(C, nan=0.0)
    wmax = w.max() if w.max() > 0 else 1.0
    if method == "weighted_mean_corroboration":
        num = (Cz * w * avail).sum(axis=1)
        den = (w * avail).sum(axis=1)
        s = np.divide(num, den, out=np.zeros_like(num), where=den > 0)
    elif method == "noisy_or":
        wp = w / wmax
        s = 1.0 - np.prod(np.where(avail, 1.0 - wp * Cz, 1.0), axis=1)
    elif method == "max_corroboration_bonus":
        wc = np.where(avail, (w / wmax) * Cz, 0.0)
        order = np.argsort(-wc, axis=1)
        top = np.take_along_axis(wc, order[:, :1], axis=1)[:, 0]
        cut = np.array([cfg.sources[s]["cutoff"] for s in names])
        rule = cfg.corroboration.get("overlap_rule", "each_unique")
        top_idx = order[:, 0]
        top_bits = bits[np.arange(len(bits)), top_idx]
        bonus = np.zeros(len(top))
        for j in range(len(names)):
            nr = _pair_non_redundant(top_bits, bits[:, j], rule)
            ok = (j != top_idx) & avail[:, j] & (Cz[:, j] >= cut[j]) & nr
            bonus = np.maximum(bonus, np.where(ok, wc[:, j], 0.0))
        # soft bonus: bounded in [0, 1] without clipping, so the ranking keeps resolution at the top
        s = top + cfg.corroboration["max_bonus"] * bonus * (1.0 - top)
    else:
        raise ValueError(f"unknown aggregation method {method}")
    score = np.where(status == "not_assessed", np.nan, 100.0 * np.clip(s, 0.0, 1.0))
    return score, cov, status, corr


def assign_bands(score: np.ndarray, status: np.ndarray, corr: dict, cfg: ScoringConfig):
    """Returns (band array of str or None, capped mask, withheld mask)."""
    score = np.asarray(score, dtype=np.float64)
    b = cfg.bands
    idx = np.where(score >= b["critical"], 3, np.where(score >= b["high"], 2, np.where(score >= b["medium"], 1, 0)))
    capped = np.zeros(len(score), bool)
    if cfg.corroboration.get("require_for_high", True):
        # high: corroborated, or an extreme single-source finding (review priority only)
        # critical: corroborated only - one source alone never reaches critical
        allowed = corr["corroborated"] | corr["extreme_single_source"]
        capped = (idx >= 2) & ~allowed
        idx = np.where(capped, 1, idx)
        crit_capped = (idx == 3) & ~corr["corroborated"]
        idx = np.where(crit_capped, 2, idx)
        capped = capped | crit_capped
    bands = np.array([BAND_ORDER[i] for i in idx], dtype=object)
    withheld = (status == "incomplete") & (idx == 0)
    bands[withheld] = None
    bands[(status == "not_assessed") | np.isnan(score)] = None
    return bands, capped, withheld


def final_bands(daily_bands: np.ndarray, accumulated: np.ndarray, status: np.ndarray, cfg: ScoringConfig):
    """Combine the daily band with the accumulated band per `band_basis`.
    Accumulated bands stop at `high`: `critical` always requires that day's
    own (corroborated or extreme) evidence."""
    if cfg.band_basis == "daily":
        return daily_bands
    ba = cfg.bands_accumulated
    acc = np.asarray(accumulated, dtype=np.float64)
    acc_idx = np.where(acc >= ba["high"], 2, np.where(acc >= ba["medium"], 1, 0))
    d_idx = np.array([-1 if b is None else BAND_ORDER.index(b) for b in daily_bands])
    if cfg.band_basis == "accumulated":
        idx = np.where(d_idx == 3, 3, acc_idx)
    else:  # max
        idx = np.maximum(np.where(d_idx < 0, 0, d_idx), acc_idx)
    out = np.array([BAND_ORDER[i] for i in idx], dtype=object)
    out[(status == "incomplete") & (idx == 0)] = None
    out[status == "not_assessed"] = None
    return out
