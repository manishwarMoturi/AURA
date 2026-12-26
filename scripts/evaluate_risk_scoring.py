"""
Phase 6, Task 9: offline evaluation of the adaptive risk scoring engine.

Protocol (user-disjoint, no look-ahead into held-out users)
  1. Normalisation maps (XGBoost, Isolation Forest percentiles) are fitted
     on NORMAL users' days of the TUNING partition only.
  2. Every free choice (aggregation method, source weights, UEBA k, tail
     start, corroboration, band thresholds, temporal half-life / gain,
     band basis) is selected on the TUNING partition only.
     Band thresholds are not hand-picked: they come from analyst-workload
     budgets of high-band days per 1,000 normal employee-days.
  3. The selected configuration is FROZEN and written to
     models/risk_scoring/ (config + normalisation artifact with sha256)
     BEFORE the held-out partition is scored.
  4. Held-out results are reported once; in-sample (XGBoost training
     users) are reported separately and never used for claims.

Ground truth is read only here, from ground_truth_eval_only.parquet, and
only to compute metrics. The engine never sees labels.

Positives = ground-truth suspicious user-days. Normal-day workload is
measured on users who are not insiders. Insiders' non-incident days are
negatives for precision and are reported separately.

The population is ENRICHED with insiders (~70 of 370 users vs 70 of 1,000
in r4.2), so precision here is not the precision an organisation would see.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
sys.stdout.reconfigure(encoding="utf-8")

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import psutil  # noqa: E402

from backend.services.risk_scoring.adapters import (  # noqa: E402
    DOMAIN_BIT, FEATURE_DOMAIN, SHAP_DOMAIN_SHARE, ueba_contribution, ueba_row_features)
from backend.services.risk_scoring.aggregation import aggregate, assign_bands, final_bands  # noqa: E402
from backend.services.risk_scoring.configuration import UEBA_GROUP_NAMES, ScoringConfig  # noqa: E402
from backend.services.risk_scoring.normalization import (  # noqa: E402
    NormalizationTables, PercentileMap, tail_contribution)
from backend.services.risk_scoring.temporal import accumulate_series  # noqa: E402

DATA = ROOT / "data" / "processed" / "risk_eval"
RISK_DIR = ROOT / "models" / "risk_scoring"
REPORTS = ROOT / "reports"
SEED = 42
BUDGETS = (1.0, 5.0, 10.0)          # high-band days per 1,000 normal employee-days
PRIMARY_BUDGET = 5.0
MEDIUM_BUDGET, CRITICAL_BUDGET = 50.0, 1.0
NAMES = ["xgboost", "ueba", "isolation_forest", "semantic_reviewed"]
SCORING_VERSION = "risk_v1.0"
NORM_VERSION = "risk_norm_v1.0"
proc = psutil.Process()

ORDINARY_GROUPS = ["after_hours_logon", "weekend_activity", "usb", "job_sites"]
BASE_UEBA = {"group_weights": {g: 1.0 for g in UEBA_GROUP_NAMES} | {"job_sites": 0.5, "web_volume": 0.5},
             "k": 4.0, "ordinary_groups": ORDINARY_GROUPS, "ordinary_only_cap": 0.5}


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------
def load():
    sig = pd.read_parquet(DATA / "signals.parquet")
    emp = pd.read_parquet(DATA / "employees.parquet")[["source_user_id", "partition"]]
    gt = pd.read_parquet(DATA / "ground_truth_eval_only.parquet")
    sig = sig.merge(emp.rename(columns={"source_user_id": "user"}), on="user", how="left", validate="many_to_one")
    sig = sig.sort_values(["user", "activity_date"]).reset_index(drop=True)
    pos = set(zip(gt.user, gt.date))
    sig["label"] = [int((u, d) in pos) for u, d in zip(sig.user, sig.activity_date)]
    insiders = set(gt.user)
    sig["is_insider_user"] = sig.user.isin(insiders)
    inc = gt.groupby("user").agg(scenario=("scenario", "first"), incident_start=("incident_start", "first"),
                                 incident_end=("incident_end", "first")).reset_index()
    missing_pos = len(pos - set(zip(sig.user, sig.activity_date)))
    return sig, inc, missing_pos


def shap_domain_bits(sig: pd.DataFrame) -> tuple[np.ndarray, list]:
    """XGBoost evidence domains per row from batch TreeSHAP (same explainer
    as scripts/inference.py): domains carrying >= 25% of the positive SHAP
    mass among the top-5 features by |SHAP|."""
    import torch  # noqa: F401  (OpenMP order: torch before xgboost)
    from inference import TabularInferenceEngine
    eng = TabularInferenceEngine()
    cols = eng.feature_columns
    X = sig[cols].to_numpy(dtype=np.float64)
    sv = []
    for i in range(0, len(X), 20000):
        s = eng._xgb_explainer.shap_values(X[i:i + 20000])
        if isinstance(s, list):
            s = s[1]
        if s.ndim == 3:
            s = s[:, :, 1]
        sv.append(s)
    S = np.vstack(sv)
    top = np.argsort(-np.abs(S), axis=1)[:, :5]
    dom_idx = {d: i for i, d in enumerate(DOMAIN_BIT)}
    fdom = np.array([dom_idx.get(FEATURE_DOMAIN.get(c), -1) for c in cols])
    mass = np.zeros((len(S), len(DOMAIN_BIT)))
    rows = np.arange(len(S))[:, None]
    vals = S[rows, top]
    d = fdom[top]
    for k in range(5):
        ok = (vals[:, k] > 0) & (d[:, k] >= 0)
        np.add.at(mass, (np.nonzero(ok)[0], d[ok, k]), vals[ok, k])
    tot = mass.sum(axis=1, keepdims=True)
    share = np.divide(mass, tot, out=np.zeros_like(mass), where=tot > 0)
    bits = ((share >= SHAP_DOMAIN_SHARE) * np.array(list(DOMAIN_BIT.values()))).sum(axis=1).astype(np.int64)
    top_lists = [[{"feature": cols[j], "value": float(X[r, j]), "shap_value": round(float(S[r, j]), 5)}
                  for j in top[r]] for r in range(len(S))]
    return bits, top_lists


# ---------------------------------------------------------------------------
# Scoring (vectorised; same functions as the per-assessment engine)
# ---------------------------------------------------------------------------
def make_config(p: dict, bands=None, bands_acc=None, version=SCORING_VERSION, provenance=None) -> ScoringConfig:
    w_u = p["w_ueba"]
    sources = {"xgboost": {"weight": p.get("w_xgb", 1.0), "required": p.get("w_xgb", 1.0) > 0, "cutoff": p["cut"]},
               "ueba": {"weight": w_u, "required": w_u > 0, "cutoff": p["cut"]},
               "isolation_forest": {"weight": p.get("w_if", 0.0), "required": False, "cutoff": p["cut"]},
               "semantic_reviewed": {"weight": p.get("w_sem", 0.5), "required": False, "cutoff": p["cut"]}}
    return ScoringConfig(
        scoring_version=version, aggregation_method=p["method"], sources=sources,
        normalization={"artifact": "models/risk_scoring/normalization_tables.json", "version": NORM_VERSION,
                       "sha256": None, "tail_start": {"xgboost": p["tail"], "isolation_forest": p["tail"]},
                       "semantic_similarity_floor": 0.9},
        ueba=p.get("ueba", BASE_UEBA) | {"k": p["k"]},
        corroboration={"require_for_high": p.get("require_corr", True), "extreme_single_source": p.get("extreme", 0.99),
                       "overlap_rule": p.get("overlap", "each_unique"),
                       "corroborating_sources": ["xgboost", "ueba", "isolation_forest", "semantic_reviewed"],
                       "max_bonus": p.get("bonus", 0.5)},
        coverage={"min_required_coverage": 0.5},
        bands=bands or {"medium": 10.0, "high": 50.0, "critical": 90.0},
        band_basis=p.get("basis", "daily"),
        temporal={"half_life_days": p.get("half_life", 7.0), "evidence_floor": p.get("floor", 10.0),
                  "gain": p.get("gain", 1.0), "max_gap_days": 30},
        bands_accumulated=bands_acc, provenance=provenance or {})


def contributions(df: pd.DataFrame, norm: NormalizationTables, cfg: ScoringConfig):
    tails = cfg.normalization["tail_start"]
    c_x = tail_contribution(norm.maps["xgboost"].percentile(df.xgboost_score.to_numpy()), tails["xgboost"])
    c_i = tail_contribution(norm.maps["isolation_forest"].percentile(df.isolation_forest_score.to_numpy()),
                            tails["isolation_forest"])
    c_u, b_u = ueba_contribution(np.vstack(df.ueba_dev.to_numpy()), cfg.ueba)
    c_u = np.where(df.ueba_status.to_numpy() == "ok", c_u, np.nan)
    C = np.column_stack([c_x, c_u, c_i, np.full(len(df), np.nan)])       # no reviewed incidents offline
    bits = np.column_stack([df.xgb_bits.to_numpy(), b_u, np.full(len(df), 7), np.zeros(len(df), np.int64)])
    return C, bits.astype(np.int64)


def threshold_for_budget(normal_scores: np.ndarray, per_1000: float) -> float:
    """Smallest threshold with at most `per_1000` normal days per 1,000 at or above it."""
    n = len(normal_scores)                                   # budget is per ALL normal days
    v = np.sort(normal_scores[np.isfinite(normal_scores)])[::-1]
    k = int(np.floor(per_1000 / 1000.0 * n))
    if k >= len(v):                                          # every eligible day fits in the budget
        return 1e-6
    return float(max(np.nextafter(v[k], np.inf), 1e-6))


def ordered_bands(med, high, crit):
    crit = min(100.0, max(crit, high + 1e-4))
    high = min(high, crit - 1e-4)
    med = min(max(med, 1e-4), high - 1e-4)
    return {"medium": round(med, 6), "high": round(high, 6), "critical": round(crit, 6)}


def score_frame(df, norm, cfg):
    C, bits = contributions(df, norm, cfg)
    score, cov, status, corr = aggregate(C, bits, NAMES, cfg)
    return C, bits, score, cov, status, corr


def accumulate(df, score, temporal):
    acc = np.empty(len(df))
    s = np.where(np.isnan(score), np.nan, score)
    for _, idx in df.groupby("user", sort=False).indices.items():
        acc[idx] = accumulate_series(df.activity_date.to_numpy()[idx], s[idx], temporal)
    return acc


def fit_bands(tune, norm, p, budget=PRIMARY_BUDGET):
    """Band thresholds from tuning NORMAL days and the workload budget.
    Daily bands: medium/high/critical at 50/budget/1 per 1,000 normal days,
    measured AFTER the corroboration cap (re-fitted once)."""
    cfg = make_config(p | {"basis": "daily"})
    _, _, score, _, status, corr = score_frame(tune, norm, cfg)
    nm = ~tune.is_insider_user.to_numpy()
    sc = np.where(np.isnan(score), -np.inf, score)
    bands = ordered_bands(threshold_for_budget(sc[nm], MEDIUM_BUDGET), threshold_for_budget(sc[nm], budget),
                          threshold_for_budget(sc[nm], min(CRITICAL_BUDGET, budget)))
    if p.get("require_corr", True):
        # Each band is fitted on the tuning-normal days ELIGIBLE for it after the corroboration rules:
        # high  <- corroborated or extreme single-source days; critical <- corroborated days only.
        allowed = corr["corroborated"] | corr["extreme_single_source"]
        hi = threshold_for_budget(np.where(allowed, sc, -np.inf)[nm], budget)
        cr = threshold_for_budget(np.where(corr["corroborated"], sc, -np.inf)[nm], min(CRITICAL_BUDGET, budget))
        hi = max(hi, bands["medium"] + 1e-3)
        bands = ordered_bands(bands["medium"], hi, max(cr, hi + 1e-3))
    bands_acc = None
    if p.get("basis", "daily") != "daily":
        cfg = make_config(p | {"basis": "daily"}, bands)
        acc = accumulate(tune, score, cfg.temporal | {"evidence_floor": bands["medium"]})
        acc_n = acc[nm]
        db, _, _ = assign_bands(score, status, corr, cfg)
        # days the accumulated band cannot remove: daily critical (accumulated basis) / daily high+ (max basis)
        fixed = np.isin(db, ["critical"] if p["basis"] == "accumulated" else ["high", "critical"])
        lo_t, hi_t = 0.0, 100.0
        for _ in range(50):                     # union of fixed + accumulated-high days within the budget
            mid = (lo_t + hi_t) / 2
            rate = 1000 * ((fixed | (acc >= mid))[nm]).mean()
            lo_t, hi_t = (mid, hi_t) if rate > budget else (lo_t, mid)
        bands_acc = {"medium": threshold_for_budget(acc_n, MEDIUM_BUDGET), "high": min(100.0, hi_t)}
        bands_acc = {"medium": round(max(1e-4, min(bands_acc["medium"], bands_acc["high"] - 1e-4)), 6),
                     "high": round(bands_acc["high"], 6)}
    return bands, bands_acc


def run(df, norm, p, bands, bands_acc):
    cfg = make_config(p, bands, bands_acc)
    temporal = cfg.temporal | {"evidence_floor": bands["medium"]}
    C, bits, score, cov, status, corr = score_frame(df, norm, cfg)
    db, capped, withheld = assign_bands(score, status, corr, cfg)
    acc = accumulate(df, score, temporal)
    fb = final_bands(db, acc, status, cfg)
    rank = acc if cfg.band_basis == "accumulated" else (
        np.fmax(score, acc) if cfg.band_basis == "max" else score)
    return {"C": C, "score": score, "acc": acc, "status": status, "band": fb, "daily_band": db, "corr": corr,
            "capped": capped, "rank": rank, "cfg": cfg, "temporal": temporal}


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------
def pr_auc(y, s):
    s = np.where(np.isfinite(s), s, -1e9)
    if y.sum() == 0:
        return float("nan")
    o = np.argsort(-s, kind="mergesort")
    y = y[o]
    tp = np.cumsum(y)
    prec = tp / np.arange(1, len(y) + 1)
    return float((prec * y).sum() / y.sum())


def metrics(df, alert, rank, status=None, inc=None):
    y = df.label.to_numpy()
    nm = ~df.is_insider_user.to_numpy()
    ins_neg = df.is_insider_user.to_numpy() & (y == 0)
    tp = int((alert & (y == 1)).sum())
    fp = int((alert & (y == 0)).sum())
    fn = int(((~alert) & (y == 1)).sum())
    prec = tp / (tp + fp) if tp + fp else float("nan")
    rec = tp / (tp + fn) if tp + fn else float("nan")
    f1 = 2 * prec * rec / (prec + rec) if tp and prec + rec else 0.0
    out = {"suspicious_days": int(y.sum()), "tp": tp, "fp": fp, "fn": fn, "precision": prec, "recall": rec, "f1": f1,
           "pr_auc": pr_auc(y, rank),
           "fpr_normal_users": float(alert[nm].mean()), "normal_alerts_per_1000": float(1000 * alert[nm].mean()),
           "insider_nonincident_alerts_per_1000": float(1000 * alert[ins_neg].mean()) if ins_neg.any() else None,
           "n_normal_user_days": int(nm.sum())}
    if status is not None:
        out["incomplete_rate"] = float((status == "incomplete").mean())
        out["not_assessed_rate"] = float((status == "not_assessed").mean())
    if inc is not None:
        det, lat, pre, per_sc = 0, [], 0, {}
        users = inc[inc.user.isin(df.user.unique())]
        for r in users.itertuples():
            m = (df.user == r.user).to_numpy()
            dts = df.activity_date.to_numpy()[m]
            a = alert[m]
            in_span = (dts >= r.incident_start) & (dts <= r.incident_end)
            hit = a & in_span
            sc = per_sc.setdefault(int(r.scenario), {"users": 0, "detected": 0, "days": 0, "days_alerted": 0})
            sc["users"] += 1
            sc["days"] += int(df.label.to_numpy()[m].sum())
            sc["days_alerted"] += int((a & (df.label.to_numpy()[m] == 1)).sum())
            if (a & (dts < r.incident_start)).any():
                pre += 1
            if hit.any():
                det += 1
                sc["detected"] += 1
                first = dts[hit][0]
                lat.append((pd.Timestamp(first) - pd.Timestamp(r.incident_start)).days)
        n = len(users)
        out.update({"insider_users": n, "insider_users_detected": det,
                    "user_detection_rate": det / n if n else float("nan"),
                    "latency_days_median": float(np.median(lat)) if lat else None,
                    "latency_days_mean": float(np.mean(lat)) if lat else None,
                    "insiders_with_alert_before_incident": pre, "per_scenario": per_sc})
    return out


def bootstrap(df, alert, rank, n_boot=1000, seed=SEED):
    """User-level bootstrap (insider and normal users resampled separately)."""
    rng = np.random.default_rng(seed)
    users = df.user.to_numpy()
    groups = df.groupby("user", sort=False).indices
    ins = [u for u in groups if df.is_insider_user.iloc[groups[u][0]]]
    nor = [u for u in groups if u not in set(ins)]
    y = df.label.to_numpy()
    stats = {"recall": [], "normal_alerts_per_1000": [], "user_detection_rate": [], "pr_auc": [], "precision": []}
    for _ in range(n_boot):
        si = rng.choice(len(ins), len(ins), replace=True)
        sn = rng.choice(len(nor), len(nor), replace=True)
        idx_i = np.concatenate([groups[ins[i]] for i in si]) if ins else np.array([], int)
        idx_n = np.concatenate([groups[nor[i]] for i in sn])
        idx = np.concatenate([idx_i, idx_n])
        a, yy = alert[idx], y[idx]
        tp = (a & (yy == 1)).sum()
        stats["recall"].append(tp / max(1, yy.sum()))
        stats["precision"].append(tp / a.sum() if a.sum() else np.nan)
        stats["normal_alerts_per_1000"].append(1000 * alert[idx_n].mean())
        det = np.mean([(alert[groups[ins[i]]] & (y[groups[ins[i]]] == 1)).any() for i in si]) if ins else np.nan
        stats["user_detection_rate"].append(det)
        stats["pr_auc"].append(pr_auc(yy, rank[idx]))
    return {k: [round(float(np.nanpercentile(v, 2.5)), 4), round(float(np.nanpercentile(v, 97.5)), 4)]
            for k, v in stats.items()}


def single_source(df, values, tune_normal_values, budget):
    thr = threshold_for_budget(tune_normal_values, budget)
    return values >= thr, thr


# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n-boot", type=int, default=1000)
    args = ap.parse_args()
    t0 = time.time()
    sig, inc, missing_pos = load()
    print(f"signals {len(sig)} rows; partitions {sig.partition.value_counts().to_dict()}; "
          f"ground-truth days missing from signals {missing_pos}")

    t = time.time()
    sig["xgb_bits"], shap_top = shap_domain_bits(sig)
    t_shap = time.time() - t
    feats = [ueba_row_features(u if isinstance(u, str) else None) for u in sig.ueba.to_numpy()]
    sig["ueba_dev"] = [f["dev"] for f in feats]
    sig["ueba_status"] = [f["status"] for f in feats]
    print(f"SHAP domains {t_shap:.1f}s; UEBA status {sig.ueba_status.value_counts().to_dict()}; RSS "
          f"{proc.memory_info().rss / 2**20:.0f} MB")

    P = {p: sig[sig.partition == p].reset_index(drop=True) for p in ("tuning", "heldout", "in_sample")}
    shap_by_part = {p: [shap_top[i] for i in np.nonzero((sig.partition == p).to_numpy())[0]] for p in P}
    tune = P["tuning"]
    tn = tune[~tune.is_insider_user]

    # 1. Normalisation (tuning normal users only)
    norm = NormalizationTables(NORM_VERSION, {
        "xgboost": PercentileMap.fit(tn.xgboost_score, "xgboost", "tuning partition, normal users, active days"),
        "isolation_forest": PercentileMap.fit(tn.isolation_forest_score, "isolation_forest",
                                              "tuning partition, normal users, active days")})

    # 2. Grid on tuning
    grid = []
    for method in ("weighted_mean_corroboration", "noisy_or", "max_corroboration_bonus"):
        for w_u in (0.5, 1.0, 2.0):
            for k in (2.0, 4.0, 8.0):
                for tail in (0.9, 0.95, 0.99):
                    grid.append({"method": method, "w_ueba": w_u, "k": k, "tail": tail, "cut": 0.5})
    rows = []
    for i, p in enumerate(grid):
        bands, _ = fit_bands(tune, norm, p)
        r = run(tune, norm, p, bands, None)
        alert = np.isin(r["band"], ["high", "critical"])
        m = metrics(tune, alert, r["rank"], r["status"], inc)
        rows.append(p | {"bands": bands} | {k: m[k] for k in ("recall", "precision", "f1", "pr_auc",
                                                              "normal_alerts_per_1000", "user_detection_rate")})
    gdf = pd.DataFrame(rows)
    gdf["within_budget"] = gdf.normal_alerts_per_1000 <= PRIMARY_BUDGET + 1e-9
    gdf["objective"] = np.where(gdf.within_budget, gdf.recall.fillna(0) + 1e-3 * gdf.pr_auc.fillna(0), -1.0)
    best_by_method = gdf.loc[gdf.groupby("method")["objective"].idxmax()]
    best = gdf.loc[gdf["objective"].idxmax()].to_dict()
    print("best per method on tuning:\n", best_by_method[["method", "w_ueba", "k", "tail", "recall", "pr_auc",
                                                          "normal_alerts_per_1000", "user_detection_rate"]])
    p_daily = {k: best[k] for k in ("method", "w_ueba", "k", "tail", "cut")}

    # 3. Temporal on tuning
    trows = []
    for basis in ("accumulated", "max"):
        for hl in (3.0, 7.0, 14.0):
            for gain in (0.5, 1.0):
                p = p_daily | {"basis": basis, "half_life": hl, "gain": gain}
                bands, bacc = fit_bands(tune, norm, p)
                r = run(tune, norm, p, bands, bacc)
                alert = np.isin(r["band"], ["high", "critical"])
                m = metrics(tune, alert, r["rank"], r["status"], inc)
                trows.append(p | {"bands": bands, "bands_acc": bacc} |
                             {k: m[k] for k in ("recall", "precision", "f1", "pr_auc", "normal_alerts_per_1000",
                                                "user_detection_rate", "latency_days_median")})
    tdf = pd.DataFrame(trows)
    bands_d, _ = fit_bands(tune, norm, p_daily)
    r_d = run(tune, norm, p_daily, bands_d, None)
    m_d = metrics(tune, np.isin(r_d["band"], ["high", "critical"]), r_d["rank"], r_d["status"], inc)
    # objective: suspicious-day recall + user detection (temporal is meant to catch users, not only days)
    tdf["within_budget"] = tdf.normal_alerts_per_1000 <= PRIMARY_BUDGET + 1e-9
    tdf["objective"] = np.where(tdf.within_budget, tdf.recall.fillna(0) + tdf.user_detection_rate.fillna(0), -1.0)
    tb = tdf.loc[tdf["objective"].idxmax()].to_dict()
    daily_obj = m_d["recall"] + m_d["user_detection_rate"]
    use_temporal = tb["objective"] > daily_obj + 1e-9
    p_final = (p_daily | {"basis": tb["basis"], "half_life": tb["half_life"], "gain": tb["gain"]}) if use_temporal \
        else (p_daily | {"basis": "daily", "half_life": 7.0, "gain": 1.0})
    print(f"temporal best {tb['basis']} hl={tb['half_life']} gain={tb['gain']} obj={tb['objective']:.4f} vs daily "
          f"{daily_obj:.4f} -> use_temporal={use_temporal}")

    # 4. Freeze
    bands_f, bacc_f = fit_bands(tune, norm, p_final)
    sha = norm.save(RISK_DIR / "normalization_tables.json")
    prov = {"selected_on": "tuning partition (HF-validation users) only", "selection_objective":
            "suspicious-day recall at <= 5 high-band days per 1,000 normal employee-days (+ user detection for "
            "temporal)", "band_threshold_rule": "workload budgets on tuning normal days: medium 50, high 5, "
            "critical 1 per 1,000", "frozen_before_heldout": True, "seed": SEED,
            "created_by_script": "scripts/evaluate_risk_scoring.py",
            "feedback_driven_changes": "none (analyst feedback never changes a configuration automatically)"}
    cfg_f = make_config(p_final, bands_f, bacc_f, provenance=prov)
    d = cfg_f.to_json()
    d["normalization"]["sha256"] = sha
    d["temporal"]["evidence_floor"] = bands_f["medium"]
    cfg_f = ScoringConfig(**d)
    cfg_f.save(RISK_DIR / "scoring_config_v1.json")
    frozen_sha = cfg_f.content_sha256()
    print(f"FROZEN {SCORING_VERSION}: {p_final} bands {bands_f} acc {bacc_f} sha {frozen_sha[:12]}")

    # 5. Evaluate all partitions with the frozen config + baselines
    def eval_variant(name, part, p, bands, bacc):
        df = P[part]
        r = run(df, norm, p, bands, bacc)
        alert = np.isin(r["band"], ["high", "critical"])
        m = metrics(df, alert, r["rank"], r["status"], inc)
        return name, r, alert, m

    comparison, results = [], {}
    tune_scores = {}
    for part in ("tuning", "heldout", "in_sample"):
        df = P[part]
        res = {}
        # XGBoost alone at the unchanged deployed threshold
        a = (df.xgboost_score >= df.xgboost_threshold).to_numpy()
        res["xgboost_deployed_threshold_0.9271"] = (a, df.xgboost_score.to_numpy(), None)
        # single sources at the same workload budget (thresholds from tuning normals)
        for src, col in (("xgboost", "xgboost_score"), ("isolation_forest", "isolation_forest_score")):
            for b in BUDGETS:
                a, thr = single_source(df, df[col].to_numpy(), tn[col].to_numpy(), b)
                res[f"{src}_alone@{b:g}/1000"] = (a, df[col].to_numpy(), thr)
        u_cfg = make_config(p_final | {"basis": "daily"})
        cu, _ = ueba_contribution(np.vstack(df.ueba_dev.to_numpy()), u_cfg.ueba)
        cu = np.where(df.ueba_status.to_numpy() == "ok", cu, np.nan)
        cut_n, _ = ueba_contribution(np.vstack(tn.ueba_dev.to_numpy()), u_cfg.ueba)
        cut_n = np.where(tn.ueba_status.to_numpy() == "ok", cut_n, -np.inf)
        for b in BUDGETS:
            thr = threshold_for_budget(cut_n, b)
            res[f"ueba_alone@{b:g}/1000"] = (np.nan_to_num(cu, nan=-1) >= thr, np.nan_to_num(cu, nan=-1), thr)
        # each aggregation method (best tuning params of that method), daily basis, each budget
        for _, row in best_by_method.iterrows():
            pm = {k: row[k] for k in ("method", "w_ueba", "k", "tail", "cut")}
            for b in BUDGETS:
                bands, _ = fit_bands(tune, norm, pm, b)
                r = run(df, norm, pm, bands, None)
                res[f"{pm['method']}_daily@{b:g}/1000"] = (np.isin(r["band"], ["high", "critical"]), r["rank"], bands,
                                                           r["status"])
        # selected configuration (frozen) at each budget
        for b in BUDGETS:
            bands, bacc = (bands_f, bacc_f) if b == PRIMARY_BUDGET else fit_bands(tune, norm, p_final, b)
            r = run(df, norm, p_final, bands, bacc)
            res[f"SELECTED_{SCORING_VERSION}@{b:g}/1000"] = (np.isin(r["band"], ["high", "critical"]), r["rank"],
                                                              bands, r["status"])
            if b == PRIMARY_BUDGET:
                results.setdefault("_runs", {})[part] = r
        out = {}
        for name, v in res.items():
            m = metrics(df, v[0], v[1], v[3] if len(v) > 3 else None, inc)
            if part in ("heldout", "tuning") and args.n_boot and (name.endswith("@5/1000") or "deployed" in name):
                m["bootstrap_95ci"] = bootstrap(df, v[0], v[1], n_boot=args.n_boot)
            out[name] = m
            comparison.append({"partition": part, "variant": name, **{k: m.get(k) for k in (
                "suspicious_days", "tp", "fp", "fn", "precision", "recall", "f1", "pr_auc", "fpr_normal_users",
                "normal_alerts_per_1000", "insider_nonincident_alerts_per_1000", "user_detection_rate",
                "insider_users", "insider_users_detected", "latency_days_median", "incomplete_rate",
                "not_assessed_rate")}})
        results[part] = out
        print(f"[{part}] done {time.time() - t0:.0f}s")

    # 6. Ablations at the primary budget (bands re-fitted on tuning for each)
    abl_defs = {
        "selected": {},
        "no_xgboost": {"w_xgb": 0.0},
        "no_ueba": {"w_ueba": 0.0},
        "with_isolation_forest_w0.25": {"w_if": 0.25},
        "with_isolation_forest_w0.5": {"w_if": 0.5},
        "no_corroboration_requirement": {"require_corr": False},
        "corroboration_ignore_overlap": {"overlap": "ignore_overlap"},
        "corroboration_any_difference": {"overlap": "any_difference"},
        "no_temporal_daily_only": {"basis": "daily"},
        "temporal_accumulated_hl7": {"basis": "accumulated", "half_life": 7.0},
        "temporal_max_hl7": {"basis": "max", "half_life": 7.0},
    }
    abl = []
    for name, ch in abl_defs.items():
        p = p_final | ch
        if p.get("w_xgb", 1.0) == 0 and p["w_ueba"] == 0:
            continue
        bands, bacc = fit_bands(tune, norm, p)
        for part in ("tuning", "heldout"):
            df = P[part]
            r = run(df, norm, p, bands, bacc)
            alert = np.isin(r["band"], ["high", "critical"])
            m = metrics(df, alert, r["rank"], r["status"], inc)
            abl.append({"ablation": name, "partition": part, **{k: m.get(k) for k in (
                "recall", "precision", "f1", "pr_auc", "normal_alerts_per_1000", "user_detection_rate",
                "insider_users_detected", "insider_users", "latency_days_median", "incomplete_rate")},
                "bands": json.dumps(bands), "bands_accumulated": json.dumps(bacc)})

    # 7. Missed-by-XGBoost analysis, half-life comparison table, examples (engine consistency)
    hres = {}
    for part in ("tuning", "heldout"):
        df, r = P[part], results["_runs"][part]
        sel = np.isin(r["band"], ["high", "critical"])
        xg = (df.xgboost_score >= df.xgboost_threshold).to_numpy()
        y = df.label.to_numpy() == 1
        hres[part] = {"suspicious_days_missed_by_xgb_deployed": int((y & ~xg).sum()),
                      "of_which_selected_engine_high_band": int((y & ~xg & sel).sum()),
                      "suspicious_days_caught_by_xgb_but_not_engine": int((y & xg & ~sel).sum()),
                      "normal_user_days_engine_high_not_xgb": int((~df.is_insider_user.to_numpy() & sel & ~xg).sum())}

    examples = build_examples(P["heldout"], shap_by_part["heldout"], results["_runs"]["heldout"], cfg_f, norm)

    pd.DataFrame(comparison).to_csv(REPORTS / "risk_model_comparison.csv", index=False)
    pd.DataFrame(abl).to_csv(REPORTS / "risk_ablation_results.csv", index=False)
    results.pop("_runs")
    pop = {p: {"users": int(P[p].user.nunique()), "insider_users": int(P[p][P[p].is_insider_user].user.nunique()),
               "normal_users": int(P[p][~P[p].is_insider_user].user.nunique()), "active_user_days": len(P[p]),
               "suspicious_days": int(P[p].label.sum()),
               "normal_user_days": int((~P[p].is_insider_user).sum())} for p in P}
    out = {
        "generated_by": "scripts/evaluate_risk_scoring.py", "scoring_version": SCORING_VERSION,
        "config_sha256": frozen_sha, "normalization_sha256": sha, "population": pop,
        "ground_truth_days_missing_from_signals": missing_pos,
        "selection": {"grid_size": len(grid), "best_per_method_tuning": best_by_method.drop(columns=["objective"])
                      .to_dict("records"), "selected_daily": p_daily,
                      "temporal_grid_tuning": tdf.drop(columns=["objective"]).to_dict("records"),
                      "daily_reference_tuning": {k: m_d[k] for k in ("recall", "user_detection_rate", "pr_auc",
                                                                     "normal_alerts_per_1000")},
                      "temporal_selected": bool(use_temporal), "final_params": p_final,
                      "bands": bands_f, "bands_accumulated": bacc_f},
        "results": results, "missed_by_xgboost": hres, "examples": examples,
        "runtime": {"total_sec": round(time.time() - t0, 1), "shap_sec": round(t_shap, 1),
                    "peak_rss_mb": round(proc.memory_info().rss / 2**20, 1)},
        "notes": ["Enriched population: precision and workload are not representative of an organisation.",
                  "Scores are review-priority signals, not probabilities of malicious intent.",
                  "Shared provenance: XGBoost was trained on HF data derived from the same CERT r4.2 release.",
                  "No reviewed incidents exist offline, so the semantic source is not_available (optional)."]}
    (REPORTS / "risk_evaluation_results.json").write_text(json.dumps(out, indent=1, default=_json), encoding="utf-8")
    print(json.dumps({"population": pop, "final": p_final, "bands": bands_f, "bands_acc": bacc_f,
                      "runtime": out["runtime"]}, indent=1, default=_json))


def _json(o):
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return None if np.isnan(o) else float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, (np.bool_,)):
        return bool(o)
    return str(o)


def signal_dict(row, shap_top) -> dict:
    return {"employee_id": row.user, "activity_date": row.activity_date, "xgboost_score": float(row.xgboost_score),
            "xgboost_classification": row.xgboost_classification, "xgboost_threshold": float(row.xgboost_threshold),
            "shap_top": shap_top, "isolation_forest_score": float(row.isolation_forest_score),
            "ueba": row.ueba if isinstance(row.ueba, str) else None,
            "email_evidence": json.loads(row.email_evidence), "file_evidence": json.loads(row.file_evidence),
            "semantic_reviewed": [], "versions": {}}


def build_examples(df, shap_top, r, cfg, norm):
    """Re-assess selected held-out days with the per-assessment engine and
    check it reproduces the vectorised evaluation."""
    from backend.services.risk_scoring.engine import RiskScoringEngine
    from backend.services.risk_scoring.temporal import TemporalState
    eng = RiskScoringEngine(cfg, norm)
    y = df.label.to_numpy() == 1
    xg = (df.xgboost_score >= df.xgboost_threshold).to_numpy()
    sel = np.isin(r["band"], ["high", "critical"])
    st = r["status"]
    picks = {}
    nz = np.nonzero(~df.is_insider_user.to_numpy() & (st == "complete") & (r["band"] == "low"))[0]
    if len(nz):
        picks["normal"] = int(nz[len(nz) // 2])
    m = np.nonzero(y & ~xg & sel)[0]
    if len(m):
        picks["unusual_missed_by_xgboost"] = int(m[0])
    m = np.nonzero(y & ~xg & ~sel)[0]
    if len(m):
        picks["suspicious_missed_by_both"] = int(m[0])
    m = np.nonzero(st == "incomplete")[0]
    if len(m):
        picks["incomplete"] = int(m[0])
    out, max_diff = {}, 0.0
    for name, i in picks.items():
        row = df.iloc[i]
        prev = None
        idx = np.nonzero((df.user == row.user).to_numpy())[0]
        j = np.searchsorted(idx, i)
        if j > 0:
            k = idx[j - 1]
            prev = TemporalState(cfg.scoring_version, df.activity_date.iloc[k], float(r["acc"][k]))
        a, _ = eng.assess(signal_dict(row, shap_top[i]), prev)
        if a.daily_score is not None and not np.isnan(r["score"][i]):
            max_diff = max(max_diff, abs(a.daily_score - r["score"][i]))
        out[name] = {"employee": row.user, "activity_date": row.activity_date, "ground_truth_label_eval_only":
                     int(row.label), "assessment": a.to_dict()}
    # temporal example: the insider in held-out with the largest accumulated score
    ins = df.is_insider_user.to_numpy()
    if ins.any():
        k = int(np.nanargmax(np.where(ins, r["acc"], -1)))
        u = df.user.iloc[k]
        idx = np.nonzero((df.user == u).to_numpy())[0]
        lo = max(0, np.searchsorted(idx, k) - 6)
        seq = idx[lo: np.searchsorted(idx, k) + 3]
        out["temporal_accumulation"] = {"employee": u, "days": [
            {"date": df.activity_date.iloc[q], "daily_score": None if np.isnan(r["score"][q]) else round(float(r["score"][q]), 2),
             "accumulated": round(float(r["acc"][q]), 2), "band": r["band"][q], "label_eval_only": int(df.label.iloc[q])}
            for q in seq]}
    out["engine_vs_vectorised_max_abs_diff"] = max_diff
    return out


if __name__ == "__main__":
    main()
