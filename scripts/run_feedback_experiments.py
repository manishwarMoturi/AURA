"""Phase 9b Parts D/E: controlled offline feedback learning with SIMULATED feedback (isolated, offline only).

Nothing here touches Supabase or any operational table. CERT ground truth is used in two separated places only:
  (1) to SIMULATE reviewer judgements on the tuning partition (with controlled noise), and
  (2) to EVALUATE, after selection, on the user-disjoint held-out partition.
Candidate selection sees only simulated feedback that passed feedback_eligibility_v1 (never ground truth, never
held-out data). Models, thresholds and risk_v1.0 are loaded frozen and never modified.

Design (fixed in backend/services/feedback/learning.py before running):
  review set     every tuning day the frozen risk_v1.0 alerts on (prob 1) + a 3 % random audit of non-alert days
  reviewers      6 simulated reviewers; routine single review for negatives, two-person confirmation for positives,
                 disagreements resolved by a third reviewer (10 % left unresolved at the cutoff), 5 % NMI,
                 review delays 0-10 days with a feedback cutoff 7 days after the tuning window
  noise          symmetric (flip p), asymmetric (missed positive p, false alarm p/4), reviewer-correlated (2 of 6
                 reviewers flip at 3p, others 0) at p in {0, 5, 10, 20} %
  candidates     36-point bounded grid (ueba.k x ueba weight x xgboost tail start), each a new derived version
  workload       every configuration compared at the baseline's alert volume in the same cohort (label-free)
  selection      max Horvitz-Thompson estimate of reviewed-positive days; proposed only if the bootstrap guard passes
  evaluation     held-out users with ground truth: baseline (as deployed and volume-matched) vs the selected config

Usage: venv/Scripts/python.exe scripts/run_feedback_experiments.py [--seeds 11 23 37 41 59]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
sys.stdout.reconfigure(encoding="utf-8")

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import psutil  # noqa: E402
from sklearn.metrics import roc_auc_score  # noqa: E402

import evaluate_risk_scoring as ev  # noqa: E402  (frozen Phase 6 evaluation functions, reused unchanged)
from backend.services.feedback import eligibility as E  # noqa: E402
from backend.services.feedback import learning as L  # noqa: E402
from backend.services.risk_scoring.adapters import ueba_row_features  # noqa: E402
from backend.services.risk_scoring.aggregation import aggregate, assign_bands, final_bands  # noqa: E402
from backend.services.risk_scoring.configuration import ScoringConfig  # noqa: E402
from backend.services.risk_scoring.normalization import NormalizationTables  # noqa: E402

REPORTS = ROOT / "reports"
CFG_PATH = ROOT / "models" / "risk_scoring" / "scoring_config_v1.json"
NORM_PATH = ROOT / "models" / "risk_scoring" / "normalization_tables.json"
NOISE_TYPES = ("symmetric", "asymmetric", "reviewer_correlated")
NOISE_LEVELS = (0.0, 0.05, 0.10, 0.20)
N_REVIEWERS = 6
NMI_RATE = 0.05
UNRESOLVED_RATE = 0.10
proc = psutil.Process()


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


# ------------------------------------------------------------------------------------------------ scoring
def run_cfg(df: pd.DataFrame, norm: NormalizationTables, cfg: ScoringConfig) -> dict:
    """Same pipeline as evaluate_risk_scoring.run(), driven by a ScoringConfig object (frozen or derived)."""
    C, bits = ev.contributions(df, norm, cfg)
    score, cov, status, corr = aggregate(C, bits, ev.NAMES, cfg)
    db, _, _ = assign_bands(score, status, corr, cfg)
    acc = ev.accumulate(df, score, cfg.temporal)            # evidence_floor already = frozen medium band
    fb = final_bands(db, acc, status, cfg)
    rank = acc if cfg.band_basis == "accumulated" else (np.fmax(score, acc) if cfg.band_basis == "max" else score)
    rank = np.where(np.isfinite(rank), rank, -np.inf)
    return {"band_alert": np.isin(fb, ["high", "critical"]), "rank": rank, "status": status}


def top_n(rank: np.ndarray, n: int) -> np.ndarray:
    """Top-n days by rank with a stable tie-break (row order); unassessed days (-inf) are never selected."""
    order = np.argsort(-rank, kind="mergesort")
    m = np.zeros(len(rank), bool)
    sel = [i for i in order[:n] if np.isfinite(rank[i])]
    m[sel] = True
    return m


def evaluate(df, alert, rank, status, inc) -> dict:
    m = ev.metrics(df, alert, rank, status, inc)
    y = df.label.to_numpy()
    s = np.where(np.isfinite(rank), rank, -1e9)
    m["roc_auc"] = float(roc_auc_score(y, s)) if 0 < y.sum() < len(y) else None
    m["alerts"] = int(alert.sum())
    keep = ("alerts", "tp", "fp", "fn", "precision", "recall", "f1", "pr_auc", "roc_auc", "fpr_normal_users",
            "normal_alerts_per_1000", "insider_users", "insider_users_detected", "per_scenario")
    return {k: m.get(k) for k in keep}


# ------------------------------------------------------------------------------------------------ simulation
def judge(y: int, reviewer: int, noise: str, p: float, rng) -> int:
    if noise == "symmetric":
        flip = p
    elif noise == "asymmetric":
        flip = p if y == 1 else p / 4
    else:                                                     # reviewer_correlated: reviewers 0,1 noisy
        flip = min(0.9, 3 * p) if reviewer < 2 else 0.0
    return int(1 - y) if rng.random() < flip else int(y)


def simulate_feedback(tune: pd.DataFrame, base_alert: np.ndarray, noise: str, p: float, seed: int,
                      policy=L.POLICY):
    """Simulated reviews -> eligibility.Alert/Decision objects -> feedback_eligibility_v1 labels at the cutoff."""
    rng = np.random.default_rng(seed * 1000 + int(round(p * 100)) * 10 + NOISE_TYPES.index(noise))
    audit = (~base_alert) & (rng.random(len(tune)) < policy.nonalert_audit_rate)
    reviewed = np.nonzero(base_alert | audit)[0]
    last_day = pd.Timestamp(tune.activity_date.max()).date()
    cutoff = datetime.combine(last_day + timedelta(days=7), datetime.min.time(), tzinfo=timezone.utc)
    alerts, decisions, incl, reviewer_of = [], [], {}, {}
    stats = {"reviewed_days": int(len(reviewed)), "alerted_reviewed": int(base_alert.sum()),
             "audit_reviewed": int(audit.sum()), "nmi": 0, "disputed": 0, "unresolved": 0,
             "late_after_cutoff": 0, "label_flips_vs_truth": 0}
    users, dates, labels = tune.user.to_numpy(), tune.activity_date.to_numpy(), tune.label.to_numpy()
    for n, i in enumerate(reviewed):
        emp, d = str(users[i]), pd.Timestamp(dates[i]).date()
        y = int(labels[i])
        aid = f"sim-alert-{n:05d}"
        created = datetime.combine(d + timedelta(days=1), datetime.min.time(), tzinfo=timezone.utc) + timedelta(hours=9)
        alerts.append(E.Alert(aid, emp, d, created))
        incl[(emp, d)] = 1.0 if base_alert[i] else policy.nonalert_audit_rate
        t0 = created + timedelta(days=int(rng.integers(0, 11)), hours=1)
        r1 = int(rng.integers(0, N_REVIEWERS))
        reviewer_of[(emp, d)] = f"reviewer_{r1}"
        mk = dict(alert_id=aid, rationale="simulated", created_at=t0)
        if t0 >= cutoff:
            stats["late_after_cutoff"] += 1
        if rng.random() < NMI_RATE:
            stats["nmi"] += 1
            decisions.append(E.Decision(f"sim-d-{n:05d}", decision_kind="routine", state="effective",
                                        outcome="needs_more_information", reason_code="insufficient_evidence",
                                        state_changed_at=t0, effective_from=t0, effective_until=None, **mk))
            continue
        j1 = judge(y, r1, noise, p, rng)
        if j1 == 0:
            stats["label_flips_vs_truth"] += int(j1 != y)
            decisions.append(E.Decision(f"sim-d-{n:05d}", decision_kind="routine", state="effective",
                                        outcome="false_positive" if rng.random() < 0.5 else "benign_explained",
                                        reason_code="other", state_changed_at=t0, effective_from=t0,
                                        effective_until=None, **mk))
            continue
        r2 = int(rng.choice([r for r in range(N_REVIEWERS) if r != r1]))
        j2 = judge(y, r2, noise, p, rng)
        t1 = t0 + timedelta(days=1)
        if j2 == 1:
            stats["label_flips_vs_truth"] += int(y != 1)
            decisions.append(E.Decision(f"sim-d-{n:05d}", decision_kind="two_person", state="confirmed",
                                        outcome="true_positive", reason_code="corroborated_multi_source",
                                        state_changed_at=t1, effective_from=t1, effective_until=None, **mk))
            continue
        stats["disputed"] += 1
        if rng.random() < UNRESOLVED_RATE:
            stats["unresolved"] += 1
            decisions.append(E.Decision(f"sim-d-{n:05d}", decision_kind="two_person", state="disputed",
                                        outcome="true_positive", reason_code="corroborated_multi_source",
                                        state_changed_at=t1, effective_from=None, effective_until=None, **mk))
            continue
        r3 = int(rng.choice([r for r in range(N_REVIEWERS) if r not in (r1, r2)]))
        j3 = judge(y, r3, noise, p, rng)
        reviewer_of[(emp, d)] = f"reviewer_{r3}"
        stats["label_flips_vs_truth"] += int(j3 != y)
        t2 = t1 + timedelta(days=1)
        decisions.append(E.Decision(f"sim-d-{n:05d}", decision_kind="two_person", state="resolved",
                                    outcome="true_positive", reason_code="corroborated_multi_source",
                                    state_changed_at=t2, effective_from=t2, effective_until=None,
                                    resolution_id=f"sim-r-{n:05d}",
                                    final_outcome="true_positive" if j3 else "false_positive",
                                    final_reason_code="corroborated_multi_source" if j3 else "expected_job_duty",
                                    final_rationale="simulated resolution", **mk))
    labels_at = E.employee_day_labels(alerts, decisions, cutoff)
    stats["eligibility_status_counts"] = E.status_counts(labels_at)
    samples = L.build_samples(labels_at, incl, reviewer_of, policy)
    # label noise actually present in the ELIGIBLE sample (diagnostic only; never used for selection)
    truth = {(str(u), pd.Timestamp(d).date()): int(lb) for u, d, lb in zip(users[reviewed], dates[reviewed],
                                                                            labels[reviewed])}
    stats["eligible_label_error_rate"] = (round(float(np.mean([s.label != truth[s.key] for s in samples])), 4)
                                          if samples else None)
    return samples, stats, cutoff


# ------------------------------------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, nargs="+", default=[11, 23, 37, 41, 59])
    args = ap.parse_args()
    t0 = time.time()
    policy = L.POLICY

    frozen_cfg = ScoringConfig.load(CFG_PATH)
    cfg_sha_before = sha256_file(CFG_PATH)
    norm = NormalizationTables.load(NORM_PATH, expected_sha256=frozen_cfg.normalization["sha256"])

    sig, inc, _ = ev.load()
    t = time.time()
    sig["xgb_bits"], _ = ev.shap_domain_bits(sig)
    t_shap = time.time() - t
    feats = [ueba_row_features(u if isinstance(u, str) else None) for u in sig.ueba.to_numpy()]
    sig["ueba_dev"] = [f["dev"] for f in feats]
    sig["ueba_status"] = [f["status"] for f in feats]
    tune = sig[sig.partition == "tuning"].reset_index(drop=True)
    held = sig[sig.partition == "heldout"].reset_index(drop=True)
    assert not set(tune.user) & set(held.user), "partitions must be user-disjoint"
    print(f"tuning {len(tune)} days / {tune.user.nunique()} users; heldout {len(held)} / {held.user.nunique()}; "
          f"SHAP {t_shap:.0f}s")

    # ---- baseline (frozen risk_v1.0) and reproduction check against the Phase 6 report
    base_t, base_h = run_cfg(tune, norm, frozen_cfg), run_cfg(held, norm, frozen_cfg)
    n_t, n_h = int(base_t["band_alert"].sum()), int(base_h["band_alert"].sum())
    rep = json.loads((REPORTS / "risk_evaluation_results.json").read_text(encoding="utf-8"))["results"]
    ref_t, ref_h = rep["tuning"]["SELECTED_risk_v1.0@5/1000"], rep["heldout"]["SELECTED_risk_v1.0@5/1000"]
    eval_base_dep = evaluate(held, base_h["band_alert"], base_h["rank"], base_h["status"], inc)
    eval_base_dep_t = evaluate(tune, base_t["band_alert"], base_t["rank"], base_t["status"], inc)
    reproduction = {"tuning": {"tp": eval_base_dep_t["tp"], "fp": eval_base_dep_t["fp"], "phase6_tp": ref_t["tp"],
                               "phase6_fp": ref_t["fp"]},
                    "heldout": {"tp": eval_base_dep["tp"], "fp": eval_base_dep["fp"], "phase6_tp": ref_h["tp"],
                                "phase6_fp": ref_h["fp"]}}
    reproduction["matches_phase6"] = all(v["tp"] == v["phase6_tp"] and v["fp"] == v["phase6_fp"]
                                         for v in (reproduction["tuning"], reproduction["heldout"]))
    print("baseline reproduction", reproduction)

    # ---- precompute every grid configuration once (independent of feedback)
    G = L.grid(policy)
    tkeys = [(str(u), pd.Timestamp(d).date()) for u, d in zip(tune.user, tune.activity_date)]
    grid_rows = []
    for gi, params in enumerate(G):
        cfg = L.derive_candidate(frozen_cfg, params, f"cand_grid_{gi:02d}", {"purpose": "offline grid"})
        rt, rh = run_cfg(tune, norm, cfg), run_cfg(held, norm, cfg)
        at, ah = top_n(rt["rank"], n_t), top_n(rh["rank"], n_h)
        grid_rows.append({"gi": gi, "params": params, "cfg": cfg, "tune_alert_keys": {tkeys[i] for i in
                                                                                       np.nonzero(at)[0]},
                          "tune_alert": at, "tune_rank": rt["rank"], "tune_status": rt["status"],
                          "held_alert": ah, "held_rank": rh["rank"], "held_status": rh["status"]})
    base_params = L.params_of(frozen_cfg.to_json())
    base_gi = next(g["gi"] for g in grid_rows if g["params"] == base_params)
    B = grid_rows[base_gi]                                    # baseline, volume-matched ranking
    eval_base_vm = evaluate(held, B["held_alert"], B["held_rank"], B["held_status"], inc)
    print(f"grid {len(G)} configs precomputed; t={time.time() - t0:.0f}s RSS {proc.memory_info().rss / 2**20:.0f}MB")

    # reference only (NOT a selection path): tuning ground-truth ceiling of the grid at equal volume
    yt = tune.label.to_numpy()
    oracle = max(grid_rows, key=lambda g: (int((g["tune_alert"] & (yt == 1)).sum()), -abs(g["gi"] - base_gi)))
    held_cache: dict[int, dict] = {}

    def held_eval(gi):
        if gi not in held_cache:
            g = grid_rows[gi]
            held_cache[gi] = evaluate(held, g["held_alert"], g["held_rank"], g["held_status"], inc)
        return held_cache[gi]

    # ---- operational feedback path: zero real decisions exist -> must return insufficient_feedback
    operational = L.sufficiency(L.build_samples([], {}, {}, policy), policy)

    rows, runs = [], []
    for noise in NOISE_TYPES:
        for p in NOISE_LEVELS:
            for seed in args.seeds:
                samples, stats, cutoff = simulate_feedback(tune, base_t["band_alert"], noise, p, seed, policy)
                suff = L.sufficiency(samples, policy)
                rec = {"noise_type": noise, "noise_level": p, "seed": seed, **{f"elig_{k}": v for k, v in
                                                                                 suff.items() if k != "reasons"},
                       "sufficiency": suff["status"], "eligible_label_error_rate": stats["eligible_label_error_rate"],
                       "reviewed_days": stats["reviewed_days"], "audit_reviewed": stats["audit_reviewed"],
                       "nmi": stats["nmi"], "disputed": stats["disputed"], "unresolved": stats["unresolved"],
                       "late_after_cutoff": stats["late_after_cutoff"]}
                if suff["status"] != "sufficient":
                    rec.update({"decision": "insufficient_feedback"})
                    rows.append(rec)
                    runs.append({**rec, "stats": stats, "reasons": suff["reasons"]})
                    continue
                est = [(L.estimated_positives(g["tune_alert_keys"], samples), g["gi"]) for g in grid_rows]
                # max estimate; ties -> the configuration closest to the parent (fewest changes), then grid order
                best_est = max(e for e, _ in est)
                ties = [gi for e, gi in est if abs(e - best_est) < 1e-9]
                sel = min(ties, key=lambda gi: (len(L.changes_from(frozen_cfg, grid_rows[gi]["params"])), gi))
                S = grid_rows[sel]
                cmp = L.compare_to_baseline(S["tune_alert_keys"], B["tune_alert_keys"], samples, policy, seed)
                proposed = sel != base_gi and L.guard_passes(cmp, policy)
                he = held_eval(sel)
                eff = he if proposed else eval_base_vm            # what would be in force after the guard
                rec.update({"decision": "candidate_proposed" if proposed else "baseline_retained",
                            "selected_ueba_k": S["params"]["ueba.k"],
                            "selected_ueba_weight": S["params"]["sources.ueba.weight"],
                            "selected_xgb_tail": S["params"]["normalization.tail_start.xgboost"],
                            "selected_is_baseline": sel == base_gi,
                            "est_pos_selected": round(best_est, 3), "est_pos_baseline": cmp["baseline"],
                            "est_gain": cmp["gain"], "est_gain_lower": cmp["lower"]})
                for tag, m in (("sel", he), ("eff", eff)):
                    for k in ("precision", "recall", "f1", "pr_auc", "roc_auc", "fpr_normal_users",
                              "normal_alerts_per_1000", "insider_users_detected", "alerts", "tp", "fp"):
                        rec[f"heldout_{tag}_{k}"] = m[k]
                rows.append(rec)
                runs.append({**rec, "stats": stats, "selected_gi": sel})
            print(f"{noise:20s} p={p:.2f}: " + ", ".join(f"{r['decision']}" for r in rows[-len(args.seeds):]))

    df = pd.DataFrame(rows)
    df.to_csv(REPORTS / "feedback_noise_experiment.csv", index=False)

    # ---- summaries per (noise type, level): variability across seeds, parameter stability
    summary = []
    for (noise, p), g in df.groupby(["noise_type", "noise_level"], sort=False):
        ok = g[g.decision != "insufficient_feedback"]
        entry = {"noise_type": noise, "noise_level": p, "runs": int(len(g)),
                 "decisions": g.decision.value_counts().to_dict(),
                 "eligible_mean": float(g.elig_eligible.mean()), "positive_mean": float(g.elig_positive.mean()),
                 "negative_mean": float(g.elig_negative.mean()),
                 "eligible_label_error_rate_mean": float(g.eligible_label_error_rate.mean()),
                 "selected_parameter_sets": ok.apply(lambda r: f"k={r.selected_ueba_k},w={r.selected_ueba_weight},"
                                                               f"tail={r.selected_xgb_tail}", axis=1)
                                              .value_counts().to_dict() if len(ok) else {}}
        for tag in ("sel", "eff"):
            for k in ("f1", "precision", "recall", "pr_auc", "roc_auc", "normal_alerts_per_1000",
                      "insider_users_detected"):
                col = f"heldout_{tag}_{k}"
                if col in ok and len(ok):
                    v = ok[col].astype(float)
                    entry[f"{col}"] = {"mean": round(float(v.mean()), 4), "std": round(float(v.std(ddof=0)), 4),
                                       "min": round(float(v.min()), 4), "max": round(float(v.max()), 4)}
        summary.append(entry)

    # ---- candidate artefacts (research only; never inserted or published)
    cand_out = {}
    for r in runs:
        gi = r.get("selected_gi")
        if gi is None or gi == base_gi or gi in cand_out:
            continue
        g = grid_rows[gi]
        cfg = L.derive_candidate(frozen_cfg, g["params"], f"cand_sim_{gi:02d}",
                                 {"script": "scripts/run_feedback_experiments.py",
                                  "script_sha256": sha256_file(Path(__file__)), "feedback_source": "simulated_offline",
                                  "partition_version": "risk_eval_v1:tuning", "selection": "feedback-only HT estimate"})
        n_prop = sum(1 for x in runs if x.get("selected_gi") == gi and x["decision"] == "candidate_proposed")
        n_sel = sum(1 for x in runs if x.get("selected_gi") == gi)
        cand_out[gi] = {"candidate_version": cfg.scoring_version, "parent_version": frozen_cfg.scoring_version,
                        "config_sha256": L.candidate_sha256(cfg), "changes": L.changes_from(frozen_cfg, g["params"]),
                        "feedback_source": "simulated_offline", "times_selected": n_sel,
                        "times_passing_guard": n_prop, "heldout_ground_truth": held_eval(gi),
                        "recommendation": "research_only",
                        "why": "selected from SIMULATED feedback; simulated candidates are never eligible for "
                               "operational review (migration 009 rejects approval of feedback_source="
                               "simulated_offline)"}

    out = {
        "generated": datetime.now(timezone.utc).isoformat(), "script": "scripts/run_feedback_experiments.py",
        "script_sha256": sha256_file(Path(__file__)), "seeds": args.seeds,
        "learning_policy": policy.to_json(), "eligibility_policy": E.POLICY_VERSION,
        "frozen_baseline": {"scoring_version": frozen_cfg.scoring_version,
                            "config_file_sha256": cfg_sha_before,
                            "config_content_sha256": frozen_cfg.content_sha256(),
                            "canonical_009_sha256": L.candidate_sha256(frozen_cfg),
                            "normalization_sha256": frozen_cfg.normalization["sha256"],
                            "unchanged_after_run": sha256_file(CFG_PATH) == cfg_sha_before},
        "data": {"signals_sha256": sha256_file(ev.DATA / "signals.parquet"),
                 "manifest": json.loads((ev.DATA / "manifest.json").read_text(encoding="utf-8")).get("version"),
                 "tuning": {"days": len(tune), "users": int(tune.user.nunique()),
                            "insider_users": int(tune.is_insider_user.groupby(tune.user).first().sum()),
                            "suspicious_days": int(tune.label.sum())},
                 "heldout": {"days": len(held), "users": int(held.user.nunique()),
                             "insider_users": int(held.is_insider_user.groupby(held.user).first().sum()),
                             "suspicious_days": int(held.label.sum())},
                 "user_disjoint": True, "in_sample_partition_used": False},
        "workload": {"tuning_alert_volume": n_t, "heldout_alert_volume": n_h,
                     "rule": "baseline risk_v1.0 alert count in the cohort (label-free); candidates take their top-N "
                             "days by their own ranking score"},
        "baseline_reproduction": reproduction,
        "heldout_baseline": {"risk_v1.0_as_deployed_bands": eval_base_dep, "risk_v1.0_volume_matched_ranking":
                             eval_base_vm},
        "reference_tuning_ground_truth_ceiling": {
            "note": "NOT a selection path: the grid point with most true suspicious days among tuning alerts at equal "
                    "volume, computed with ground truth to show what perfect feedback could reach",
            "params": oracle["params"], "is_baseline": oracle["gi"] == base_gi,
            "tuning_tp": int((oracle["tune_alert"] & (yt == 1)).sum()),
            "baseline_tuning_tp": int((B["tune_alert"] & (yt == 1)).sum()),
            "heldout_ground_truth": held_eval(oracle["gi"])},
        "operational_feedback": {"source": "no operational analyst decisions exist (migration 009 not deployed; live "
                                           "analyst_feedback rows = 0)", "result": operational},
        "summary": summary, "candidates": list(cand_out.values()),
        "runtime": {"elapsed_sec": round(time.time() - t0, 1), "shap_sec": round(t_shap, 1),
                    "peak_rss_mb": round(proc.memory_info().peak_wset / 2**20 if hasattr(proc.memory_info(),
                                                                                           "peak_wset") else
                                         proc.memory_info().rss / 2**20, 1)},
        "limitations": [
            "Feedback is SIMULATED from CERT ground truth with a parametric noise model; it does not represent real "
            "analyst behaviour, reviewer expertise, fatigue, or case-dependent difficulty.",
            "Ground truth shares provenance with the XGBoost training data (CERT r4.2); held-out users are disjoint "
            "from tuning users but not an independent external dataset.",
            "Tuning has 10 insider users and held-out 11: user-level detection differences of one user are within "
            "noise; per-scenario counts are very small.",
            "Candidates are compared by volume-matched ranking; band semantics (corroboration cap, accumulated bands) "
            "of a candidate would need re-fitting in a separately approved release.",
            "Only a 36-point bounded grid over three parameters was searched; models, thresholds, aggregation method, "
            "temporal parameters and normalization tables were frozen.",
            "Nothing was written to Supabase or any operational table; no candidate was inserted, approved or "
            "activated."],
    }
    (REPORTS / "candidate_evaluation_results.json").write_text(json.dumps(out, indent=1, default=ev._json),
                                                               encoding="utf-8")
    print(f"done in {time.time() - t0:.0f}s; frozen config unchanged: {out['frozen_baseline']['unchanged_after_run']}")


if __name__ == "__main__":
    main()
