"""
Integration tests for the adaptive risk scoring engine on REAL CERT r4.2
records (Task 10).

  cert_integration   frozen v1 artifacts + expanded offline signals
                     (signals.parquet), and the 16-employee local database
                     snapshot driven through the existing
                     BehavioralAnalysisService -> RiskAssessmentService.
  supabase_live      runs only when migration 004 is deployed; otherwise
                     BLOCKED (never reported as passed).

Ground-truth labels are read only to choose examples, never passed to the engine.
"""

from __future__ import annotations

import copy
import json

import numpy as np
import pandas as pd

from risk_test_common import ROOT, Recorder, check, expect_raises  # noqa: E402

import torch  # noqa: F401,E402  (OpenMP order: torch before xgboost)

from backend.core.config import SOURCE_DATASET_R42  # noqa: E402
from backend.database.repositories import ConstraintViolation, LocalRepository, risk_assessment_row  # noqa: E402
from backend.services.risk_scoring.engine import RiskScoringEngine  # noqa: E402
from backend.services.risk_scoring.persistence import RiskAssessmentService  # noqa: E402
from backend.services.risk_scoring.temporal import TemporalState, accumulate_series  # noqa: E402

R = Recorder("risk_integration")
CERT, LIVE = "cert_integration", "supabase_live"
DATA = ROOT / "data" / "processed" / "risk_eval"
SNAPSHOT = ROOT / "data" / "processed" / "local_db" / "aura_local_db.json"
eng = RiskScoringEngine()                         # frozen artifacts (sha256 verified on load)
cfg = eng.config

sig = pd.read_parquet(DATA / "signals.parquet")
emp = pd.read_parquet(DATA / "employees.parquet")[["source_user_id", "partition"]]
gt = pd.read_parquet(DATA / "ground_truth_eval_only.parquet")
sig = sig.merge(emp.rename(columns={"source_user_id": "user"}), on="user").sort_values(["user", "activity_date"])
pos = set(zip(gt.user, gt.date))
sig["label_eval_only"] = [int((u, d) in pos) for u, d in zip(sig.user, sig.activity_date)]
held = sig[sig.partition == "heldout"].reset_index(drop=True)
_shap_cache = {}


def shap_top(row):
    key = (row.user, row.activity_date)
    if key not in _shap_cache:
        from inference import TabularInferenceEngine
        if "eng" not in _shap_cache:
            _shap_cache["eng"] = TabularInferenceEngine()
        ie = _shap_cache["eng"]
        x = np.array([[row[c] for c in ie.feature_columns]], dtype=np.float64)
        s = ie._xgb_explainer.shap_values(x)
        s = s[1] if isinstance(s, list) else s
        s = s[:, :, 1] if s.ndim == 3 else s
        top = np.argsort(-np.abs(s[0]))[:5]
        _shap_cache[key] = [{"feature": ie.feature_columns[j], "value": float(x[0, j]),
                             "shap_value": round(float(s[0, j]), 5)} for j in top]
    return _shap_cache[key]


def bundle(row):
    return {"employee_id": row.user, "activity_date": row.activity_date, "xgboost_score": float(row.xgboost_score),
            "xgboost_classification": row.xgboost_classification, "xgboost_threshold": float(row.xgboost_threshold),
            "shap_top": shap_top(row), "isolation_forest_score": float(row.isolation_forest_score),
            "ueba": row.ueba if isinstance(row.ueba, str) else None,
            "email_evidence": json.loads(row.email_evidence), "file_evidence": json.loads(row.file_evidence),
            "semantic_reviewed": [], "versions": {}}


EXAMPLES = {}


# --------------------------------------------------------------------------
@R.test("frozen v1 artifacts load with sha256 verification; XGBoost threshold unchanged (0.9271)", CERT)
def _():
    check(cfg.scoring_version == "risk_v1.0" and cfg.normalization["sha256"])
    check(cfg.sources["isolation_forest"]["weight"] == 0.0, "Isolation Forest default weight must be 0")
    thr = sig.xgboost_threshold.unique()
    check(len(thr) == 1 and abs(thr[0] - 0.927122175693512) < 1e-12, thr)
    return f"method={cfg.aggregation_method} basis={cfg.band_basis} half_life={cfg.temporal['half_life_days']}"


@R.test("real held-out normal-user day -> complete assessment, low band", CERT)
def _():
    cand = held[(held.label_eval_only == 0) & held.ueba.notna() & (held.xgboost_score < 0.01)]
    for _, row in cand.sample(30, random_state=1).iterrows():
        a, _ = eng.assess(bundle(row))
        if a.status == "complete":
            check(a.band == "low", (a.daily_score, a.band))
            EXAMPLES["normal"] = a.to_dict() | {"employee": row.user}
            return f"{row.user} {row.activity_date} daily={a.daily_score:.2f}"
    raise AssertionError("no complete normal day found")


@R.test("real suspicious day that XGBoost missed: engine raises it (UEBA evidence)", CERT)
def _():
    cand = held[(held.label_eval_only == 1) & (held.xgboost_classification == "normal")]
    best = None
    for _, row in cand.iterrows():
        a, _ = eng.assess(bundle(row))
        if best is None or (a.daily_score or 0) > (best[1].daily_score or 0):
            best = (row, a)
    row, a = best
    ue = next(c for c in a.contributions if c["source"] == "ueba")
    check(a.daily_score >= cfg.bands["medium"] and ue["status"] == "ok" and ue["contribution"] > 0,
          (a.daily_score, a.band, ue["contribution"]))
    EXAMPLES["missed_by_xgboost"] = a.to_dict() | {"employee": row.user}
    return f"{row.user} {row.activity_date} xgb={row.xgboost_score:.3f} daily={a.daily_score:.1f} band={a.band}"


@R.test("real cold-start day -> incomplete, explicit warning, never presented as low", CERT)
def _():
    cand = held[held.ueba.notna()]
    cold = [r for _, r in cand.iterrows() if json.loads(r.ueba)["summary"]["n_scored"] == 0][:5]
    check(cold, "no cold-start rows")
    for row in cold:
        a, _ = eng.assess(bundle(row))
        check(a.status == "incomplete" and a.band != "low" and a.coverage < 1, (a.status, a.band))
        check(any("Incomplete" in w for w in a.warnings))
    EXAMPLES["incomplete"] = a.to_dict() | {"employee": row.user}
    return f"{len(cold)} cold-start days: status incomplete, band {a.band}"


@R.test("per-assessment engine reproduces the vectorised offline evaluation (300 held-out days)", CERT)
def _():
    from evaluate_risk_scoring import contributions as vec_contrib
    from backend.services.risk_scoring.adapters import ueba_row_features
    from backend.services.risk_scoring.aggregation import aggregate
    s = held.sample(300, random_state=7).copy()
    feats = [ueba_row_features(u if isinstance(u, str) else None) for u in s.ueba]
    s["ueba_dev"], s["ueba_status"] = [f["dev"] for f in feats], [f["status"] for f in feats]
    from backend.services.risk_scoring.adapters import xgb_driving_domains
    s["xgb_bits"] = [xgb_driving_domains(shap_top(r)) for _, r in s.iterrows()]
    C, bits = vec_contrib(s, eng.norm, cfg)
    vs, *_ = aggregate(C, bits, list(cfg.sources), cfg)
    es = np.array([np.nan if (d := eng.assess(bundle(r))[0].daily_score) is None else d for _, r in s.iterrows()])
    diff = np.nanmax(np.abs(es - vs))
    check(np.array_equal(np.isnan(es), np.isnan(vs)) and diff < 1e-3, diff)
    return f"max |engine - vectorised| = {diff:.2e}"


@R.test("temporal accumulation on a real insider: step-by-step chain == evaluation series; decays over gaps", CERT)
def _():
    u = held[held.label_eval_only == 1].user.value_counts().index[0]
    rows = held[held.user == u]
    prev, acc, daily, dates = None, [], [], []
    for _, r in rows.iterrows():
        a, prev = eng.assess(bundle(r), prev)
        acc.append(a.accumulated_score)
        daily.append(np.nan if a.daily_score is None else a.daily_score)
        dates.append(r.activity_date)
    ser = accumulate_series(dates, np.array(daily), cfg.temporal)
    check(np.max(np.abs(np.array(acc) - ser)) < 1e-3 and max(acc) <= 100 and min(acc) >= 0)
    k = int(np.argmax(acc))
    EXAMPLES["temporal"] = {"employee": u, "days": [{"date": dates[i], "daily": None if np.isnan(daily[i]) else
                                                     round(daily[i], 2), "accumulated": round(acc[i], 2)}
                                                    for i in range(max(0, k - 5), min(len(acc), k + 4))]}
    return f"{u}: {len(acc)} days, peak accumulated {max(acc):.1f}"


@R.test("future-data leakage: a later temporal state is refused", CERT)
def _():
    row = held.iloc[100]
    later = TemporalState(cfg.scoring_version, "2011-12-31", 50.0)
    expect_raises(ValueError, lambda: eng.assess(bundle(row), later), "leak")


@R.test("failed / missing required source on a real day -> incomplete or not_assessed, never zero", CERT)
def _():
    row = held.iloc[200]
    b = bundle(row)
    b["xgboost_score"], b["xgboost_not_scored_reason"] = None, "required features missing (stream not ingested)"
    a, _ = eng.assess(b)
    x = next(c for c in a.contributions if c["source"] == "xgboost")
    check(x["status"] == "not_available" and x["contribution"] is None and a.status in ("incomplete", "not_assessed"))
    b2 = bundle(row)
    b2["ueba"] = "{broken"
    a2, _ = eng.assess(b2)
    u = next(c for c in a2.contributions if c["source"] == "ueba")
    check(u["status"] == "failed" and a2.status != "complete")
    return f"xgb missing -> {a.status}; ueba failed -> {a2.status}"


# --------------------------------------------------------------------------
# Local database snapshot (real CERT employees) via the existing analysis service
# --------------------------------------------------------------------------
repo = LocalRepository.load_snapshot(SNAPSHOT)
from backend.services.behavioral_analysis import BehavioralAnalysisService  # noqa: E402
svc = BehavioralAnalysisService(repo)
ras = RiskAssessmentService(repo, eng)
e_bdv = repo.get_employee(SOURCE_DATASET_R42, "BDV0168")
DATES = sorted(r["activity_date"] for r in repo.tables["daily_activity_features"].values()
               if r["employee_id"] == e_bdv["id"] and "2010-07-15" <= r["activity_date"] <= "2010-08-06")
STORE = {}


@R.test("analysis -> assessment -> persisted, in date order (real employee BDV0168, 2010-07-15..08-06)", CERT)
def _():
    before = repo.table_counts()
    outs = []
    for d in DATES:
        an = svc.analyze(e_bdv["id"], d, persist=True, create_alert=True,
                         alert_created_at=None)
        outs.append(ras.assess_and_store(an))
    STORE["outs"] = outs
    after = repo.table_counts()
    check(after["risk_assessments"] - before["risk_assessments"] == len(DATES) and after["risk_scoring_config"] == 1)
    bands = [o["assessment"]["band"] for o in outs]
    return f"{len(DATES)} assessments; bands {pd.Series(bands).value_counts(dropna=False).to_dict()}"


@R.test("idempotent re-run: no new assessments, alerts or detections; stored rows unchanged", CERT)
def _():
    before = repo.table_counts()
    snap = {k: copy.deepcopy(v) for k, v in repo.tables["risk_assessments"].items()}
    for d in DATES:
        an = svc.analyze(e_bdv["id"], d, persist=True, create_alert=True)
        o = ras.assess_and_store(an)
        check(o["stored"]["created"] is False)
    after = repo.table_counts()
    for t in ("risk_assessments", "alerts", "detection_results", "risk_scoring_config"):
        check(after[t] == before[t], (t, before[t], after[t]))
    check(snap == repo.tables["risk_assessments"], "existing assessments were modified")


@R.test("temporal state is read only from earlier stored assessments of the same scoring version", CERT)
def _():
    mid = DATES[len(DATES) // 2]
    st = ras.previous_state(e_bdv["id"], mid)
    check(st is not None and st.last_date < mid and st.scoring_version == cfg.scoring_version, st)
    check(ras.previous_state(e_bdv["id"], DATES[0]) is None)


@R.test("review alert for an engine-flagged day XGBoost missed; risk_score copied from the stored assessment", CERT)
def _():
    alerts = repo.get_alerts(employee_id=e_bdv["id"])
    eng_alerts = [a for a in alerts if a.get("alert_source") == "risk_engine"]
    xgb_alerts = [a for a in alerts if a.get("alert_source") == "xgboost_threshold"]
    for a in alerts:
        if a.get("risk_score") is not None:
            ra = next(r for r in repo.tables["risk_assessments"].values() if r["id"] == a["risk_assessment_id"])
            check(abs(a["risk_score"] - round(ra["daily_score"], 2)) < 1e-9 and ra["employee_id"] == a["employee_id"])
    check(len({a["detection_id"] for a in alerts}) == len(alerts), "duplicate alerts for a detection")
    return f"{len(eng_alerts)} risk_engine review alert(s), {len(xgb_alerts)} XGBoost alert(s) for BDV0168"


@R.test("existing analyst review status is preserved and the score is not replaced by a new scoring version", CERT)
def _():
    alerts = [a for a in repo.get_alerts(employee_id=e_bdv["id"]) if a.get("risk_score") is not None]
    check(alerts, "no scored alert to test")
    a = alerts[0]
    repo.update_alert_status(a["id"], "under_review")
    # re-run: status and score unchanged
    det = next(d for d in repo.tables["detection_results"].values() if d["id"] == a["detection_id"])
    ras.assess_and_store(svc.analyze(e_bdv["id"], det["activity_date"], persist=True, create_alert=True))
    a2 = next(x for x in repo.get_alerts(employee_id=e_bdv["id"]) if x["id"] == a["id"])
    check(a2["status"] == "under_review" and a2["risk_score"] == a["risk_score"])
    # new scoring version: stored alongside, alert keeps v1 score
    cfg2 = cfg.derive("risk_v1.1_test", bands={**cfg.bands})
    ras2 = RiskAssessmentService(repo, RiskScoringEngine(cfg2, eng.norm))
    o = ras2.assess_and_store(svc.analyze(e_bdv["id"], det["activity_date"], persist=True))
    a3 = next(x for x in repo.get_alerts(employee_id=e_bdv["id"]) if x["id"] == a["id"])
    check(o["stored"]["created"] and a3["risk_scoring_version"] == cfg.scoring_version
          and a3["risk_score"] == a["risk_score"] and a3["status"] == "under_review", (o, a3))
    check(o["alert"]["attached"] is False and "not replaced" in o["alert"]["reason"])
    n = sum(r["activity_date"] == det["activity_date"] and r["employee_id"] == e_bdv["id"]
            for r in repo.tables["risk_assessments"].values())
    check(n == 2, n)
    return f"alert {a['id'][:8]} kept status under_review and {cfg.scoring_version} score {a['risk_score']}"


@R.test("assessments must match their detection's employee/date/version (consistency enforced)", CERT)
def _():
    other = repo.get_employee(SOURCE_DATASET_R42, "JCR0921")
    det = next(d for d in repo.tables["detection_results"].values() if d["employee_id"] == e_bdv["id"])
    a, _ = eng.assess(bundle(held.iloc[0]))
    row = risk_assessment_row(a, employee_id=other["id"], detection_id=det["id"],
                              feature_extraction_version=det["feature_extraction_version"],
                              model_version=det["model_version"], baseline_version="b")
    row["activity_date"] = det["activity_date"]
    expect_raises(ConstraintViolation, lambda: repo.insert_risk_assessment(row), "ra_detection_consistent")
    bad = dict(row, employee_id=e_bdv["id"], assessment_status="incomplete", risk_band="low")
    expect_raises(ConstraintViolation, lambda: repo.insert_risk_assessment(bad), "ra_incomplete_not_low")


@R.test("configurations are immutable versioned records (same version, different content rejected)", CERT)
def _():
    d = cfg.to_json()
    d["bands"] = {"medium": 1.0, "high": 2.0, "critical": 3.0}
    expect_raises(ConstraintViolation, lambda: repo.publish_risk_config(d, "0" * 64), "immutable")
    again = repo.publish_risk_config(cfg.to_json(), cfg.content_sha256())
    check(again["created"] is False)


@R.test("risk operations are audited (config publish, assessment inserts, risk_score_set)", CERT)
def _():
    logs = repo.get_audit_logs(limit=100000)
    kinds = {(l["action"], l["resource_type"]) for l in logs}
    for k in (("insert", "risk_scoring_config"), ("insert", "risk_assessments"), ("risk_score_set", "alerts")):
        check(k in kinds, k)
    return f"{sum(l['resource_type'].startswith('risk') for l in logs)} risk audit entries"


# --------------------------------------------------------------------------
def live():
    try:
        from backend.database.repositories import SupabaseRepository
        srepo = SupabaseRepository(actor="aura-risk-selftest")
        counts = srepo.table_counts()
    except Exception as exc:  # noqa: BLE001
        R.blocked("live risk tables available", f"Supabase unavailable: {type(exc).__name__}", LIVE)
        return
    if counts.get("risk_assessments") is None or counts.get("risk_scoring_config") is None:
        for name in ("migration 004 schema (11 tables, RLS, constraints) verified live",
                     "publish frozen risk_v1.0 configuration live (immutable)",
                     "live assessment insert-if-absent + idempotent re-run",
                     "live alert risk_score attachment from a persisted assessment",
                     "live analyst review status preserved"):
            R.blocked(name, "migration 004 is not deployed on Supabase yet (risk tables absent); run "
                            "backend/database/migrations/004_risk_scoring.sql in the SQL Editor", LIVE)
        return
    rep = srepo.client.rpc("aura_risk_schema_report", {}).execute().data
    from backend.database.client import PermissionDenied
    from backend.core.config import FEATURE_EXTRACTION_VERSION as FX, MODEL_VERSION as MV

    def rejected(fn, *needles):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            msg = f"{type(exc).__name__}: {exc}"
            check(any(n.lower() in msg.lower() for n in needles), msg[:300])
            return msg[:160]
        raise AssertionError("write was accepted but must be rejected")

    @R.test("migration 004 schema (11 tables, RLS, constraints) verified live", LIVE)
    def _():
        check(rep["tables"] == {"risk_assessments": True, "risk_scoring_config": True}, rep["tables"])
        for c in ("ra_detection_consistent", "ra_unique", "ra_incomplete_not_low", "ra_not_assessed_has_no_score",
                  "alerts_risk_assessment_same_employee", "alerts_risk_score_needs_assessment", "alerts_source_known",
                  "rsc_bands_ordered"):
            check(c in rep["constraints"], c)
        for t in ("trg_rsc_immutable", "trg_rsc_no_truncate", "trg_rsc_creator", "trg_audit_rsc", "trg_audit_ra_ins",
                  "trg_alerts_risk_check", "trg_audit_alerts_risk"):
            check(t in rep["triggers"], t)
        check(rep["anon_grants"] == 0 and not any("DELETE" in x for x in rep["service_role_privileges"]))
        check({"risk_assessment_id", "risk_scoring_version"} <= set(rep["alerts_columns"]))
        st = {r["table_name"] for r in srepo.client.rpc("aura_storage_usage", {}).execute().data}
        # The 11 tables present after migration 004 must all be reported. Later migrations (005: 3 agent tables,
        # 006: 3 investigation tables) legitimately extend aura_storage_usage, so "exactly 11" was a stale pin.
        phase6 = {"employees", "daily_activity_features", "behavioral_baselines", "behavioral_memory",
                  "detection_results", "alerts", "analyst_feedback", "audit_logs", "aura_user_access",
                  "risk_scoring_config", "risk_assessments"}
        check(phase6 <= st, sorted(phase6 - st))
        return (f"{len(rep['constraints'])} constraints, {len(rep['triggers'])} triggers; all 11 post-004 tables in "
                f"the storage report ({len(st)} AURA tables in total after later migrations)")

    @R.test("publish frozen risk_v1.0 configuration live (immutable)", LIVE)
    def _():
        c = srepo.get_risk_config(cfg.scoring_version)
        check(c is not None, "risk_v1.0 not published (run seed_risk_assessments.py --backend supabase)")
        check(c["config_sha256"] == cfg.content_sha256() and c["provenance"] == cfg.provenance)
        check(not c["source_weights"]["semantic_reviewed"].get("activated", False))
        m = rejected(lambda: srepo.client.table("risk_scoring_config").update({"band_basis": "daily"})
                     .eq("scoring_version", cfg.scoring_version).execute(), "immutable", "42501", "permission")
        again = srepo.publish_risk_config(cfg.to_json(), cfg.content_sha256())
        check(again["created"] is False)
        return f"sha {c['config_sha256'][:12]}, created_by {c['created_by']}; update rejected: {m[:80]}"

    emps = srepo.list_employees(SOURCE_DATASET_R42)
    all_ra, all_det = [], []
    for e in emps:
        all_ra += srepo.get_risk_assessments(e["id"], scoring_version=cfg.scoring_version)
        all_det += srepo.get_detections(e["id"], FX, MV)

    @R.test("live assessment insert-if-absent + idempotent re-run", LIVE)
    def _():
        check(len(all_ra) == len(all_det) == 671, (len(all_ra), len(all_det)))
        check({r["detection_id"] for r in all_ra} == {d["id"] for d in all_det}, "assessments not linked 1:1")
        bad = [r for r in all_ra if (r["assessment_status"] == "incomplete" and r["risk_band"] == "low")
               or (r["assessment_status"] == "not_assessed" and (r["risk_band"] or r["daily_score"] is not None))]
        check(not bad, len(bad))
        r0 = all_ra[len(all_ra) // 2]
        dup = {k: r0[k] for k in ("employee_id", "activity_date", "detection_id", "feature_extraction_version",
                                  "model_version", "baseline_version", "scoring_version", "daily_score",
                                  "accumulated_score", "risk_band", "assessment_status", "coverage", "contributions")}
        out = srepo.insert_risk_assessment(dup)
        check(out["created"] is False and out["id"] == r0["id"])
        rejected(lambda: srepo.client.table("risk_assessments").delete().eq("id", r0["id"]).execute(),
                 "permission", "42501")
        return f"{len(all_ra)} assessments 1:1 with detections; duplicate ignored; DELETE refused"

    @R.test("live alert risk_score attachment from a persisted assessment", LIVE)
    def _():
        alerts = []
        for e in emps:
            alerts += srepo.get_alerts(employee_id=e["id"])
        by_id = {r["id"]: r for r in all_ra}
        scored = [a for a in alerts if a.get("risk_score") is not None]
        for a in scored:
            ra = by_id[a["risk_assessment_id"]]
            check(abs(float(a["risk_score"]) - round(float(ra["daily_score"]), 2)) < 1e-9
                  and ra["employee_id"] == a["employee_id"] and a["risk_scoring_version"] == cfg.scoring_version)
        xgb = [a for a in alerts if a["alert_source"] == "xgboost_threshold"]
        eng_a = [a for a in alerts if a["alert_source"] == "risk_engine"]
        det_cls = {d["id"]: d["classification"] for d in all_det}
        check(len(xgb) == 21, len(xgb))
        check(all(det_cls[a["detection_id"]] != "suspicious" and by_id[a["risk_assessment_id"]]["risk_band"]
                  in ("high", "critical") for a in eng_a))
        a0 = scored[0]
        rejected(lambda: srepo.client.table("alerts").update({"risk_score": 1.23}).eq("id", a0["id"]).execute(),
                 "must equal", "not replaced", "23514", "42501")
        return f"{len(scored)} scored alerts ({len(xgb)} XGBoost, {len(eng_a)} risk_engine); wrong score refused"

    @R.test("live analyst review status preserved", LIVE)
    def _():
        seed = json.loads((ROOT / "reports" / "risk_seed_supabase.json").read_text(encoding="utf-8"))
        check(seed["pre_existing_alert_status_changed"] == [] and seed["xgboost_alerts_after"] == 21)
        check(seed["runs"][-1]["summary"]["created"] == 0 and seed["runs"][-1]["summary"]["review_alerts_created"] == 0)
        alerts = []
        for e in emps:
            alerts += srepo.get_alerts(employee_id=e["id"])
        a0 = next(a for a in alerts if a.get("risk_assessment_id"))
        other = next(r for r in all_ra if r["employee_id"] == a0["employee_id"] and r["id"] != a0["risk_assessment_id"]
                     and r["daily_score"] is not None)
        m = rejected(lambda: srepo.client.table("alerts").update(
            {"risk_assessment_id": other["id"], "risk_score": round(float(other["daily_score"]), 2)})
            .eq("id", a0["id"]).execute(), "not replaced", "42501")
        return f"statuses unchanged over 2 runs; re-linking an alert to another assessment refused ({m[:60]})"


live()
R.save({"examples": EXAMPLES})
