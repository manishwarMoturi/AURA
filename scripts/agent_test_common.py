"""Shared helpers for the Phase 7a test scripts: result recording (reports/agent_test_results.json),
synthetic fixtures, a socket-level network guard and real CERT fixtures (local snapshot, in memory)."""

from __future__ import annotations

import json
import socket
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")

RESULTS = ROOT / "reports" / "agent_test_results.json"
CATEGORIES = ("synthetic_unit", "cert_integration", "sql_local", "supabase_live", "external_api")


class Recorder:
    def __init__(self, suite: str):
        self.suite, self.rows, self.t0 = suite, [], time.time()

    def test(self, name: str, category: str = "synthetic_unit"):
        assert category in CATEGORIES

        def deco(fn):
            t = time.time()
            try:
                detail = fn()
                ok, status = True, "PASS"
            except Exception as exc:  # noqa: BLE001
                ok, status, detail = False, "FAIL", f"{type(exc).__name__}: {exc}\n{traceback.format_exc()[-700:]}"
            self.rows.append({"test": name, "category": category, "status": status,
                              "detail": None if detail is None else str(detail)[:500],
                              "ms": round(1000 * (time.time() - t), 1)})
            print(f"  [{status}] ({category}) {name}" + ("" if ok else f" -- {str(detail)[:400]}"))
            return fn
        return deco

    def blocked(self, name, reason, category="supabase_live"):
        self.rows.append({"test": name, "category": category, "status": "BLOCKED", "detail": reason, "ms": 0})
        print(f"  [BLOCKED] ({category}) {name} -- {reason}")

    def save(self, extra: dict | None = None):
        data = json.loads(RESULTS.read_text(encoding="utf-8")) if RESULTS.exists() else {"suites": {}}
        c = {s: sum(r["status"] == s for r in self.rows) for s in ("PASS", "FAIL", "BLOCKED")}
        data["suites"][self.suite] = {"counts": c, "elapsed_sec": round(time.time() - self.t0, 2),
                                      "tests": self.rows, **(extra or {})}
        data["totals"] = {s: sum(v["counts"][s] for v in data["suites"].values()) for s in ("PASS", "FAIL", "BLOCKED")}
        data["by_category"] = {}
        for v in data["suites"].values():
            for r in v["tests"]:
                d = data["by_category"].setdefault(r["category"], {"PASS": 0, "FAIL": 0, "BLOCKED": 0})
                d[r["status"]] += 1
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


class NetworkGuard:
    """Refuses and counts every socket connect / DNS lookup while active."""

    def __init__(self):
        self.attempts = []

    def __enter__(self):
        self._c, self._g = socket.socket.connect, socket.getaddrinfo
        g = self

        def refuse(*a, **k):
            g.attempts.append(str(a[1:2])[:60])
            raise ConnectionRefusedError("network disabled by NetworkGuard")

        def nodns(*a, **k):
            g.attempts.append(f"dns:{a[0] if a else ''}"[:60])
            raise socket.gaierror("dns disabled by NetworkGuard")
        socket.socket.connect, socket.getaddrinfo = refuse, nodns
        return self

    def __exit__(self, *a):
        socket.socket.connect, socket.getaddrinfo = self._c, self._g


# ---------------------------------------------------------------------------
# Synthetic analysis fixture (same structure as BehavioralAnalysisService.analyze)
# ---------------------------------------------------------------------------
UEBA_METRICS = ("logon_count", "after_hours_logon", "weekend_logon", "distinct_pcs", "usb_connect",
                "usb_connect_after_hours", "http_visits", "emails_sent", "external_recipient_count",
                "removable_media_file_copies", "after_hours_email_count", "new_external_domain_count", "http_job_sites")
EMP = "11111111-1111-1111-1111-111111111111"


def metric(name, value, median=0.0, n=20, z=None, notable=False, direction=None, status="ok", method=None):
    if status != "ok":
        return {"metric": name, "status": status, "current_value": float(value), "historical": None,
                "delta_vs_median": None, "z_score": None, "direction": None, "notable": None, "method": None}
    d = direction or ("increase" if value > median else "decrease" if value < median else "none")
    return {"metric": name, "status": "ok", "current_value": float(value),
            "historical": {"window_days": 30, "day_scope": "weekday", "n_observations": n, "median": float(median),
                           "mean": float(median), "std": 0.0, "mad_scaled": 0.0},
            "delta_vs_median": float(value - median), "z_score": z, "direction": d, "notable": notable,
            "method": method or ("robust_z (median/MAD)" if z is not None else "novel_vs_constant_history")}


def synth_analysis(date="2010-06-10", overrides: dict | None = None, streams: dict | None = None,
                   status_all: str | None = None, email=None, file=None, xgb_class="normal", memory=None):
    base = {m: metric(m, 1.0, 1.0, z=0.0) for m in UEBA_METRICS}
    base["weekend_logon"] = metric("weekend_logon", 0, status="not_applicable")
    for k, v in (overrides or {}).items():
        base[k] = v
    if status_all:
        base = {m: metric(m, 1.0, status=status_all) for m in UEBA_METRICS}
    ms = list(base.values())
    st = {"logon": True, "device": True, "http": True, "email": True, "file": True, **(streams or {})}
    summary = {"n_metrics": len(ms), "n_scored": sum(m["status"] == "ok" for m in ms),
               "n_insufficient_history": sum(m["status"] == "insufficient_history" for m in ms),
               "n_stream_missing": sum(m["status"] == "stream_missing" for m in ms),
               "notable_metrics": [m["metric"] for m in ms if m.get("notable")]}
    feats = {"logon_count": 1, "logoff_count": 1, "after_hours_logon": 0, "weekend_logon": 0, "distinct_pcs": 1,
             "usb_connect": 0, "usb_disconnect": 0, "usb_connect_after_hours": 0, "http_visits": 100,
             "http_after_hours": 0, "http_job_sites": 1, "http_leak_sites": 0, "http_cloud_storage": 0,
             "day_of_week": 3, "is_weekend": 0}
    for m in ms:
        if m["metric"] in feats and m["status"] == "ok":
            feats[m["metric"]] = int(m["current_value"])
    return {
        "employee": {"employee_id": EMP, "source_dataset": "cert_r4.2", "source_user_id": "AAA0001",
                     "role": "Salesman", "department": "2 - Sales"},
        "activity_date": date, "current_features": feats,
        "email_evidence": email if email is not None else {"emails_sent": 1, "total_recipients": 2,
                                                            "external_recipient_count": 1,
                                                            "emails_with_external_recipients": 1,
                                                            "attachment_count": 0, "total_size_bytes": 20480,
                                                            "after_hours_email_count": 0,
                                                            "new_external_domain_count": 1,
                                                            "email_history_days_before": 40},
        "file_evidence": file if file is not None else {"removable_media_file_copies": 1, "after_hours_file_copies": 0,
                                                        "extension_counts": {".doc": 1}},
        "data_completeness": {"streams": st, "status": "complete" if all(st.values()) else "partial",
                              "activity_present": True},
        "supervised": {"status": "scored", "xgboost": {"score": 0.02, "classification": xgb_class,
                                                       "threshold": 0.927122175693512},
                       "isolation_forest_experimental": {"anomaly_score": 0.4},
                       "shap": {"top_contributing_features": [
                           {"feature": "usb_connect", "value": float(feats["usb_connect"]), "shap_value": 0.5},
                           {"feature": "http_visits", "value": float(feats["http_visits"]), "shap_value": -1.2}]}},
        "classification": xgb_class,
        "behavioral_deviations": {"ueba_version": "ueba_v1.0", "activity_date": date, "day_type": "weekday",
                                  "metrics": ms, "summary": summary, "data_completeness": st},
        "historical_context": {"30d": {"n_observations": 20, "status": "ok",
                                       "metrics": {"usb_connect": {"mean": 0.0, "median": 0.0, "trend": "flat"}}}},
        "similar_historical_activity": memory if memory is not None else {
            "same_employee": [], "reviewed_incidents": [], "historical_patterns": [],
            "feedback_cutoff_utc": f"{date}T00:00:00+00:00"},
        "evidence_references": {"logon": {"n": 1, "ids": ["{AAAA-BBBBBBBB-1111CCCC}"]},
                                "device": {"n": 0, "ids": []}, "email": {"n": 1, "ids_external": ["{EEEE-FFFFFFFF-2222GGGG}"]},
                                "file": {"n": 1, "ids": ["{HHHH-IIIIIIII-3333JJJJ}"]}},
        "data_quality_warnings": [],
    }


def synth_assessment(date="2010-06-10", band="low", status="complete", daily=12.5, acc=3.0, emp=EMP, rid="ra-synthetic"):
    return {"id": rid, "employee_id": emp, "activity_date": date, "scoring_version": "risk_v1.0", "daily_score": daily,
            "accumulated_score": acc, "risk_band": band, "assessment_status": status, "coverage": 1.0}


# ---------------------------------------------------------------------------
# Real CERT fixtures (local snapshot, in memory; snapshot file never modified)
# ---------------------------------------------------------------------------
_CERT = {}


def cert():
    if not _CERT:
        import torch  # noqa: F401  (OpenMP order: torch before xgboost)
        from backend.core.config import DATA_PROCESSED, SOURCE_DATASET_R42
        from backend.database.repositories import LocalRepository
        from backend.services.behavioral_analysis import BehavioralAnalysisService
        repo = LocalRepository.load_snapshot(DATA_PROCESSED / "local_db" / "aura_local_db.json")
        _CERT.update(repo=repo, svc=BehavioralAnalysisService(repo),
                     emps={e["source_user_id"]: e for e in repo.list_employees(SOURCE_DATASET_R42)}, analyses={})
    return _CERT


def cert_analysis(user: str, date: str) -> dict:
    c = cert()
    key = (user, date)
    if key not in c["analyses"]:
        c["analyses"][key] = c["svc"].analyze(c["emps"][user]["id"], date, persist=False)
    return c["analyses"][key]


def first_day(user: str) -> str:
    c = cert()
    from backend.core.config import FEATURE_EXTRACTION_VERSION
    rows = c["repo"].get_daily_features(c["emps"][user]["id"], "2000-01-01", "2100-01-01", FEATURE_EXTRACTION_VERSION)
    return str(rows[0]["activity_date"])[:10]


def cert_assess(user: str) -> dict:
    """Recompute risk_v1.0 assessments for one employee in memory (exactly as the live seeding),
    caching each day's analysis. Returns {date: assessment}."""
    c = cert()
    c.setdefault("assessed", {})
    if user in c["assessed"]:
        return c["assessed"][user]
    from backend.core.config import FEATURE_EXTRACTION_VERSION, MODEL_VERSION
    from backend.services.risk_scoring.engine import RiskScoringEngine, signal_bundle_from_analysis
    from backend.services.risk_scoring.persistence import RiskAssessmentService
    if "ras" not in c:
        c["ras"] = RiskAssessmentService(c["repo"], RiskScoringEngine())
        c["ras"].publish_config()
    eid = c["emps"][user]["id"]
    daily = {str(r["activity_date"])[:10]: r for r in
             c["repo"].get_daily_features(eid, "2000-01-01", "2100-01-01", FEATURE_EXTRACTION_VERSION)}

    def sig(det):
        d = str(det["activity_date"])[:10]
        if (user, d) not in c["analyses"]:
            c["analyses"][(user, d)] = c["svc"].analyze(eid, d, persist=False)
        return signal_bundle_from_analysis(c["analyses"][(user, d)])
    c["ras"].assess_employee(eid, feature_extraction_version=FEATURE_EXTRACTION_VERSION, model_version=MODEL_VERSION,
                             daily_by_date=daily, signal_fn=sig)
    out = {str(r["activity_date"])[:10]: r for r in c["repo"].get_risk_assessments(eid, scoring_version="risk_v1.0")}
    c["assessed"][user] = out
    return out
