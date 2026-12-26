"""Shared fixtures for the Phase 9 API tests.

Synthetic authentication: a locally generated ES256 key pair stands in for the Supabase JWKS; tokens are
minted here. Synthetic data: an in-memory store whose user backends SIMULATE the 003-006 RLS policies.
None of this is evidence about live Supabase behaviour; live tests are separate and labelled.
"""

from __future__ import annotations

import json
import sys
import time
import traceback
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")

import os  # noqa: E402

os.environ["AURA_API_AUTOLOAD"] = "0"

import jwt  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from jwt.algorithms import ECAlgorithm  # noqa: E402

from backend.api.main import create_app  # noqa: E402
from backend.api.runtime import MemoryFactories, build_runtime  # noqa: E402
from backend.api.settings import ApiSettings  # noqa: E402

RESULTS = ROOT / "reports" / "phase9_test_results.json"
CATEGORIES = ("synthetic_unit", "cert_integration", "sql_local", "http_sql_local", "offline_experiment",
              "supabase_live_service", "supabase_live_user", "performance")
ISS = "https://synthetic.supabase.test/auth/v1"
KID = "test-kid-1"
_KEY = ec.generate_private_key(ec.SECP256R1())
_OTHER = ec.generate_private_key(ec.SECP256R1())
JWK = {**json.loads(ECAlgorithm.to_jwk(_KEY.public_key())), "kid": KID, "alg": "ES256", "use": "sig"}

U = {n: str(uuid.uuid5(uuid.NAMESPACE_URL, f"aura-test-user:{n}")) for n in
     ("analyst_a", "analyst_b", "senior_a", "auditor", "admin", "admin2", "outsider", "analyst_none")}
DS_A, DS_B = "cert_r4.2", "synthetic_b"


def mint(sub, *, key=None, kid=KID, alg="ES256", iss=ISS, aud="authenticated", role="authenticated", exp_in=600,
         nbf_in=None, iat_in=0, extra=None, drop=()):
    now = int(time.time())
    c = {"sub": sub, "iss": iss, "aud": aud, "role": role, "iat": now + iat_in, "exp": now + exp_in,
         "session_id": str(uuid.uuid4()), "user_metadata": {"app_role": "admin"}}   # metadata must be ignored
    if nbf_in is not None:
        c["nbf"] = now + nbf_in
    c.update(extra or {})
    for d in drop:
        c.pop(d, None)
    headers = {"kid": kid} if kid else {}
    if alg == "HS256":
        return jwt.encode(c, "x" * 32, algorithm="HS256", headers=headers)
    return jwt.encode(c, key or _KEY, algorithm=alg, headers=headers)


def auth(name_or_sub, **kw):
    sub = U.get(name_or_sub, name_or_sub)
    return {"Authorization": f"Bearer {mint(sub, **kw)}"}


def _id(prefix, n):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"aura-test:{prefix}:{n}"))


def tables() -> dict:
    t = {"employees": [], "risk_assessments": [], "detection_results": [], "alerts": [], "agent_results": [],
         "daily_activity_features": [], "behavioral_baselines": [], "analyst_feedback": [], "audit_logs": [],
         "investigation_timelines": [], "attack_mappings": [], "security_recommendations": [],
         "risk_scoring_config": [{"scoring_version": "risk_v1.0", "config_sha256": "0" * 64, "band_basis": "accumulated",
                                  "band_thresholds": {}, "aggregation_method": "weighted_mean_corroboration",
                                  "half_life_days": 7}],
         "aura_user_access": [
             {"user_id": U["analyst_a"], "app_role": "analyst", "allowed_source_datasets": [DS_A],
              "can_view_reviewed_incidents": False},
             {"user_id": U["analyst_b"], "app_role": "analyst", "allowed_source_datasets": [DS_B],
              "can_view_reviewed_incidents": False},
             {"user_id": U["senior_a"], "app_role": "senior_analyst", "allowed_source_datasets": [DS_A],
              "can_view_reviewed_incidents": True},
             {"user_id": U["auditor"], "app_role": "auditor", "allowed_source_datasets": [],
              "can_view_reviewed_incidents": False},
             {"user_id": U["admin"], "app_role": "admin", "allowed_source_datasets": [DS_A, DS_B],
              "can_view_reviewed_incidents": True},
             {"user_id": U["analyst_none"], "app_role": "analyst", "allowed_source_datasets": [],
              "can_view_reviewed_incidents": False}]}
    bands = ["low", "medium", "high", "critical", None]
    for ds, codes in ((DS_A, ["SYN0001", "SYN0002", "SYN0003"]), (DS_B, ["SYB0001", "SYB0002"])):
        for code in codes:
            eid = _id("emp", code)
            t["employees"].append({"id": eid, "source_dataset": ds, "source_user_id": code, "department": "D1",
                                   "role": "Engineer", "business_unit": "1", "functional_unit": "F", "team": "T",
                                   "is_active": True, "created_at": "2026-12-01T00:00:00+00:00",
                                   "directory_snapshot": "SECRET-LDAP-ROW"})
            for d in range(1, 6):
                day = f"2010-01-{d:02d}"
                did, rid = _id("det", code + day), _id("ra", code + day)
                status = "not_assessed" if d == 5 else ("incomplete" if d == 4 else "complete")
                band = None if d == 5 else bands[d - 1]
                t["daily_activity_features"].append({"id": _id("daf", code + day), "employee_id": eid,
                                                     "activity_date": day, "feature_extraction_version": "fx",
                                                     "activity_present": True, "completeness_status": "complete",
                                                     "data_completeness": {}, "email_evidence": {}, "file_evidence": {},
                                                     "supporting_event_refs": {"logon": {"ids": ["{RAW}"]}},
                                                     **{f: 1 for f in ("logon_count", "logoff_count")}})
                t["detection_results"].append({"id": did, "employee_id": eid, "activity_date": day,
                                               "xgboost_score": 0.95 if d == 3 else 0.1,
                                               "classification": "suspicious" if d == 3 else "normal",
                                               "threshold_value": 0.9271, "threshold_version": "xgb_fpr_1pct_validation_v1",
                                               "model_version": "tabular_xgb_v1", "isolation_forest_score": 0.1,
                                               "shap_explanations": [], "behavioral_deviations": [],
                                               "data_quality_warnings": [], "feature_extraction_version": "fx",
                                               "baseline_version": "b", "created_at": f"2026-12-01T00:00:0{d}+00:00"})
                t["risk_assessments"].append({"id": rid, "employee_id": eid, "activity_date": day,
                                              "daily_score": None if d == 5 else 10.0 * d, "accumulated_score": 5.0 * d,
                                              "risk_band": band, "assessment_status": status, "coverage": 1.0,
                                              "scoring_version": "risk_v1.0", "model_version": "m",
                                              "feature_extraction_version": "fx", "baseline_version": "b",
                                              "detection_id": did, "contributions": {}, "corroboration": {},
                                              "temporal": {}, "supporting_evidence": {}, "data_quality_warnings": [],
                                              "created_at": "2026-12-01T00:00:00+00:00"})
                for a in ("behavior", "device", "communication", "file_access", "consensus"):
                    t["agent_results"].append({"id": _id("ag", code + day + a), "risk_assessment_id": rid,
                                               "employee_id": eid, "activity_date": day, "agent_name": a,
                                               "agent_version": "v", "result_kind": "consensus" if a == "consensus"
                                               else "agent", "status": "ok", "signal_strength": None,
                                               "finding": "synthetic", "disclaimer": "d", "schema_version": "s",
                                               "scoring_version": "risk_v1.0", "created_at": "2026-12-01T00:00:00+00:00"})
                if d == 3:
                    t["alerts"].append({"id": _id("al", code + day), "employee_id": eid, "detection_id": did,
                                        "status": "open", "alert_source": "xgboost_threshold", "risk_score": 30.0,
                                        "risk_assessment_id": rid, "risk_scoring_version": "risk_v1.0",
                                        "supporting_evidence": {}, "created_at": f"2026-12-02T00:00:0{len(t['alerts'])}+00:00",
                                        "updated_at": f"2026-12-02T00:00:0{len(t['alerts'])}.000001+00:00"})
    return t


def emp_id(code):
    return _id("emp", code)


def alert_id(code, day="2010-01-03"):
    return _id("al", code + day)


def ra_id(code, day):
    return _id("ra", code + day)


def settings(**kw) -> ApiSettings:
    base = dict(environment="test", supabase_url="https://synthetic.supabase.test", publishable_key="pk",
                secret_key="sk", jwks_url="https://synthetic.supabase.test/jwks", issuer=ISS, docs_enabled=True,
                rate_per_minute=10000, permission_ttl_sec=30)
    base.update(kw)
    return ApiSettings(**base)


class JwksStub:
    def __init__(self, keys=None):
        self.keys = keys if keys is not None else [JWK]
        self.calls = 0
        self.fail = False

    def __call__(self):
        self.calls += 1
        if self.fail:
            raise ConnectionError("down")
        return {"keys": self.keys}


def make_client(tbl=None, s=None, jwks=None, clock=time.monotonic, investigations=None):
    tbl = tbl if tbl is not None else tables()
    jwks = jwks or JwksStub()
    s = s or settings()
    rt = build_runtime(s, factories=MemoryFactories(tbl), jwks_fetch=jwks, clock=clock)
    if investigations is not None:
        rt._investigations = investigations
    app = create_app(s, rt)
    return TestClient(app, raise_server_exceptions=False), tbl, rt, jwks


class Recorder:
    def __init__(self, suite, results: Path | None = None):
        self.suite, self.rows, self.t0 = suite, [], time.time()
        self.results = results or RESULTS

    def test(self, name, category="synthetic_unit"):
        assert category in CATEGORIES

        def deco(fn):
            t = time.time()
            try:
                detail = fn()
                st = "PASS"
            except AssertionError as e:
                st, detail = "FAIL", str(e)[:600]
            except Exception as e:  # noqa: BLE001
                st, detail = "FAIL", f"{type(e).__name__}: {e}\n{traceback.format_exc()[-800:]}"
            self.rows.append({"test": name, "category": category, "status": st, "detail": detail,
                              "ms": round((time.time() - t) * 1000, 1)})
            print(f"  [{st}] ({category}) {name}" + (f" -- {str(detail)[:400]}" if st != "PASS" else ""), flush=True)
            return fn
        return deco

    def blocked(self, name, reason, category="supabase_live_user", status="BLOCKED"):
        self.rows.append({"test": name, "category": category, "status": status, "detail": reason, "ms": 0})
        print(f"  [{status}] ({category}) {name} -- {reason}")

    def save(self, extra=None):
        data = json.loads(self.results.read_text(encoding="utf-8")) if self.results.exists() else {}
        data.setdefault("suites", {})
        sts = ("PASS", "FAIL", "BLOCKED", "DEFERRED")
        c = {s: sum(r["status"] == s for r in self.rows) for s in sts}
        data["suites"][self.suite] = {"counts": c, "elapsed_sec": round(time.time() - self.t0, 2),
                                      "tests": self.rows, **(extra or {})}
        data["totals"] = {s: sum(v["counts"].get(s, 0) for v in data["suites"].values()) for s in sts}
        by = {}
        for v in data["suites"].values():
            for r in v["tests"]:
                by.setdefault(r["category"], {s: 0 for s in sts})[r["status"]] += 1
        data["by_category"] = by
        self.results.write_text(json.dumps(data, indent=1, default=str), encoding="utf-8")
        print(f"\n{self.suite}: {c['PASS']} pass / {c['FAIL']} fail / {c['BLOCKED']} blocked / "
              f"{c['DEFERRED']} deferred -> {self.results}")
        return c


def check(cond, msg=""):
    if not cond:
        raise AssertionError(msg if isinstance(msg, str) else json.dumps(msg, default=str)[:600])
