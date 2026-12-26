"""Phase 9 live tests against the project's Supabase instance.

Category `supabase_live_service`: the API code paths run against LIVE PostgREST, but data access uses the
SERVICE key in place of a user token, and the principal is a stub. This validates queries, column
allow-lists, counts, paging, compare-and-set semantics, persistence idempotency and latency on the real
schema. It is NOT a test of user-JWT RLS; those 11 identity-based tests stay DEFERRED until Supabase Auth
test accounts exist.

Mutations happen only on an isolated `aura_selftest_api` fixture (employee + feature day + detection +
alert), deleted at the end (cascade). Audit rows written for it remain (append-only by design). The 24
demonstration alerts are checked unchanged.
"""

from __future__ import annotations

import os
import statistics
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

from api_test_common import ROOT, Recorder, check

os.environ["AURA_API_AUTOLOAD"] = "0"
from fastapi.testclient import TestClient  # noqa: E402

from backend.api.main import create_app  # noqa: E402
from backend.api.runtime import SupabaseFactories, build_runtime  # noqa: E402
from backend.api.security.jwt import TokenError, VerifiedClaims  # noqa: E402
from backend.api.security.principal import Principal  # noqa: E402
from backend.api.settings import load_api_settings  # noqa: E402
from backend.database.repositories import SupabaseRepository  # noqa: E402
from test_supabase import daily, detection  # noqa: E402

R = Recorder("api_live")
S = load_api_settings()
LIVE = "supabase_live_service"
SELF_DS = "aura_selftest_api"
STUB_SUB = "00000000-0000-4000-8000-00000000a915"
PERF: dict = {}


class LiveServicePath(SupabaseFactories):
    """user() deliberately returns a SERVICE backend: live schema/query tests only, NOT user RLS."""

    def user(self, p):
        return self.service(f"api-livetest:{p.role}")


def app_for(role, datasets):
    rt = build_runtime(S, factories=LiveServicePath(S))
    rt.verifier.verify = lambda tok: VerifiedClaims(sub=STUB_SUB, session_id=None, exp=0, iat=0, raw={})
    rt.resolver.resolve = lambda uid, tok, fresh=False: Principal(STUB_SUB, role, frozenset(datasets), False, tok)
    return TestClient(create_app(S, rt), raise_server_exceptions=False), rt


H = {"Authorization": "Bearer stub.stub.stub"}
CA, RTA = app_for("analyst", ["cert_r4.2"])
CADM, _ = app_for("admin", ["cert_r4.2", SELF_DS])
repo = SupabaseRepository(actor="aura-phase9-livetest")


def timed(client, method, path, n=5, **kw):
    ts, r = [], None
    for _ in range(n):
        t = time.perf_counter()
        r = getattr(client, method)(path, headers={**H, **kw.pop("headers", {})}, **kw)
        ts.append((time.perf_counter() - t) * 1000)
    PERF[f"{method.upper()} {path.split('?')[0]}"] = {"n": n, "median_ms": round(statistics.median(ts), 1),
                                                      "p95_ms": round(sorted(ts)[max(0, int(0.95 * n) - 1)], 1),
                                                      "max_ms": round(max(ts), 1)}
    return r


def alert_state():
    rows = repo.client.table("alerts").select("id,status,updated_at,risk_score").execute().data
    return sorted((r["id"], r["status"], r["updated_at"], str(r["risk_score"])) for r in rows)


BEFORE_ALERTS = alert_state()


# ------------------------------------------------------------------ real JWT configuration -----------------
@R.test("live JWKS: the project publishes an ES256 signing key that the verifier loads", LIVE)
def _():
    from backend.api.security.jwt import JwksProvider
    p = JwksProvider(S.jwks_url, timeout_sec=5)
    p._refresh()
    keys = list(p._keys.values())
    check(keys and all(k["alg"] == "ES256" and k["kty"] == "EC" for k in keys) and S.algorithms == ("ES256",), keys)
    return {"keys": len(keys), "alg": keys[0]["alg"], "issuer": S.issuer.split("//")[1].split(".")[0] + ".../auth/v1"}


@R.test("live: the project's publishable and secret keys are refused as bearer tokens", LIVE)
def _():
    rt = build_runtime(S)
    out = {}
    for name, key in (("publishable", S.publishable_key), ("secret", S.secret_key)):
        try:
            rt.verifier.verify(key)
            out[name] = "accepted"
        except TokenError as e:
            out[name] = e.code
    check(all(v != "accepted" for v in out.values()), out)
    return out


# ------------------------------------------------------------------ service-path reads ---------------------
@R.test("dashboard summary on live data matches stored totals (service path)", LIVE)
def _():
    s = timed(CA, "get", "/api/v1/dashboard/summary", n=1).json()
    RTA.dashboard_cache.clear()
    s = timed(CA, "get", "/api/v1/dashboard/summary").json()      # 1 cold-ish + cached repeats
    RTA.dashboard_cache.clear()
    t = time.perf_counter()
    s = CA.get("/api/v1/dashboard/summary", headers=H).json()
    PERF["dashboard_summary_uncached_ms"] = round((time.perf_counter() - t) * 1000, 1)
    check(s["employees"] == 16 and s["assessed_employee_days"] == 671 and s["alerts_unique"] == 24, s)
    check(s["risk_bands"] == {"low": 542, "medium": 38, "high": 10, "critical": 3, "no_band": 78}, s["risk_bands"])
    check(s["alerts_by_source"] == {"xgboost_threshold": 21, "risk_engine": 3}, s["alerts_by_source"])
    check(s["employee_days_with_features"] == 960 and s["unassessed_employee_days"] == 289, s)
    check(round(s["versions"]["detection"]["threshold_value"], 4) == 0.9271 and
          s["versions"]["scoring"]["scoring_version"] == "risk_v1.0", s["versions"])
    return {k: s[k] for k in ("employees", "assessed_employee_days", "unassessed_employee_days", "ml_flags",
                              "risk_bands", "assessment_status", "alerts_by_source")}


@R.test("employees: live keyset paging walks all 16 employees exactly once", LIVE)
def _():
    seen, cur = [], None
    while True:
        r = CA.get("/api/v1/employees?limit=5" + (f"&cursor={cur}" if cur else ""), headers=H).json()
        seen += [e["source_user_id"] for e in r["items"]]
        cur = r["next_cursor"]
        if not cur:
            break
    timed(CA, "get", "/api/v1/employees?limit=50")
    check(len(seen) == len(set(seen)) == 16 and seen == sorted(seen), seen)
    return {"employees": len(seen)}


@R.test("risk history, assessment detail, detection and agents read back with versions (live)", LIVE)
def _():
    emps = {e["source_user_id"]: e["id"] for e in CA.get("/api/v1/employees?limit=50", headers=H).json()["items"]}
    eid = emps["CCL0068"]
    walk, cur = [], None
    while True:
        h = CA.get(f"/api/v1/employees/{eid}/risk-history?limit=50" + (f"&cursor={cur}" if cur else ""),
                   headers=H).json()
        walk += h["items"]
        cur = h["next_cursor"]
        if not cur:
            break
    timed(CA, "get", f"/api/v1/employees/{eid}/risk-history?limit=50")
    day = next(x for x in walk if x["activity_date"] == "2010-11-29")
    d = timed(CA, "get", f"/api/v1/risk-assessments/{day['id']}").json()
    det = timed(CA, "get", f"/api/v1/detections/{d['detection_id']}").json()
    ag = timed(CA, "get", f"/api/v1/risk-assessments/{day['id']}/agents").json()
    check(d["risk_band"] == "critical" and d["band_basis"] == "accumulated" and "disclaimer" in d, d.get("risk_band"))
    check(round(det["threshold_value"], 4) == 0.9271 and det["classification"] == "normal", det.get("classification"))
    check(len(ag["agents"]) == 4 and ag["consensus"] is not None, len(ag["agents"]))
    dates = [x["activity_date"] for x in walk]
    check(dates == sorted(dates, reverse=True) and len(dates) == len(set(dates)), "paging order")
    return {"history_days": len(walk), "band": d["risk_band"], "xgb": round(det["xgboost_score"], 4)}


@R.test("alerts list/detail on live data: 24 alerts, ETags present, transitions listed", LIVE)
def _():
    items, cur = [], None
    while True:
        r = CA.get("/api/v1/alerts?limit=10" + (f"&cursor={cur}" if cur else ""), headers=H).json()
        items += r["items"]
        cur = r["next_cursor"]
        if not cur:
            break
    timed(CA, "get", "/api/v1/alerts?limit=50")
    one = timed(CA, "get", f"/api/v1/alerts/{items[0]['id']}").json()
    check(len(items) == len({a["id"] for a in items}) == 24 and one["etag"] and one["allowed_transitions"], len(items))
    return {"alerts": len(items)}


@R.test("stored Phase 8 investigations readable with mappings/recommendations and bundle counts (live)", LIVE)
def _():
    tl = repo.client.table("investigation_timelines").select("id,mode").execute().data
    check(len(tl) == 12, len(tl))
    t = timed(CA, "get", f"/api/v1/investigations/{tl[0]['id']}").json()
    m = timed(CA, "get", f"/api/v1/investigations/{tl[0]['id']}/attack-mappings").json()
    rc = timed(CA, "get", f"/api/v1/investigations/{tl[0]['id']}/recommendations").json()
    check(t["bundle"]["mappings"] == len(m) and t["bundle"]["recommendations"] == len(rc), t["bundle"])
    check(t["bundle"]["expected_counts_recorded"] is False, "legacy Phase 8 rows have no expected counts")
    return {"timelines": len(tl), "bundle": t["bundle"]}


@R.test("audit logs (admin, service path): paged, no details field; frameworks lookups resolve", LIVE)
def _():
    a = timed(CADM, "get", "/api/v1/audit-logs?limit=20").json()
    t = timed(CADM, "get", "/api/v1/frameworks/attack/T1052.001").json()
    n = timed(CADM, "get", "/api/v1/frameworks/nist/sp800_53r5:MP-7").json()
    check(len(a["items"]) == 20 and a["next_cursor"] and all("details" not in x for x in a["items"]))
    check(t["name"] and t["attack_version"] == "20.1" and n["identifier"] == "MP-7", (t.get("name"), n))
    return {"technique": t["name"], "nist": n["official_text"]}


# ------------------------------------------------------------------ isolated mutation fixture --------------
ST: dict = {}


@R.test("live fixture: isolated aura_selftest_api employee, feature day, detection and alert created", LIVE)
def _():
    uid = f"SELFAPI_{uuid.uuid4().hex[:6]}"
    repo.upsert_employees([{"source_dataset": SELF_DS, "source_user_id": uid, "role": "Tester"}])
    e = repo.get_employee(SELF_DS, uid)
    repo.upsert_daily_features([daily(e["id"], "2010-06-02")])
    df = repo.get_daily_features(e["id"], "2010-06-02", "2010-06-03", "selftest_fx_v1")[0]
    det = repo.upsert_detection(detection(e["id"], "2010-06-02", daily_feature_id=df["id"]))
    al = repo.create_alert({"employee_id": e["id"], "detection_id": det["id"], "status": "open",
                            "created_at": "2010-06-03T09:00:00+00:00", "supporting_evidence": {"note": "phase9 selftest"}})
    ST.update(eid=e["id"], alert=al["id"])
    check(al["id"])
    return {"dataset": SELF_DS}


@R.test("live atomic CAS: 8 concurrent status changes with one ETag -> exactly one 200, seven 412", LIVE)
def _():
    a = CADM.get(f"/api/v1/alerts/{ST['alert']}", headers=H)
    et = a.headers["etag"]
    barrier = threading.Barrier(8)

    def one(i):
        barrier.wait()
        return CADM.patch(f"/api/v1/alerts/{ST['alert']}/status", headers={**H, "If-Match": et},
                          json={"status": "under_review" if i % 2 else "dismissed"}).status_code
    with ThreadPoolExecutor(max_workers=8) as ex:
        codes = list(ex.map(one, range(8)))
    final = repo.client.table("alerts").select("status,updated_at").eq("id", ST["alert"]).execute().data[0]
    check(codes.count(200) == 1 and codes.count(412) == 7 and final["status"] in ("under_review", "dismissed"), codes)
    stale = CADM.patch(f"/api/v1/alerts/{ST['alert']}/status", headers={**H, "If-Match": et},
                       json={"status": "open"}).status_code
    check(stale == 412, stale)
    return {"codes": sorted(codes), "final": final["status"]}


@R.test("live 008: transition trigger installed; earlier alerts triggers and constraints all still present", LIVE)
def _():
    rep = repo.client.rpc("aura_risk_schema_report", {}).execute().data
    trig = set(rep["triggers"])
    need_t = {"trg_alerts_transition", "trg_alerts_updated_at", "trg_alerts_risk_check", "trg_alerts_timeline",
              "trg_audit_alerts", "trg_audit_alerts_risk"}
    need_c = {"alerts_pkey", "alerts_status_check", "alerts_employee_id_fkey", "alerts_detection_same_employee",
              "alerts_id_employee_uq", "alerts_one_per_detection", "alerts_risk_score_check",
              "alerts_risk_assessment_same_employee", "alerts_risk_score_needs_assessment", "alerts_source_known"}
    cons = {c for c in rep["constraints"] if c.startswith("alerts")}
    check(need_t <= trig and need_c <= cons, (sorted(need_t - trig), sorted(need_c - cons)))
    return {"alerts_triggers": sorted(t for t in trig if "alert" in t), "alerts_constraints": len(cons)}


def _has_009() -> bool:
    try:
        repo.client.rpc("aura_feedback_schema_report", {}).execute()
        return True
    except Exception:  # noqa: BLE001  (PGRST202 = function absent -> migration 009 not deployed)
        return False


@R.test("live 008/009: backend status path - before 009 any transition; after 009 (Revision 4 guard) only "
        "open<->under_review, closing/escalating only through structured human decisions", LIVE)
def _():
    if not _has_009():
        seq = ["open", "closed_policy_violation", "open", "dismissed", "escalated", "open"]  # open->closed_* skips review
        got = []
        for st_ in seq:
            r = repo.client.table("alerts").update({"status": st_}).eq("id", ST["alert"]).execute().data
            got.append(r[0]["status"] if r else None)
        check(got == seq, got)
        return {"migration_009": False, "service_path_transitions": got}
    got = {}
    for st_ in ("under_review", "open", "closed_policy_violation", "dismissed", "escalated"):
        try:
            r = repo.client.table("alerts").update({"status": st_}).eq("id", ST["alert"]).execute().data
            got[st_] = r[0]["status"] if r else None
        except Exception as exc:  # noqa: BLE001
            got[st_] = "refused:" + str(getattr(exc, "code", type(exc).__name__))
    check(got["under_review"] == "under_review" and got["open"] == "open"
          and all(str(got[k]).startswith("refused:42501") for k in ("closed_policy_violation", "dismissed", "escalated")),
          got)
    return {"migration_009": True, "service_path": got}


@R.test("live 008: anonymous (publishable key) cannot change an alert status", LIVE)
def _():
    from supabase import ClientOptions, create_client
    anon = create_client(S.supabase_url, S.publishable_key,
                         options=ClientOptions(auto_refresh_token=False, persist_session=False))
    try:
        res = anon.table("alerts").update({"status": "dismissed"}).eq("id", ST["alert"]).execute().data
        outcome = f"no error, {len(res or [])} rows"
    except Exception as exc:  # noqa: BLE001
        outcome = type(exc).__name__ + ":" + str(getattr(exc, "code", ""))
    now = repo.client.table("alerts").select("status").eq("id", ST["alert"]).execute().data[0]["status"]
    check(now == "open" and not outcome.startswith("no error, 1"), (outcome, now))
    return {"anon_update": outcome, "status_after": now}


@R.test("live feedback insert (service path) stores attribution from the principal, not the body", LIVE)
def _():
    r = CADM.post(f"/api/v1/alerts/{ST['alert']}/feedback", headers=H,
                  json={"review_outcome": "needs_more_information", "review_notes": "phase9 selftest"})
    check(r.status_code == 201 and r.json()["analyst_id"] == STUB_SUB, r.text[:200])
    return {"analyst_id": "principal sub"}


@R.test("live: re-persisting an existing Phase 8 investigation creates nothing and is complete", "supabase_live_service")
def _():
    t0 = {t: repo.client.table(t).select("id", count="exact").limit(1).execute().count
          for t in ("investigation_timelines", "attack_mappings", "security_recommendations")}
    r = CA.post("/api/v1/investigations/persist", headers=H,
                json={"employee_code": "CCL0068", "activity_date": "2010-11-29", "mode": "retrospective"})
    t1 = {t: repo.client.table(t).select("id", count="exact").limit(1).execute().count for t in t0}
    j = r.json()
    check(r.status_code == 200 and not j["timeline_created"] and j["mappings_created"] == 0 and
          j["recommendations_created"] == 0 and j["complete"] and t0 == t1, (r.status_code, j, t0, t1))
    return {"result": j, "counts": t1}


@R.test("live on-demand investigation through the API (local index) with latency", "supabase_live_service")
def _():
    ts = []
    for mode in ("detection_time", "retrospective", "detection_time"):
        t = time.perf_counter()
        r = CA.post("/api/v1/investigations", headers=H,
                    json={"employee_code": "BDV0168", "activity_date": "2010-07-30", "mode": mode})
        ts.append(round((time.perf_counter() - t) * 1000, 1))
        check(r.status_code == 200, r.text[:300])
    PERF["POST /api/v1/investigations"] = {"cold_ms": ts[0], "retrospective_ms": ts[1], "warm_cache_ms": ts[2],
                                           "service_load_sec": RTA.load_times.get("investigation_service_sec")}
    return PERF["POST /api/v1/investigations"]


@R.test("live fixture removed (cascade); demonstration alerts byte-identical; 12 timelines intact", LIVE)
def _():
    repo.client.table("employees").delete().eq("source_dataset", SELF_DS).execute()
    left = repo.client.table("employees").select("id").eq("source_dataset", SELF_DS).execute().data
    after = alert_state()
    tl = repo.client.table("investigation_timelines").select("id", count="exact").limit(1).execute().count
    check(not left and after == BEFORE_ALERTS and len(after) == 24 and tl == 12, (len(left), len(after), tl))
    return {"alerts_unchanged": True, "timelines": tl}


R.blocked("11 identity-based authorization tests against LIVE Supabase RLS (real analyst / senior analyst / "
          "auditor / outsider sessions)", "deferred: no Supabase Auth test accounts", status="DEFERRED")
R.save({"latency": PERF, "note": "service-path live tests; not user-RLS evidence"})
import json  # noqa: E402
(ROOT / "reports" / "phase9_live_latency.json").write_text(json.dumps(PERF, indent=1), encoding="utf-8")
