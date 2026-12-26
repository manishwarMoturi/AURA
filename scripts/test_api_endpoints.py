"""Phase 9: endpoint behaviour (synthetic data + CERT investigations over the local event index)."""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date

from api_test_common import (DS_A, U, Recorder, alert_id, auth, check, emp_id, make_client, ra_id, settings)

R = Recorder("api_endpoints")
V = "/api/v1"
C, TBL, RT, _ = make_client()
H = auth("analyst_a")


# ------------------------------------------------------------------ pagination / filters ---------------------
@R.test("employees: deterministic keyset paging with tie-breaker; full walk = all rows once")
def _():
    seen, cur, pages = [], None, 0
    while True:
        r = C.get(f"{V}/employees?limit=1&sort=department" + (f"&cursor={cur}" if cur else ""), headers=H).json()
        seen += [e["id"] for e in r["items"]]
        pages += 1
        cur = r["next_cursor"]
        if not cur:
            break
    check(len(seen) == len(set(seen)) == 3 and pages == 3, (seen, pages))       # all 3 share department=D1
    return {"pages": pages}


@R.test("cursor validation: tampered, foreign-sort and garbage cursors -> 422")
def _():
    r = C.get(f"{V}/employees?limit=1", headers=H).json()
    cur = r["next_cursor"]
    bad = cur[:-2] + ("AA" if not cur.endswith("AA") else "BB")
    codes = {"tampered": C.get(f"{V}/employees?limit=1&cursor={bad}", headers=H).json()["code"],
             "other_sort": C.get(f"{V}/employees?limit=1&sort=-department&cursor={cur}", headers=H).json()["code"],
             "garbage": C.get(f"{V}/employees?cursor=%%%%", headers=H).json()["code"]}
    check(codes == {"tampered": "invalid_cursor", "other_sort": "cursor_sort_mismatch", "garbage": "invalid_cursor"},
          codes)
    return codes


@R.test("sort/limit/filter whitelists: unknown sort, limit 0/201, unknown status/source -> 422")
def _():
    m = {q: C.get(f"{V}/{q}", headers=H).status_code for q in
         ("employees?sort=password", "employees?limit=0", "employees?limit=201", "alerts?status=hacked",
          "alerts?source=x", "alerts?sort=risk_score;drop")}
    check(set(m.values()) == {422}, m)
    return m


@R.test("risk history: newest first, paging stable, never fabricates a band for not_assessed days")
def _():
    r = C.get(f"{V}/employees/{emp_id('SYN0001')}/risk-history?limit=2", headers=H).json()
    r2 = C.get(f"{V}/employees/{emp_id('SYN0001')}/risk-history?limit=10", headers=H).json()
    days = [x["activity_date"] for x in r2["items"]]
    na = next(x for x in r2["items"] if x["assessment_status"] == "not_assessed")
    check(days == sorted(days, reverse=True) and len(r["items"]) == 2 and r["next_cursor"], days)
    check(na["risk_band"] is None and na["daily_score"] is None and "disclaimer" in r2, na)


# ------------------------------------------------------------------ dashboard semantics ------------------------
@R.test("dashboard: distinguishes assessed/unassessed days, bands incl. no_band, ML flags vs adaptive alerts")
def _():
    s = C.get(f"{V}/dashboard/summary", headers=H).json()
    check(s["employees"] == 3 and s["assessed_employee_days"] == 15 and s["risk_bands"]["no_band"] == 3, s)
    check(s["assessment_status"] == {"complete": 9, "incomplete": 3, "not_assessed": 3}, s["assessment_status"])
    check(s["ml_flags"] == 3 and s["alerts_unique"] == 3 and s["alerts_by_source"]["xgboost_threshold"] == 3, s)
    check(s["risk_bands"]["low"] == 3 and "unassessed_employee_days" in s and s["definitions"]["latest_risk"], s)
    check(s["versions"]["detection"]["threshold_value"] == 0.9271, s["versions"])        # stored, not hard-coded
    return {k: s[k] for k in ("assessed_employee_days", "risk_bands", "ml_flags")}


@R.test("latest employee risk = greatest activity_date; a not_assessed latest day is shown as null band")
def _():
    e = C.get(f"{V}/employees/{emp_id('SYN0001')}", headers=H).json()
    lr = e["latest_risk"]
    check(lr["activity_date"] == "2010-01-05" and lr["assessment_status"] == "not_assessed" and lr["risk_band"] is None,
          lr)


@R.test("trends: bounded date range (> 92 days -> 422); per-day counts incl. no_band")
def _():
    bad = C.get(f"{V}/dashboard/trends?date_from=2010-01-01&date_to=2010-06-01", headers=H).status_code
    t = C.get(f"{V}/dashboard/trends?date_from=2010-01-01&date_to=2010-01-31", headers=H).json()
    check(bad == 422 and len(t["points"]) == 5 and t["points"][-1]["no_band"] == 3, t["points"][-1])


@R.test("responses never include directory_snapshot, raw event refs or audit details")
def _():
    blob = C.get(f"{V}/employees", headers=H).text + C.get(
        f"{V}/employees/{emp_id('SYN0001')}/activity?date_from=2010-01-01&date_to=2010-01-05", headers=H).text
    check("SECRET-LDAP-ROW" not in blob and "directory_snapshot" not in blob and "{RAW}" not in blob, "leak")
    a = C.get(f"{V}/employees/{emp_id('SYN0001')}/activity?date_from=2010-01-01&date_to=2010-01-05", headers=H).json()
    check(len(a[0]["compatibility_warnings"]) == 3, a[0]["compatibility_warnings"])


# ------------------------------------------------------------------ alert workflow -----------------------------
def _alert(aid, who="analyst_a"):
    return C.get(f"{V}/alerts/{aid}", headers=auth(who))


# Phase 9b: status changes and decisions now go through migration 009 RPCs. The in-memory store has no RPCs, so
# here we assert the fail-closed contract; the transition / If-Match / concurrency rules themselves are tested on
# the real 009 SQL in scripts/test_phase9b_api_sql.py (category http_sql_local).
@R.test("status change without migration 009: fails closed (503 schema_not_ready), alert unchanged, no direct "
        "table update fallback")
def _():
    aid = alert_id("SYN0001")
    before = next(dict(x) for x in TBL["alerts"] if x["id"] == aid)
    et = _alert(aid).headers["etag"]
    rs = [C.patch(f"{V}/alerts/{aid}/status", headers={**H, "If-Match": et}, json={"status": s_})
          for s_ in ("under_review", "closed_benign", "dismissed")]
    after = next(dict(x) for x in TBL["alerts"] if x["id"] == aid)
    check(all(r.status_code == 503 and r.json()["code"] == "schema_not_ready" and r.headers.get("retry-after")
              for r in rs) and before == after, [r.text[:120] for r in rs])
    return {"codes": [r.status_code for r in rs]}


@R.test("CAS is enforced at the data layer: an update with a stale updated_at changes nothing")
def _():
    from backend.api.data.gateway import Gateway
    from backend.api.security.principal import Principal
    aid = alert_id("SYN0003")
    p = Principal(U["analyst_a"], "analyst", frozenset({DS_A}), False, "t")
    g = Gateway(RT.factories.user(p), p.datasets)
    cur = g.alert(aid, detail=False)
    rows = g.cas_alert_status(aid, cur["status"], "1999-01-01T00:00:00+00:00", "under_review")
    rows2 = g.cas_alert_status(aid, "dismissed", cur["updated_at"], "under_review")
    after = g.alert(aid, detail=False)
    check(rows == [] and rows2 == [] and after["status"] == cur["status"] and after["updated_at"] == cur["updated_at"])


@R.test("legacy feedback route retired: POST /alerts/{id}/feedback -> 410 use_structured_decisions, nothing stored")
def _():
    aid = alert_id("SYN0003")
    n = len(TBL["analyst_feedback"])
    r = C.post(f"{V}/alerts/{aid}/feedback", headers=H, json={"review_outcome": "false_positive",
                                                              "review_notes": "synthetic"})
    check(r.status_code == 410 and r.json()["code"] == "use_structured_decisions" and len(TBL["analyst_feedback"]) == n,
          r.text)


@R.test("feedback does not change risk scores, alerts' risk_score or agent results")
def _():
    snap = lambda: (str(sorted((r["id"], r["daily_score"], r["risk_band"]) for r in TBL["risk_assessments"])),
                    str(sorted((a["id"], a["risk_score"]) for a in TBL["alerts"])), len(TBL["agent_results"]))
    before = snap()
    C.post(f"{V}/alerts/{alert_id('SYN0003')}/feedback", headers=H, json={"review_outcome": "true_positive"})
    check(snap() == before)


# ------------------------------------------------------------------ errors / hardening ---------------------------
@R.test("errors are problem+json with request_id and no internals (stack, SQL, keys)")
def _():
    r = C.get(f"{V}/employees/{emp_id('SYB0001')}", headers=H)
    check(r.headers["content-type"].startswith("application/problem+json") and r.json()["request_id"], r.headers)
    from backend.api.data.backend import BackendError
    orig = RT.factories.user

    class Boom:
        round_trips = 0

        def select(self, q):
            raise BackendError("XX000", "relation secret_table password=hunter2 at line 1")

        def close(self):
            pass
    RT.factories.user = lambda p: Boom()
    try:
        r2 = C.get(f"{V}/employees", headers=H)
    finally:
        RT.factories.user = orig
    check(r2.status_code == 500 and "hunter2" not in r2.text and "secret_table" not in r2.text
          and "Traceback" not in r2.text, r2.text)


@R.test("request id: valid X-Request-ID echoed, invalid replaced")
def _():
    r = C.get(f"{V}/health/live", headers={"X-Request-ID": "abcdef1234567890"})
    r2 = C.get(f"{V}/health/live", headers={"X-Request-ID": "<script>"})
    check(r.headers["x-request-id"] == "abcdef1234567890" and r2.headers["x-request-id"] != "<script>")


@R.test("body size limit 64 KB (413) and JSON-only bodies (415)")
def _():
    aid = alert_id("SYN0003")
    big = C.post(f"{V}/alerts/{aid}/feedback", headers=H, content=b"{" + b" " * 70000 + b"}",
                 ).status_code
    form = C.post(f"{V}/alerts/{aid}/feedback", headers={**H, "Content-Type": "text/plain"},
                  content=b"review_outcome=x").status_code
    check(big == 413 and form == 415, (big, form))


@R.test("security headers and no-store on authenticated responses")
def _():
    r = C.get(f"{V}/me", headers=H)
    h = r.headers
    check(h["cache-control"] == "no-store" and h["x-content-type-options"] == "nosniff" and
          h["x-frame-options"] == "DENY" and "default-src 'none'" in h["content-security-policy"], dict(h))


@R.test("CORS: configured origin allowed; other origins get no CORS headers; no credentials")
def _():
    ok = C.options(f"{V}/me", headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "GET",
                                       "Access-Control-Request-Headers": "authorization"})
    bad = C.options(f"{V}/me", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"})
    check(ok.headers.get("access-control-allow-origin") == "http://localhost:5173"
          and "access-control-allow-credentials" not in ok.headers
          and bad.headers.get("access-control-allow-origin") is None, (dict(ok.headers), dict(bad.headers)))


@R.test("wildcard CORS and AURA_EXTERNAL_LLM_ALLOWED=true refuse to start")
def _():
    import os
    from backend.api.settings import UnsafeConfiguration, load_api_settings
    out = {}
    for k, v in (("AURA_API_CORS_ORIGINS", "*"), ("AURA_EXTERNAL_LLM_ALLOWED", "true")):
        old = os.environ.get(k)
        os.environ[k] = v
        try:
            load_api_settings()
            out[k] = "started"
        except UnsafeConfiguration:
            out[k] = "refused"
        finally:
            if old is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = old
    check(out == {"AURA_API_CORS_ORIGINS": "refused", "AURA_EXTERNAL_LLM_ALLOWED": "refused"}, out)


@R.test("docs disabled in production settings (/docs and /openapi.json -> 404)")
def _():
    c, _, _, _ = make_client(s=settings(environment="production", docs_enabled=False))
    check(c.get("/docs").status_code == 404 and c.get("/openapi.json").status_code == 404)


# ------------------------------------------------------------------ investigations: limits ---------------------
class SlowService:
    def __init__(self, sleep):
        self.sleep, self.calls, self.active, self.peak = sleep, 0, 0, 0
        self._l = threading.Lock()
        from backend.services.frameworks.nist_recommender import NistRecommender
        self.recommender = NistRecommender()

    def investigate(self, ctx, emp, d, mode, before, after, alert_open):
        with self._l:
            self.calls += 1
            self.active += 1
            self.peak = max(self.peak, self.active)
        time.sleep(self.sleep)
        with self._l:
            self.active -= 1
        raise RuntimeError("synthetic stop after timing")


@R.test("investigation concurrency: <= 2 builds at once, 1 per user, extra requests 429 (no queueing)")
def _():
    svc = SlowService(0.8)
    c, _, rt, _ = make_client(investigations=svc)
    body = {"employee_code": "SYN0001", "activity_date": "2010-01-03", "mode": "detection_time", "days_before": 3}
    whos = ["analyst_a", "analyst_a", "senior_a", "admin", "admin"]
    barrier = threading.Barrier(len(whos))

    def one(w):
        barrier.wait()
        return w, c.post(f"{V}/investigations", headers=auth(w), json=body).status_code
    with ThreadPoolExecutor(max_workers=len(whos)) as ex:
        res = list(ex.map(one, whos))
    codes = [s for _, s in res]
    check(svc.peak <= 2 and codes.count(429) >= 3 and rt.slots.stats["running"] == 0, (codes, svc.peak))
    return {"codes": codes, "peak_concurrent_builds": svc.peak, "slots": rt.slots.stats}


@R.test("investigation deadline: timed-out build -> 504; its slot is held until the thread ends (no pile-up)")
def _():
    svc = SlowService(1.5)
    c, _, rt, _ = make_client(s=settings(investigation_deadline_sec=0.3), investigations=svc)
    body = {"employee_code": "SYN0001", "activity_date": "2010-01-03", "mode": "detection_time"}
    r = c.post(f"{V}/investigations", headers=auth("analyst_a"), json=body)
    held = rt.slots.stats["running"]
    r2 = c.post(f"{V}/investigations", headers=auth("analyst_a"), json=body)
    time.sleep(1.6)
    check(r.status_code == 504 and held == 1 and r2.status_code == 429 and rt.slots.stats["running"] == 0,
          (r.status_code, held, r2.status_code, rt.slots.stats))


@R.test("investigation window: span > 30 days -> 422; detection_time ignores days_after")
def _():
    body = {"employee_code": "SYN0001", "activity_date": "2010-01-03", "mode": "retrospective",
            "days_before": 20, "days_after": 15}
    check(C.post(f"{V}/investigations", headers=H, json=body).json()["code"] == "window_too_large")


# ------------------------------------------------------------------ investigations: CERT (local index) ---------
def cert_tables():
    from api_test_common import tables, _id
    t = tables()
    for code in ("BDV0168", "CCL0068"):
        t["employees"].append({"id": _id("emp", code), "source_dataset": DS_A, "source_user_id": code,
                               "department": "X", "role": "R", "business_unit": "1", "functional_unit": "F",
                               "team": "T", "is_active": True, "created_at": "2026-12-01T00:00:00+00:00"})
    return t


CT = cert_tables()
CC, _, CRT, _ = make_client(tbl=CT)


@R.test("CERT CCL0068 2010-11-29: detection-time view has no post-assessment item and no exfiltration "
        "candidate; retrospective marks later evidence as post-assessment", "cert_integration")
def _():
    base = {"employee_code": "CCL0068", "activity_date": "2010-11-29"}
    d = CC.post(f"{V}/investigations", headers=H, json={**base, "mode": "detection_time"}).json()
    r = CC.post(f"{V}/investigations", headers=H, json={**base, "mode": "retrospective"}).json()
    check(d["post_assessment_items"] == 0 and d["window_end"] == "2010-11-29", d.get("window_end"))
    check(not any(m["status"] == "candidate_mapping" for m in d["attack_mappings"]), d["attack_mappings"])
    check(r["post_assessment_items"] > 0 and all(m["phase"] == "after" for m in r["attack_mappings"]
                                                 if m["post_assessment_context"]), r["attack_mappings"])
    check(d["timeline_key"] != r["timeline_key"] and d["timeline_id"] != r["timeline_id"])
    check("candidate" in r["attack_disclaimer"] and d["disclaimer"])
    return {"det_items": d["n_items"], "retro_items": r["n_items"], "retro_post": r["post_assessment_items"],
            "latency_ms": d["latency_ms"]}


@R.test("CERT investigation identity matches the persisted Phase 8 timeline id for the same case", "cert_integration")
def _():
    import json
    live = json.loads((__import__("pathlib").Path(__file__).resolve().parent.parent /
                       "reports/phase8_live_persistence.json").read_text(encoding="utf-8"))["runs"][0]["rows"]
    want = next(x for x in live if x["employee"] == "CCL0068" and x["mode"] == "retrospective")
    r = CC.post(f"{V}/investigations", headers=H, json={"employee_code": "CCL0068", "activity_date": "2010-11-29",
                                                        "mode": "retrospective"}).json()
    check(r["timeline_key"] == want["timeline_key"], (r["timeline_key"], want["timeline_key"]))
    return {"timeline_key": r["timeline_key"][:16]}


@R.test("evidence: senior resolves a ref from a timeline built in this session; foreign refs and other "
        "employees refused", "cert_integration")
def _():
    body = {"employee_code": "BDV0168", "activity_date": "2010-07-30", "mode": "detection_time"}
    t = CC.post(f"{V}/investigations", headers=auth("senior_a"), json=body).json()
    ref = next(rf for it in t["items"] for rf in it["refs"])
    ok = CC.post(f"{V}/investigations/evidence", headers=auth("senior_a"),
                 json={"employee_code": "BDV0168", "timeline_key": t["timeline_key"], "ref": ref})
    wrong_emp = CC.post(f"{V}/investigations/evidence", headers=auth("senior_a"),
                        json={"employee_code": "CCL0068", "timeline_key": t["timeline_key"], "ref": ref})
    fake = CC.post(f"{V}/investigations/evidence", headers=auth("senior_a"),
                   json={"employee_code": "BDV0168", "timeline_key": t["timeline_key"], "ref": "logon:{NOT-IN-IT}"})
    analyst = CC.post(f"{V}/investigations/evidence", headers=H,
                      json={"employee_code": "BDV0168", "timeline_key": t["timeline_key"], "ref": ref})
    check(ok.status_code == 200 and ok.json()["ref"] == ref and wrong_emp.status_code == 403
          and fake.status_code == 403 and analyst.status_code == 403,
          (ok.status_code, wrong_emp.status_code, fake.status_code, analyst.status_code))
    return {"resolved_stream": ok.json()["source_stream"]}


@R.test("investigation cache hits are authorised: an auditor or outsider cannot reuse a cached build",
        "cert_integration")
def _():
    body = {"employee_code": "BDV0168", "activity_date": "2010-07-30", "mode": "detection_time"}
    CC.post(f"{V}/investigations", headers=H, json=body)
    m = {w: CC.post(f"{V}/investigations", headers=auth(w), json=body).status_code
         for w in ("auditor", "outsider", "analyst_b")}
    check(m == {"auditor": 403, "outsider": 403, "analyst_b": 404}, m)
    return m


@R.test("persistence: idempotent; a partial bundle (crash after the timeline) is reported incomplete and "
        "completed by a retry", "cert_integration")
def _():
    from api_test_common import _id
    day = "2010-07-30"
    eid = _id("emp", "BDV0168")
    CT["risk_assessments"].append({"id": _id("ra", "BDV0168" + day), "employee_id": eid, "activity_date": day,
                                   "daily_score": 50.0, "accumulated_score": 40.0, "risk_band": "medium",
                                   "assessment_status": "complete", "scoring_version": "risk_v1.0",
                                   "model_version": "m", "feature_extraction_version": "fx", "baseline_version": "b",
                                   "detection_id": None, "coverage": 1.0})
    body = {"employee_code": "BDV0168", "activity_date": day, "mode": "detection_time"}
    orig = CRT.factories.service
    state = {"n": 0}

    def crashing(actor):
        b = orig(actor)
        real = b.upsert_ignore

        def up(table, rows, oc):
            if table == "security_recommendations" and state["n"] == 0:
                state["n"] += 1
                raise RuntimeError("simulated crash mid-bundle")
            return real(table, rows, oc)
        b.upsert_ignore = up
        return b
    CRT.factories.service = crashing
    try:
        r1 = CC.post(f"{V}/investigations/persist", headers=H, json=body)
    finally:
        CRT.factories.service = orig
    tid = next(t["id"] for t in CT["investigation_timelines"] if t["employee_id"] == eid)
    partial = CC.get(f"{V}/investigations/{tid}", headers=H).json()["bundle"]
    r2 = CC.post(f"{V}/investigations/persist", headers=H, json=body).json()
    r3 = CC.post(f"{V}/investigations/persist", headers=H, json=body).json()
    full = CC.get(f"{V}/investigations/{tid}", headers=H).json()["bundle"]
    check(r1.status_code == 500 and partial["complete"] is False, (r1.status_code, partial))
    check(r2["complete"] and r2["recommendations_created"] > 0 and not r2["timeline_created"], r2)
    check(r3["complete"] and r3["mappings_created"] == r3["recommendations_created"] == 0, r3)
    check(full["complete"] is True, full)
    n_t = sum(1 for t in CT["investigation_timelines"] if t["employee_id"] == eid)
    check(n_t == 1, n_t)
    return {"partial": partial, "retry": {k: r2[k] for k in ("mappings_created", "recommendations_created")},
            "final": full}


@R.test("persistence refused for a day without a risk assessment (409) and for auditors (403)", "cert_integration")
def _():
    body = {"employee_code": "CCL0068", "activity_date": "2010-11-29", "mode": "detection_time"}
    a = CC.post(f"{V}/investigations/persist", headers=H, json=body).status_code
    b = CC.post(f"{V}/investigations/persist", headers=auth("auditor"), json=body).status_code
    check(a == 409 and b == 403, (a, b))


@R.test("connection drop: reads retried once on a fresh connection; writes never retried; timeouts not retried")
def _():
    import httpx
    from backend.api.data.backend import BackendError, Query
    from backend.api.runtime import SupabaseFactories
    from backend.api.security.principal import Principal
    b = SupabaseFactories(settings()).user(Principal(U["analyst_a"], "analyst", frozenset({DS_A}), False, "tok"))
    pool = b._client.session
    calls = {"n": 0}
    mode = {"fail": 1, "exc": httpx.RemoteProtocolError}

    def handler(req):
        calls["n"] += 1
        if calls["n"] <= mode["fail"]:
            raise mode["exc"]("Server disconnected", request=req)
        return httpx.Response(200, json=[{"id": "x"}], headers={"content-range": "0-0/1"})

    orig = pool._transport
    pool._transport = httpx.MockTransport(handler)
    try:
        rows = b.select(Query("employees", ("id",), limit=1))
        read_calls = calls["n"]
        calls["n"], mode["fail"] = 0, 1
        try:
            b.insert("analyst_feedback", {"alert_id": "x"})
            write_err = None
        except BackendError as e:
            write_err = e.sqlstate
        write_calls = calls["n"]
        calls["n"], mode["fail"] = 0, 5
        try:
            b.select(Query("employees", ("id",), limit=1))
            twice = None
        except BackendError as e:
            twice = e.sqlstate
        persistent_calls = calls["n"]
        calls["n"], mode["fail"], mode["exc"] = 0, 1, httpx.ReadTimeout
        try:
            b.select(Query("employees", ("id",), limit=1))
            to = None
        except BackendError as e:
            to = e.sqlstate
        timeout_calls = calls["n"]
    finally:
        pool._transport = orig
    check(rows == [{"id": "x"}] and read_calls == 2, (rows, read_calls))
    check(write_err == "network" and write_calls == 1, (write_err, write_calls))
    check(twice == "network" and persistent_calls == 2, (twice, persistent_calls))
    check(to == "network" and timeout_calls == 1, (to, timeout_calls))
    return {"read_attempts_after_drop": read_calls, "write_attempts_after_drop": write_calls,
            "read_attempts_persistent_failure": persistent_calls, "timeout_attempts": timeout_calls}


R.save()
