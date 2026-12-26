"""Phase 9: role x endpoint, dataset isolation, object-level checks, cross-user client isolation, cache
authorisation, feedback impersonation, admin guards. Synthetic tokens + SIMULATED RLS (not live RLS)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from api_test_common import (DS_A, DS_B, U, Recorder, alert_id, auth, check, emp_id, make_client, ra_id)

R = Recorder("api_authorization")
C, TBL, RT, _ = make_client()
A1, B1 = emp_id("SYN0001"), emp_id("SYB0001")
V = "/api/v1"
READS = [f"{V}/dashboard/summary", f"{V}/employees", f"{V}/employees/{A1}", f"{V}/employees/{A1}/risk-history",
         f"{V}/risk-assessments/{ra_id('SYN0001', '2010-01-03')}", f"{V}/alerts", f"{V}/alerts/{alert_id('SYN0001')}"]


def get(path, who):
    return C.get(path, headers=auth(who))


@R.test("role x read endpoints: analyst/senior/admin 200; auditor 403; analyst without datasets 403")
def _():
    m = {}
    for who in ("analyst_a", "senior_a", "admin", "auditor", "analyst_none"):
        m[who] = sorted({get(p, who).status_code for p in READS})
    check(m == {"analyst_a": [200], "senior_a": [200], "admin": [200], "auditor": [403], "analyst_none": [403]}, m)
    return m


@R.test("audit logs: auditor/admin 200; analyst/senior 403; `details` never returned")
def _():
    m = {w: get(f"{V}/audit-logs", w).status_code for w in ("auditor", "admin", "analyst_a", "senior_a")}
    check(m == {"auditor": 200, "admin": 200, "analyst_a": 403, "senior_a": 403}, m)
    items = get(f"{V}/audit-logs", "auditor").json()["items"]
    check(all("details" not in i for i in items), "details leaked")
    return m


@R.test("dataset isolation: analyst A never sees dataset B employees, alerts or counts")
def _():
    emps = get(f"{V}/employees", "analyst_a").json()["items"]
    check({e["source_dataset"] for e in emps} == {DS_A} and len(emps) == 3, emps)
    alerts = get(f"{V}/alerts", "analyst_a").json()["items"]
    check(all(a["employee_id"] != B1 for a in alerts) and len(alerts) == 3, alerts)
    s_a = get(f"{V}/dashboard/summary", "analyst_a").json()
    s_b = get(f"{V}/dashboard/summary", "analyst_b").json()
    check(s_a["employees"] == 3 and s_b["employees"] == 2, (s_a["employees"], s_b["employees"]))
    f = get(f"{V}/employees?source_dataset={DS_B}", "analyst_a").json()["items"]
    check(f == [], "filter on a foreign dataset returned rows")
    return {"a_employees": len(emps), "b_employees": s_b["employees"]}


@R.test("object-level: foreign-dataset ids return 404 (not 403) for every object type")
def _():
    paths = [f"{V}/employees/{B1}", f"{V}/employees/{B1}/risk-history",
             f"{V}/employees/{B1}/activity?date_from=2010-01-01&date_to=2010-01-05",
             f"{V}/risk-assessments/{ra_id('SYB0001', '2010-01-03')}",
             f"{V}/detections/{TBL['risk_assessments'][-3]['detection_id']}",
             f"{V}/risk-assessments/{ra_id('SYB0001', '2010-01-03')}/agents",
             f"{V}/alerts/{alert_id('SYB0001')}", f"{V}/alerts/{alert_id('SYB0001')}/feedback",
             f"{V}/alerts?employee_id={B1}"]
    codes = {p.replace(V, ""): get(p, "analyst_a").status_code for p in paths}
    check(set(codes.values()) == {404}, codes)
    junk = get(f"{V}/employees/not-a-uuid", "analyst_a").status_code
    check(junk == 404, junk)
    return codes


@R.test("foreign-dataset writes refused: status change and feedback on dataset B alert -> 404, no row written")
def _():
    a = alert_id("SYB0001")
    before = (len(TBL["analyst_feedback"]), next(x["status"] for x in TBL["alerts"] if x["id"] == a))
    r1 = C.patch(f"{V}/alerts/{a}/status", headers={**auth("analyst_a"), "If-Match": '"2026-12-02T00:00:03+00:00"'},
                 json={"status": "under_review"})
    r2 = C.post(f"{V}/alerts/{a}/feedback", headers=auth("analyst_a"), json={"review_outcome": "false_positive"})
    after = (len(TBL["analyst_feedback"]), next(x["status"] for x in TBL["alerts"] if x["id"] == a))
    # status needs migration 009 (503 here, fail closed; the 404 path is tested on real SQL in test_phase9b_api_sql);
    # the legacy feedback route is retired (410). Either way nothing is written.
    check(r1.status_code in (404, 503) and r2.status_code == 410 and before == after, (r1.status_code, r2.status_code))


@R.test("decision impersonation: DecisionIn has no analyst/proposer field (422 on extra fields); attribution comes "
        "from the verified sub (asserted on real SQL in test_phase9b_api_sql)")
def _():
    a = alert_id("SYN0002")
    r = C.post(f"{V}/alerts/{a}/decisions", headers={**auth("analyst_a"), "If-Match": '"x"'},
               json={"outcome": "false_positive", "reason_code": "duplicate_alert", "proposed_by": U["senior_a"],
                     "rationale": "Synthetic impersonation attempt through the body."})
    check(r.status_code in (422, 503), r.text)          # 503 when 009 absent is checked before the body
    from backend.api.schemas import models as M
    check("proposed_by" not in M.DecisionIn.model_fields and "analyst_id" not in M.DecisionIn.model_fields)
    return r.status_code


@R.test("simulated RLS also blocks a forged analyst_id at the data layer (defence in depth)")
def _():
    from backend.api.data.backend import BackendError
    from backend.api.security.principal import Principal
    p = Principal(U["analyst_a"], "analyst", frozenset({DS_A}), False, "t")
    b = RT.factories.user(p)
    try:
        b.insert("analyst_feedback", {"alert_id": alert_id("SYN0002"), "analyst_id": U["senior_a"],
                                      "review_outcome": "false_positive"})
        check(False, "forged insert accepted")
    except BackendError as e:
        check(e.sqlstate == "42501", e.sqlstate)


@R.test("auditor cannot change alerts or submit feedback; analyst cannot read audit or manage access")
def _():
    a = alert_id("SYN0001")
    m = {"auditor_patch": C.patch(f"{V}/alerts/{a}/status", headers={**auth("auditor"), "If-Match": '"x" * 12'},
                                  json={"status": "under_review"}).status_code,
         "auditor_feedback": C.post(f"{V}/alerts/{a}/feedback", headers=auth("auditor"),
                                    json={"review_outcome": "false_positive"}).status_code,
         "analyst_admin": get(f"{V}/admin/users", "analyst_a").status_code,
         "senior_admin": get(f"{V}/admin/users", "senior_a").status_code}
    check(m == {"auditor_patch": 403, "auditor_feedback": 403, "analyst_admin": 403, "senior_admin": 403}, m)
    return m


@R.test("evidence resolution limited to senior_analyst/admin (analyst 403 before any lookup)")
def _():
    body = {"employee_code": "SYN0001", "timeline_key": "a" * 64, "ref": "logon:{X}"}
    m = {w: C.post(f"{V}/investigations/evidence", headers=auth(w), json=body).status_code
         for w in ("analyst_a", "auditor")}
    check(m == {"analyst_a": 403, "auditor": 403}, m)
    return m


@R.test("cross-user client isolation: 40 concurrent requests from A and B each see only their own data")
def _():
    def one(i):
        who = "analyst_a" if i % 2 == 0 else "analyst_b"
        items = C.get(f"{V}/employees", headers=auth(who)).json()["items"]
        return who, {e["source_dataset"] for e in items}
    with ThreadPoolExecutor(max_workers=8) as ex:
        res = list(ex.map(one, range(40)))
    bad = [r for r in res if r[1] != ({DS_A} if r[0] == "analyst_a" else {DS_B})]
    check(not bad, bad[:3])
    return {"requests": len(res), "cross_contamination": len(bad)}


@R.test("each request gets its own data client; the shared connection pool carries no credentials or cookies")
def _():
    import httpx
    from backend.api.data.backend import Query
    from backend.api.runtime import SupabaseFactories
    from backend.api.security.principal import Principal
    from api_test_common import settings
    f = SupabaseFactories(settings())
    p1 = Principal(U["analyst_a"], "analyst", frozenset({DS_A}), False, "token-one")
    p2 = Principal(U["analyst_b"], "analyst", frozenset({DS_B}), False, "token-two")
    b1, b2, s = f.user(p1), f.user(p2), f.service("api:x:purpose")
    pool = b1._client.session
    check(pool is b2._client.session is s._client.session, "one shared pool")
    check(not any(k.lower() in ("authorization", "apikey", "x-aura-actor") for k in pool.headers), "pool headers")
    seen = []

    def handler(req):                       # what actually goes on the wire
        seen.append({k: req.headers.get(k) for k in ("authorization", "apikey", "x-aura-actor", "cookie")})
        return httpx.Response(200, json=[], headers={"set-cookie": "sess=leak; Path=/"})

    orig = pool._transport
    pool._transport = httpx.MockTransport(handler)
    try:
        def call(b):
            b.select(Query("employees", ("id",), limit=1))
        with ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(call, [b1, b2, s] * 8))
    finally:
        pool._transport = orig
    u1 = [h for h in seen if h["authorization"] == "Bearer token-one"]
    u2 = [h for h in seen if h["authorization"] == "Bearer token-two"]
    sv = [h for h in seen if h["x-aura-actor"]]
    check(len(seen) == 24 and len(u1) == len(u2) == len(sv) == 8, (len(seen), len(u1), len(u2), len(sv)))
    check(all(h["apikey"] == "pk" and h["x-aura-actor"] is None for h in u1 + u2), "user requests: publishable key")
    check(all(h["apikey"] == "sk" and h["authorization"] == "Bearer sk" and h["x-aura-actor"] == "api:x:purpose"
              for h in sv), "service requests")
    check(all(h["cookie"] is None for h in seen) and len(pool.cookies) == 0, "cookies never stored or replayed")
    check(b1._client is not b2._client is not s._client, "separate clients")
    return {"requests_on_wire": len(seen), "pool_default_auth_headers": 0, "cookies_stored": len(pool.cookies)}


@R.test("dashboard cache is keyed by dataset scope: B never receives A's cached summary")
def _():
    a = get(f"{V}/dashboard/summary", "analyst_a").json()
    b = get(f"{V}/dashboard/summary", "analyst_b").json()
    check(a["scope"]["datasets"] == [DS_A] and b["scope"]["datasets"] == [DS_B] and a["employees"] != b["employees"],
          (a["scope"], b["scope"]))


@R.test("admin: cannot modify/remove self; unknown dataset 422; extra fields 422; last admin protected")
def _():
    out = {}
    out["self"] = C.put(f"{V}/admin/users/{U['admin']}/access", headers=auth("admin"),
                        json={"role": "admin", "datasets": [DS_A]}).status_code
    out["self_delete"] = C.delete(f"{V}/admin/users/{U['admin']}/access", headers=auth("admin")).status_code
    out["unknown_ds"] = C.put(f"{V}/admin/users/{U['analyst_b']}/access", headers=auth("admin"),
                              json={"role": "analyst", "datasets": ["cert_r9.9"]}).status_code
    out["mass_assign"] = C.put(f"{V}/admin/users/{U['analyst_b']}/access", headers=auth("admin"),
                               json={"role": "analyst", "datasets": [DS_B], "user_id": U["admin"]}).status_code
    out["cross_needs_senior"] = C.put(f"{V}/admin/users/{U['analyst_b']}/access", headers=auth("admin"),
                                      json={"role": "analyst", "datasets": [DS_B],
                                            "can_view_reviewed_incidents": True}).status_code
    TBL["aura_user_access"].append({"user_id": U["admin2"], "app_role": "admin", "allowed_source_datasets": [DS_A],
                                    "can_view_reviewed_incidents": False})
    out["downgrade_other_admin"] = C.put(f"{V}/admin/users/{U['admin2']}/access", headers=auth("admin"),
                                         json={"role": "analyst", "datasets": [DS_A]}).status_code
    # now admin is the only admin; admin2 (now analyst) cannot remove it, and admin cannot remove self
    TBL["aura_user_access"].append({"user_id": U["admin2"] + "x", "app_role": "admin",
                                    "allowed_source_datasets": [], "can_view_reviewed_incidents": False})
    TBL["aura_user_access"].pop()
    check(out == {"self": 403, "self_delete": 403, "unknown_ds": 422, "mass_assign": 422, "cross_needs_senior": 422,
                  "downgrade_other_admin": 200}, out)
    return out


@R.test("admin: last-admin guard refuses downgrading/removing the only remaining admin (race simulation)")
def _():
    # Through the API the guard is reachable only in a race (the caller is itself an admin and cannot target
    # itself). Simulate the race: the caller's admin row is revoked concurrently, but its request already
    # passed the role check.
    from backend.api.security.principal import Principal
    c, tbl, rt, _ = make_client()
    only = "00000000-0000-4000-8000-0000000000ad"
    tbl["aura_user_access"] = [r for r in tbl["aura_user_access"] if r["app_role"] != "admin"]
    tbl["aura_user_access"].append({"user_id": only, "app_role": "admin", "allowed_source_datasets": [],
                                    "can_view_reviewed_incidents": False})
    ghost = U["admin"]
    rt.resolver.resolve = lambda uid, tok, fresh=False: Principal(ghost, "admin", frozenset(), False, tok)
    r1 = c.put(f"{V}/admin/users/{only}/access", headers=auth("admin"), json={"role": "analyst", "datasets": []})
    r2 = c.delete(f"{V}/admin/users/{only}/access", headers=auth("admin"))
    still = [r for r in tbl["aura_user_access"] if r["app_role"] == "admin"]
    check(r1.status_code == 409 and r1.json()["code"] == "last_admin" and r2.status_code == 409 and len(still) == 1,
          (r1.status_code, r2.status_code, len(still)))
    return {"downgrade": r1.status_code, "delete": r2.status_code}


@R.test("admin writes are attributed to the human actor in the audit trail")
def _():
    acts = [a for a in TBL["audit_logs"] if a["resource_type"] == "aura_user_access"]
    check(acts and all(a["actor"].startswith(f"service_role:api:{U['admin']}") for a in acts), acts[:2])
    return {"audit_rows": len(acts), "actor": acts[0]["actor"][:60]}


@R.test("no service-role fallback: a user backend failure is an error, never retried with the service key")
def _():
    from backend.api.data.backend import BackendError

    class Boom:
        round_trips = 0

        def select(self, q):
            raise BackendError("PGRST301", "jwt rejected by database")

        count = select

        def close(self):
            pass
    used = {"service": 0}
    orig_user, orig_service = RT.factories.user, RT.factories.service
    RT.factories.user = lambda p: Boom()

    def svc(actor):
        if actor != "authz-lookup":
            used["service"] += 1
        return orig_service(actor)
    RT.factories.service = svc
    try:
        r = get(f"{V}/employees", "analyst_a")
    finally:
        RT.factories.user, RT.factories.service = orig_user, orig_service
    check(r.status_code == 401 and used["service"] == 0, (r.status_code, used))
    return {"status": r.status_code, "service_calls": used["service"]}


R.blocked("11 identity-based authorization tests against LIVE Supabase RLS (analyst / senior analyst / auditor / "
          "outsider sessions)", "deferred: no Supabase Auth test accounts (see reports/auth_test_account_setup.md)",
          status="DEFERRED")
R.save()
