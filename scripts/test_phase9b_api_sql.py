"""Phase 9b: API integration tests against the REAL migration 009 SQL (local throwaway PostgreSQL 17).

Layers exercised end-to-end, per request: locally minted ES256 token -> API JWT verification -> fresh permission
lookup (service backend) -> routers -> PsqlBackend executing the request like PostgREST (one transaction,
`authenticated` role, request.jwt.claims) -> RLS, grants, triggers and the 009 RPCs.

Categories (recorded per test):
  http_sql_local  HTTP request through the API onto real 009 SQL (local stand-in identities, no PostgREST)
  sql_local       direct "PostgREST-style" SQL as a user / service role, bypassing the API
  synthetic_unit  pure Python (no database)
None of these is a Supabase test or a real signed-in-user test; those are deferred (see deployment checklist).

Usage: venv/Scripts/python.exe scripts/test_phase9b_api_sql.py [--port 55449]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from api_test_common import JwksStub, Recorder, auth, check, settings  # noqa: E402  (sets AURA_API_AUTOLOAD=0)

from fastapi.testclient import TestClient  # noqa: E402

from backend.api.data.backend import BackendError, Query  # noqa: E402
from backend.api.main import create_app  # noqa: E402
from backend.api.runtime import MemoryFactories, build_runtime  # noqa: E402
from backend.api.schema_check import EXPECTED, evaluate  # noqa: E402
from backend.services.feedback import eligibility as E  # noqa: E402
from backend.services.feedback.analytics import to_decision  # noqa: E402
from backend.services.feedback.canonical import candidate_config_from_row, config_sha256  # noqa: E402
from local_sql_harness import LocalPg, LocalSqlFactories, PsqlBackend  # noqa: E402
from phase9b_fixtures import DS_A, EMP, alert_id, day, det_id, ra_id, risk_v1_row, seed_sql, uid  # noqa: E402

RESULTS = ROOT / "reports" / "phase9b_test_results.json"
V = "/api/v1"
R = Recorder("phase9b_api_sql", results=RESULTS)
ERRORS: list[dict] = []          # every error body returned by the API in this run (sanitisation check)
LEAK_RX = re.compile(r"(ERROR:|SQLSTATE|aura_[a-z_]+\(|public\.|violates|Traceback|postgres|relation \"|"
                     r"permission denied for|duplicate key|\bline \d+\b|pg_)", re.I)


def H(name, **kw):
    return auth(uid(name), **kw)


class Client:
    """TestClient wrapper that keeps every error body for the sanitisation test."""

    def __init__(self, c):
        self.c = c

    def __getattr__(self, m):
        f = getattr(self.c, m)

        def call(*a, **kw):
            r = f(*a, **kw)
            if r.status_code >= 400:
                try:
                    ERRORS.append({"path": a[0] if a else "", "status": r.status_code, "body": r.json()})
                except ValueError:
                    ERRORS.append({"path": a[0] if a else "", "status": r.status_code, "body": r.text})
            return r
        return call


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=55449)
    args = ap.parse_args()
    t0 = time.time()
    pg = LocalPg(args.port)
    try:
        pg.start()
        pg.must(seed_sql(), "seed (pre-009, representative)")
        info = pg.apply_009()
        svc = PsqlBackend(pg, "service", actor="test-harness")
        report = svc.rpc("aura_feedback_schema_report", {})
        # line-ending forms of each reviewed body, computed by PostgreSQL from the actual prosrc: the deployed report
        # hashes raw prosrc, whose line endings depend on the SQL client (Supabase SQL Editor on Windows: CRLF)
        variants = pg.must(
            "select p.oid::regprocedure::text || '|' || md5(replace(p.prosrc, chr(13), '')) || '|' || "
            "md5(replace(replace(p.prosrc, chr(13), ''), chr(10), chr(13) || chr(10))) "
            "from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname = 'public' "
            "and (p.proname like 'aura\\_%' or p.proname in ('match_reviewed_incidents', 'match_behavioral_memory')) "
            "and p.proname <> 'aura_feedback_schema_report';", "body md5 line-ending variants")
        functions = {k: dict(v) for k, v in report["functions"].items()}
        for line in variants.splitlines():
            sig, md5_lf, md5_crlf = line.rsplit("|", 2)
            if sig in functions:
                functions[sig].update(body_md5_lf=md5_lf, body_md5_crlf=md5_crlf)
        check(all("body_md5_lf" in f for f in functions.values()), "every function has line-ending variants")
        EXPECTED.write_text(json.dumps({"generated": datetime.now(timezone.utc).isoformat(), "migration_009_sha256":
                                        info["sha256"], "functions": functions,
                                        "harness_type_substitutions": [["real[]", "extensions.vector"]],
                                        "effective_privileges": report["effective_privileges"],
                                        "config_publication_frozen": report["config_publication_frozen"],
                                        "status_maintenance_guard": report.get("status_maintenance_guard"),
                                        "n_templates": report["n_templates"], "tables": report["tables"],
                                        "policies": report["policies"]}, indent=1), encoding="utf-8")
        s = settings()
        rt = build_runtime(s, factories=LocalSqlFactories(pg), jwks_fetch=JwksStub())
        C = Client(TestClient(create_app(s, rt), raise_server_exceptions=False))
        run_tests(C, pg, svc, rt)
    finally:
        pg.stop()
    c = R.save({"environment": "throwaway PostgreSQL 17 cluster; 001-008 (002/003 real[] vector stand-in) + exact 009 "
                               "file; API with locally minted ES256 tokens; PsqlBackend emulating PostgREST",
                "migration_009_sha256": info["sha256"], "psql_calls": PsqlBackend.calls,
                "elapsed_sec": round(time.time() - t0, 1)})
    sys.exit(1 if c["FAIL"] else 0)


def run_tests(C, pg, svc, rt):  # noqa: C901 - one linear scenario
    st = {}

    def sql(q):
        ok, out = pg.psql(q)
        if not ok:
            raise AssertionError(out[-400:])
        return out.strip()

    def user(name, **kw):
        return PsqlBackend(pg, "user", uid=uid(name), **kw)

    def err(fn):
        try:
            fn()
            return "OK"
        except BackendError as e:
            return e.sqlstate

    def alert(aid, who="analyst_a"):
        r = C.get(f"{V}/alerts/{aid}", headers=H(who))
        check(r.status_code == 200, (r.status_code, r.text[:200]))
        return r.json(), r.headers["etag"]

    def decide(aid, who, body, etag=None, key=None):
        h = H(who)
        if etag:
            h["If-Match"] = etag
        if key:
            h["Idempotency-Key"] = key
        return C.post(f"{V}/alerts/{aid}/decisions", headers=h, json=body)

    def ref(t, i):
        return {"type": t, "id": i}

    def daf_id(emp, n):
        return sql(f"select id from daily_activity_features where employee_id='{EMP[emp][0]}' "
                   f"and activity_date='{day(n)}' and feature_extraction_version='fx1';")

    TP_ESC = {"outcome": "true_positive", "reason_code": "policy_violation_confirmed", "target_status": "escalated",
              "rationale": "Synthetic: corroborated removable-media copies outside approved work."}

    # ------------------------------------------------------------------ readiness / schema compatibility -----
    @R.test("readiness reports schema_009=ok when the deployed functions match the reviewed manifest", "http_sql_local")
    def _():
        r = C.get(f"{V}/health/ready").json()
        check(r["checks"]["schema_009"] == "ok" and r["status"] == "ok", r)
        return r["checks"]

    @R.test("without migration 009 the Phase 9b API fails closed: 503 schema_not_ready, no legacy fallback")
    def _():
        from api_test_common import tables
        s2 = settings()
        rt2 = build_runtime(s2, factories=MemoryFactories(tables()), jwks_fetch=JwksStub())
        c2 = TestClient(create_app(s2, rt2), raise_server_exceptions=False)
        ready = c2.get(f"{V}/health/ready").json()
        aid = "00000000-0000-4000-8000-000000000001"
        hm = auth("analyst_a")                      # a user of the in-memory store (api_test_common)
        codes = {"submit": c2.post(f"{V}/alerts/{aid}/decisions", headers=hm, json={}).status_code,
                 "status": c2.patch(f"{V}/alerts/{aid}/status", headers={**hm, "If-Match": '"2010-01-01T00:00:00"'},
                                    json={"status": "under_review"}).json().get("code"),
                 "queue": c2.get(f"{V}/review-queues/open_alerts", headers=hm).json().get("code"),
                 "legacy_feedback": c2.post(f"{V}/alerts/{aid}/feedback", headers=hm, json={}).status_code}
        check(ready["checks"]["schema_009"] == "missing" and ready["status"] == "degraded", ready)
        check(codes == {"submit": 503, "status": "schema_not_ready", "queue": "schema_not_ready",
                        "legacy_feedback": 410}, codes)
        return codes

    @R.test("schema check: open privilege, missing RPC, missing guard and changed function body are all blocking")
    def _():
        rep = svc.rpc("aura_feedback_schema_report", {})
        base = evaluate(rep, environment="local_harness")
        bad_priv = evaluate(environment="local_harness", report={**rep, "effective_privileges": {**rep["effective_privileges"],
                                                             "authenticated_alerts_update_any_column": True}})
        no_rpc = evaluate(environment="local_harness", report={**rep, "functions": {k: v for k, v in rep["functions"].items()
                                                if not k.startswith("aura_submit_decision")}})
        f2 = dict(rep["functions"])
        k = next(x for x in f2 if x.startswith("aura_review_decision"))
        f2[k] = {**f2[k], "body_md5": "0" * 32}
        drift = evaluate(environment="local_harness", report={**rep, "functions": f2})
        no_guard = evaluate(environment="local_harness", report={**rep, "status_maintenance_guard": False})
        check(base["status"] == "ok" and bad_priv["status"] == "incompatible" and no_rpc["status"] == "incompatible"
              and drift["status"] == "drift" and no_guard["status"] == "incompatible", (base, bad_priv, drift, no_guard))
        return {"ok": base["status"], "open_privilege": bad_priv["problems"][:1], "drift": drift["drift"][:1]}

    # ------------------------------------------------------------------ routine decision ---------------------
    a2 = alert_id("EA1", 2)

    @R.test("routine decision: one analyst, effective immediately, alert closed, history + feedback attributed",
            "http_sql_local")
    def _():
        _, et = alert(a2)
        r = decide(a2, "analyst_a", {"outcome": "false_positive", "reason_code": "expected_job_duty",
                                     "target_status": "closed_benign",
                                     "rationale": "Synthetic: activity matches documented job duties.",
                                     "evidence_refs": [ref("risk_assessment", ra_id("EA1", 2))]}, et)
        b = r.json()
        check(r.status_code == 201 and b["state"] == "effective" and b["decision_kind"] == "routine"
              and b["alert_status"] == "closed_benign" and r.headers.get("etag") == b["etag"], b)
        h = C.get(f"{V}/alerts/{a2}/history", headers=H("analyst_a2")).json()
        moves = [(e["from_status"], e["to_status"], e["via"]) for e in h["status_events"]]
        fb = C.get(f"{V}/alerts/{a2}/feedback", headers=H("analyst_a")).json()
        check(moves == [("open", "under_review", "decision"), ("under_review", "closed_benign", "decision")], moves)
        check(len(fb) == 1 and fb[0]["analyst_id"] == uid("analyst_a") and h["decisions"][0]["in_force"], fb)
        st["routine_decision"] = b["decision_id"]
        return {"moves": moves}

    a4 = alert_id("EA1", 4)

    @R.test("validation: missing/short rationale, wrong reason code, outcome/target mismatch -> 422; "
            "no If-Match -> 428; stale ETag -> 412 (from the database)", "http_sql_local")
    def _():
        _, et = alert(a4)
        base = {"outcome": "benign_explained", "reason_code": "legitimate_project_work",
                "rationale": "Synthetic: approved project work, see ticket."}
        res = {"no_rationale": decide(a4, "analyst_a", {k: v for k, v in base.items() if k != "rationale"}, et),
               "short": decide(a4, "analyst_a", {**base, "rationale": "too short"}, et),
               "reason": decide(a4, "analyst_a", {**base, "reason_code": "expected_job_duty"}, et),
               "target": decide(a4, "analyst_a", {**base, "target_status": "escalated"}, et),
               "no_if_match": decide(a4, "analyst_a", base),
               "stale": decide(a4, "analyst_a", base, '"2010-01-01T00:00:00+00:00"')}
        got = {k: (v.status_code, v.json().get("code")) for k, v in res.items()}
        check(got == {"no_rationale": (422, "validation_failed"), "short": (422, "validation_failed"),
                      "reason": (422, "invalid_reason_code"), "target": (422, "invalid_outcome_target"),
                      "no_if_match": (428, "if_match_required"), "stale": (412, "precondition_failed")}, got)
        return got

    @R.test("idempotency: same key replays (200, same decision, no ETag needed); same key + other content -> 409",
            "http_sql_local")
    def _():
        _, et = alert(a4)
        body = {"outcome": "benign_explained", "reason_code": "legitimate_project_work",
                "rationale": "Synthetic: approved project work, see ticket.",
                "evidence_refs": [ref("daily_features", daf_id("EA1", 4))]}
        r1 = decide(a4, "analyst_a", body, et, key="idem-key-0001")
        r2 = decide(a4, "analyst_a", body, key="idem-key-0001")
        r3 = decide(a4, "analyst_a", {**body, "rationale": body["rationale"] + " (changed)"}, key="idem-key-0001")
        n = sql(f"select count(*) from alert_decisions where alert_id='{a4}';")
        check(r1.status_code == 201 and r2.status_code == 200 and r2.json()["replayed"] is True
              and r2.json()["decision_id"] == r1.json()["decision_id"] and n == "1", (r1.text, r2.text, n))
        check(r3.status_code == 409 and r3.json()["code"] == "workflow_conflict", r3.text)
        st["a4_decision"] = r1.json()["decision_id"]
        return {"first": r1.status_code, "replay": r2.status_code, "conflict": r3.status_code}

    @R.test("concurrent identical idempotency keys: exactly one decision, the other call is a replay",
            "http_sql_local")
    def _():
        a = alert_id("EA2", 4)
        _, et = alert(a)
        body = {"outcome": "false_positive", "reason_code": "duplicate_alert",
                "rationale": "Synthetic: duplicate of an alert already reviewed today."}
        with ThreadPoolExecutor(4) as ex:
            rs = list(ex.map(lambda _: decide(a, "analyst_a", body, et, key="idem-race-0001"), range(4)))
        codes = sorted(r.status_code for r in rs)
        ids = {r.json().get("decision_id") for r in rs if r.status_code in (200, 201)}
        n = sql(f"select count(*) from alert_decisions where alert_id='{a}';")
        check(codes.count(201) == 1 and n == "1" and len(ids) == 1, (codes, n, [r.text[:120] for r in rs]))
        return {"codes": codes}

    @R.test("revoked access: idempotent replay is refused by the API (404) and by the database itself (42501)",
            "http_sql_local")
    def _():
        a = alert_id("EA2", 2)
        _, et = alert(a, "revocable")
        body = {"outcome": "false_positive", "reason_code": "expected_job_duty",
                "rationale": "Synthetic: matches the documented on-call rota."}
        r1 = decide(a, "revocable", body, et, key="idem-revoke-01")
        sql(f"update aura_user_access set allowed_source_datasets='{{}}' where user_id='{uid('revocable')}';")
        r2 = decide(a, "revocable", body, key="idem-revoke-01")
        db = err(lambda: user("revocable").rpc("aura_submit_decision", {
            "p_alert_id": a, "p_expected_updated_at": None, "p_outcome": body["outcome"],
            "p_reason_code": body["reason_code"], "p_rationale": body["rationale"], "p_target_status": None,
            "p_evidence_refs": [], "p_supersedes": None, "p_idempotency_key": "idem-revoke-01"}))
        check(r1.status_code == 201 and r2.status_code in (403, 404) and db == "42501", (r1.text, r2.text, db))
        return {"api": r2.status_code, "db": db}

    # ------------------------------------------------------------------ status endpoint ----------------------
    a6 = alert_id("EA1", 6)

    @R.test("PATCH status: closing via status -> 409 structured_decision_required; open<->under_review via RPC",
            "http_sql_local")
    def _():
        _, et = alert(a6)
        r1 = C.patch(f"{V}/alerts/{a6}/status", headers={**H("analyst_a"), "If-Match": et},
                     json={"status": "dismissed"})
        r2 = C.patch(f"{V}/alerts/{a6}/status", headers={**H("analyst_a"), "If-Match": et},
                     json={"status": "under_review"})
        r3 = C.patch(f"{V}/alerts/{a6}/status", headers={**H("analyst_a"), "If-Match": r2.headers.get("etag", "")},
                     json={"status": "open"})
        r4 = C.patch(f"{V}/alerts/{a6}/status", headers={**H("analyst_a"), "If-Match": et},
                     json={"status": "under_review"})
        check(r1.status_code == 409 and r1.json()["code"] == "structured_decision_required"
              and "dismissed" in r1.json()["decision_targets"], r1.text)
        check(r2.status_code == 200 and r2.json()["status"] == "under_review" and r3.status_code == 200, (r2.text, r3.text))
        check(r4.status_code == 412, r4.text)                  # stale ETag after the two changes
        return {"closing": r1.json()["code"], "stale": r4.status_code}

    @R.test("reopening a closed alert: analyst refused; senior needs a rationale; reopening suspends the label",
            "http_sql_local")
    def _():
        _, et = alert(a2)
        r1 = C.patch(f"{V}/alerts/{a2}/status", headers={**H("analyst_a"), "If-Match": et},
                     json={"status": "under_review"})
        r2 = C.patch(f"{V}/alerts/{a2}/status", headers={**H("senior_a"), "If-Match": et},
                     json={"status": "under_review"})
        r3 = C.patch(f"{V}/alerts/{a2}/status", headers={**H("senior_a"), "If-Match": et},
                     json={"status": "under_review", "rationale": "Reopened: new context from the synthetic rota."})
        ds = C.get(f"{V}/alerts/{a2}/decisions", headers=H("analyst_a")).json()
        lab = sql(f"select status from aura_employee_day_label_at('{EMP['EA1'][0]}', '{day(2)}', now());")
        check(r1.status_code == 409 and r1.json()["code"] == "reopen_requires_senior_analyst", r1.text)
        check(r2.status_code == 422 and r3.status_code == 200, (r2.text, r3.text))
        check(ds[0]["state"] == "suspended" and not ds[0]["in_force"] and lab == "no_effective_decision", (ds, lab))
        return {"decision_state": ds[0]["state"], "label_status": lab}

    @R.test("POST /alerts/{id}/feedback is retired (410 use_structured_decisions)", "http_sql_local")
    def _():
        r = C.post(f"{V}/alerts/{a6}/feedback", headers=H("analyst_a"), json={"review_outcome": "false_positive"})
        check(r.status_code == 410 and r.json()["code"] == "use_structured_decisions", r.text)

    # ------------------------------------------------------------------ two-person rule ---------------------
    a3 = alert_id("EA1", 3)

    @R.test("consequential decision needs >= 2 distinct evidence refs incl. detection-time core evidence; "
            "duplicate refs do not count twice", "http_sql_local")
    def _():
        _, et = alert(a3)
        one = decide(a3, "analyst_a", {**TP_ESC, "evidence_refs": [ref("risk_assessment", ra_id("EA1", 3))]}, et)
        dup = decide(a3, "analyst_a", {**TP_ESC, "evidence_refs": [ref("risk_assessment", ra_id("EA1", 3))] * 3}, et)
        n = sql(f"select count(*) from alert_decisions where alert_id='{a3}';")
        check(one.status_code == 422 and dup.status_code == 422 and n == "0", (one.text, dup.text, n))
        return {"one_ref": one.status_code, "duplicated_ref": dup.status_code}

    @R.test("two-person: proposal is pending (never shown as completed), queues route it to other seniors",
            "http_sql_local")
    def _():
        _, et = alert(a3)
        r = decide(a3, "analyst_a", {**TP_ESC, "evidence_refs": [ref("risk_assessment", ra_id("EA1", 3)),
                                                                 ref("detection", det_id("EA1", 3))]}, et)
        b = r.json()
        d = C.get(f"{V}/decisions/{b['decision_id']}", headers=H("senior_a"))
        a_now, _ = alert(a3)
        q_sen = C.get(f"{V}/review-queues/pending_confirmation", headers=H("senior_a")).json()
        q_own = C.get(f"{V}/review-queues/my_decisions", headers=H("analyst_a")).json()
        q_an = C.get(f"{V}/review-queues/pending_confirmation", headers=H("analyst_a"))
        check(r.status_code == 201 and b["state"] == "pending_confirmation" and a_now["status"] == "under_review", b)
        check(d.headers["etag"] == f'"{b["content_hash"]}"' and d.json()["in_force"] is False, d.text[:300])
        check(b["decision_id"] in [x["id"] for x in q_sen["items"]] and
              b["decision_id"] in [x["id"] for x in q_own["items"]] and q_an.status_code == 403, (q_sen, q_own))
        st["pending"], st["pending_hash"] = b["decision_id"], b["content_hash"]
        return {"state": b["state"]}

    @R.test("editing the proposal creates a new version; the old version and the old hash cannot be confirmed",
            "http_sql_local")
    def _():
        _, et = alert(a3)
        r = decide(a3, "analyst_a", {**TP_ESC, "rationale": TP_ESC["rationale"] + " Edited after a second look.",
                                     "supersedes": st["pending"],
                                     "evidence_refs": [ref("risk_assessment", ra_id("EA1", 3)),
                                                       ref("detection", det_id("EA1", 3))]}, et)
        new = r.json()
        rv = {"verdict": "confirm", "reason_code": "evidence_supports_decision",
              "rationale": "Independent check: the evidence supports the proposal."}
        old = C.post(f"{V}/decisions/{st['pending']}/reviews",
                     headers={**H("senior_b"), "If-Match": f'"{st["pending_hash"]}"'}, json=rv)
        stale_hash = C.post(f"{V}/decisions/{new['decision_id']}/reviews",
                            headers={**H("senior_b"), "If-Match": f'"{st["pending_hash"]}"'}, json=rv)
        check(r.status_code == 201 and new["content_hash"] != st["pending_hash"], r.text)
        check(old.status_code == 409 and stale_hash.status_code == 412, (old.text, stale_hash.text))
        st["pending"], st["pending_hash"] = new["decision_id"], new["content_hash"]
        return {"old_version": old.status_code, "old_hash": stale_hash.status_code}

    @R.test("analyst cannot confirm (403); concurrent confirmations by two seniors: exactly one succeeds",
            "http_sql_local")
    def _():
        rv = {"verdict": "confirm", "reason_code": "evidence_supports_decision",
              "rationale": "Independent check: the evidence supports the proposal."}
        an = C.post(f"{V}/decisions/{st['pending']}/reviews",
                    headers={**H("analyst_a2"), "If-Match": f'"{st["pending_hash"]}"'}, json=rv)
        hdr = lambda who: {**H(who), "If-Match": f'"{st["pending_hash"]}"'}  # noqa: E731
        with ThreadPoolExecutor(3) as ex:
            rs = list(ex.map(lambda w: C.post(f"{V}/decisions/{st['pending']}/reviews", headers=hdr(w), json=rv),
                             ("senior_a", "senior_b", "admin")))
        codes = sorted(r.status_code for r in rs)
        a_now, _ = alert(a3)
        lab = sql(f"select status||'|'||label||'|'||final_source from aura_employee_day_label_at("
                  f"'{EMP['EA1'][0]}', '{day(3)}', now());")
        fb = sql(f"select analyst_id from analyst_feedback where alert_id='{a3}';")
        check(an.status_code == 403 and codes.count(201) == 1 and set(codes) <= {201, 409, 412}, (an.text, codes))
        check(a_now["status"] == "escalated" and lab == "eligible|1|confirmation" and fb == uid("analyst_a"),
              (a_now["status"], lab, fb))
        return {"codes": codes, "label": lab}

    a5 = alert_id("EA1", 5)

    @R.test("self-review is refused by the API (403) and by the database when called directly (42501)",
            "http_sql_local")
    def _():
        _, et = alert(a5, "senior_a")
        r = decide(a5, "senior_a", {**TP_ESC, "evidence_refs": [ref("risk_assessment", ra_id("EA1", 5)),
                                                                ref("detection", det_id("EA1", 5))]}, et)
        b = r.json()
        rv = {"verdict": "confirm", "reason_code": "evidence_supports_decision",
              "rationale": "Trying to confirm my own decision, must fail."}
        api = C.post(f"{V}/decisions/{b['decision_id']}/reviews",
                     headers={**H("senior_a"), "If-Match": f'"{b["content_hash"]}"'}, json=rv)
        db = err(lambda: user("senior_a").rpc("aura_review_decision", {
            "p_decision_id": b["decision_id"], "p_decision_hash": b["content_hash"], "p_verdict": "confirm",
            "p_reason_code": "evidence_supports_decision", "p_rationale": rv["rationale"],
            "p_alternative_outcome": None, "p_alternative_target": None}))
        check(r.status_code == 201 and api.status_code == 403 and api.json()["code"] == "self_review_forbidden"
              and db == "42501", (api.text, db))
        st["a5_pending"], st["a5_hash"] = b["decision_id"], b["content_hash"]
        return {"api": api.json()["code"], "db": db}

    @R.test("permission re-check at confirmation: a reviewer who lost dataset access is refused (API and DB)",
            "http_sql_local")
    def _():
        sql(f"update aura_user_access set allowed_source_datasets='{{}}' where user_id='{uid('senior_b')}';")
        try:
            rv = {"verdict": "confirm", "reason_code": "evidence_supports_decision",
                  "rationale": "Independent check after access was removed."}
            api = C.post(f"{V}/decisions/{st['a5_pending']}/reviews",
                         headers={**H("senior_b"), "If-Match": f'"{st["a5_hash"]}"'}, json=rv)
            db = err(lambda: user("senior_b").rpc("aura_review_decision", {
                "p_decision_id": st["a5_pending"], "p_decision_hash": st["a5_hash"], "p_verdict": "confirm",
                "p_reason_code": "evidence_supports_decision", "p_rationale": rv["rationale"],
                "p_alternative_outcome": None, "p_alternative_target": None}))
        finally:
            sql(f"update aura_user_access set allowed_source_datasets='{{{DS_A}}}' where user_id='{uid('senior_b')}';")
            rt.resolver.invalidate(uid("senior_b"))        # the fresh check above cached the revoked row
        check(api.status_code in (403, 404) and db == "42501", (api.text, db))
        return {"api": api.status_code, "db": db}

    # ------------------------------------------------------------------ stale evidence -----------------------
    a7 = alert_id("EA1", 7)

    @R.test("evidence re-ingested after the proposal: confirmation refused (412); proposer voids the stale "
            "decision; a not-stale decision cannot be voided (409)", "http_sql_local")
    def _():
        _, et = alert(a7)
        r = decide(a7, "analyst_a", {**TP_ESC, "evidence_refs": [ref("risk_assessment", ra_id("EA1", 7)),
                                                                 ref("daily_features", daf_id("EA1", 7))]}, et)
        b = r.json()
        not_stale = C.post(f"{V}/decisions/{b['decision_id']}/void-stale", headers=H("analyst_a"),
                           json={"rationale": "Trying to void a decision that is not stale."})
        sql(f"update daily_activity_features set logon_count = logon_count + 1 where employee_id='{EMP['EA1'][0]}' "
            f"and activity_date='{day(7)}';")
        rv = {"verdict": "confirm", "reason_code": "evidence_supports_decision",
              "rationale": "Independent check: the evidence supports the proposal."}
        conf = C.post(f"{V}/decisions/{b['decision_id']}/reviews",
                      headers={**H("senior_b"), "If-Match": f'"{b["content_hash"]}"'}, json=rv)
        other = C.post(f"{V}/decisions/{b['decision_id']}/void-stale", headers=H("analyst_a2"),
                       json={"rationale": "A different analyst tries to void it."})
        void = C.post(f"{V}/decisions/{b['decision_id']}/void-stale", headers=H("analyst_a"),
                      json={"rationale": "Evidence was re-ingested; a fresh review is needed."})
        again = decide(a7, "analyst_a2", {"outcome": "needs_more_information", "reason_code": "awaiting_context",
                                          "rationale": "Fresh review started on the re-ingested evidence."},
                       alert(a7)[1])
        check(not_stale.status_code == 409 and conf.status_code == 412 and other.status_code == 403
              and void.status_code == 200 and void.json()["state"] == "stale" and again.status_code == 201,
              (not_stale.text, conf.text, other.text, void.text, again.text))
        return {"confirm_after_change": conf.status_code, "void": void.json()["state"]}

    @R.test("race: evidence update concurrent with confirmation -> 201 or 412, never a 5xx or a confirmed "
            "decision whose evidence differs from the proposal", "http_sql_local")
    def _():
        a = alert_id("EA2", 5)
        _, et = alert(a)
        r = decide(a, "analyst_a", {**TP_ESC, "evidence_refs": [ref("risk_assessment", ra_id("EA2", 5)),
                                                                ref("daily_features", daf_id("EA2", 5))]}, et)
        b = r.json()
        rv = {"verdict": "confirm", "reason_code": "evidence_supports_decision",
              "rationale": "Independent check during a concurrent re-ingestion."}
        upd = lambda: sql(f"update daily_activity_features set http_visits = http_visits + 5 where "  # noqa: E731
                          f"employee_id='{EMP['EA2'][0]}' and activity_date='{day(5)}';")
        with ThreadPoolExecutor(2) as ex:
            f1 = ex.submit(lambda: C.post(f"{V}/decisions/{b['decision_id']}/reviews",
                                          headers={**H("senior_a"), "If-Match": f'"{b["content_hash"]}"'}, json=rv))
            f2 = ex.submit(upd)
            res, _ = f1.result(), f2.result()
        state = sql(f"select state||'|'||evidence_sha256 from alert_decisions where id='{b['decision_id']}';")
        check(res.status_code in (201, 412), res.text)
        check(state.split("|")[1] == b["evidence_sha256"], state)
        return {"confirm": res.status_code, "state": state.split("|")[0]}

    # ------------------------------------------------------------------ disagreement ---------------------------
    a9 = alert_id("EA1", 9)

    @R.test("disagreement: reviewer records an alternative position; proposer cannot withdraw a disputed decision",
            "http_sql_local")
    def _():
        _, et = alert(a9)
        r = decide(a9, "analyst_a", {**TP_ESC, "evidence_refs": [ref("risk_assessment", ra_id("EA1", 9)),
                                                                 ref("detection", det_id("EA1", 9))]}, et)
        b = r.json()
        dis = C.post(f"{V}/decisions/{b['decision_id']}/reviews",
                     headers={**H("senior_a"), "If-Match": f'"{b["content_hash"]}"'},
                     json={"verdict": "disagree", "reason_code": "expected_job_duty",
                           "alternative_outcome": "false_positive", "alternative_target": "closed_benign",
                           "rationale": "The copies match the documented backup duty."})
        w = C.post(f"{V}/decisions/{b['decision_id']}/withdraw", headers=H("analyst_a"),
                   json={"rationale": "Withdrawing while disputed should fail."})
        check(dis.status_code == 201 and dis.json()["decision_state"] == "disputed" and w.status_code == 409,
              (dis.text, w.text))
        st["dis"] = dis.json()["disagreement_id"]
        return {"disagreement": st["dis"]}

    @R.test("disagreement queue excludes both parties; proposer/reviewer cannot resolve (API 403, DB 42501)",
            "http_sql_local")
    def _():
        q_rev = C.get(f"{V}/review-queues/disagreements", headers=H("senior_a")).json()
        q_oth = C.get(f"{V}/review-queues/disagreements", headers=H("senior_b")).json()
        body = {"final_outcome": "false_positive", "final_target": "closed_benign", "reason_code": "expected_job_duty",
                "rationale": "Resolution by a party to the dispute must fail."}
        api = C.post(f"{V}/disagreements/{st['dis']}/resolution", headers=H("senior_a"), json=body)
        an = C.post(f"{V}/disagreements/{st['dis']}/resolution", headers=H("analyst_a"), json=body)
        db = err(lambda: user("senior_a").rpc("aura_resolve_disagreement", {
            "p_disagreement_id": st["dis"], "p_final_outcome": "false_positive", "p_final_target": "closed_benign",
            "p_reason_code": "expected_job_duty", "p_rationale": body["rationale"]}))
        check(st["dis"] not in [x["id"] for x in q_rev["items"]] and st["dis"] in [x["id"] for x in q_oth["items"]],
              (q_rev, q_oth))
        check(api.status_code == 403 and an.status_code == 403 and db == "42501", (api.text, an.text, db))
        return {"reviewer_api": api.json()["code"], "db": db}

    @R.test("third independent senior resolves; final outcome comes from the resolution; both opinions kept",
            "http_sql_local")
    def _():
        r = C.post(f"{V}/disagreements/{st['dis']}/resolution", headers=H("senior_b"),
                   json={"final_outcome": "false_positive", "final_target": "closed_benign",
                         "reason_code": "expected_job_duty",
                         "rationale": "Backup duty documented; the reviewer's position is supported."})
        lab = sql(f"select status||'|'||label||'|'||final_source||'|'||reason_code from aura_employee_day_label_at("
                  f"'{EMP['EA1'][0]}', '{day(9)}', now());")
        d = C.get(f"{V}/disagreements/{st['dis']}", headers=H("analyst_a")).json()
        a_now, _ = alert(a9)
        check(r.status_code == 201 and a_now["status"] == "closed_benign" and d["status"] == "resolved", r.text)
        check(lab == "eligible|0|resolution|expected_job_duty" and d["proposed_outcome"] == "true_positive", (lab, d))
        return {"label": lab}

    @R.test("urgent senior review request is recorded without changing status or confirming anything",
            "http_sql_local")
    def _():
        a = alert_id("EA2", 3)
        before, _ = alert(a)
        r = C.post(f"{V}/alerts/{a}/urgent-review", headers=H("analyst_a2"),
                   json={"rationale": "Large copy volume tonight; please look before the morning."})
        after, _ = alert(a)
        h = C.get(f"{V}/alerts/{a}/history", headers=H("analyst_a")).json()
        check(r.status_code == 201 and after["status"] == before["status"] and len(h["urgent_requests"]) == 1, r.text)

    # ------------------------------------------------------------------ advisory actions -----------------------
    def rec_row(aid, rid):
        return sql(f"select r.id from security_recommendations r join investigation_timelines t on t.id=r.timeline_id "
                   f"where t.alert_id='{aid}' and r.recommendation_id='{rid}';")

    @R.test("actions: only allow-listed templates linked to THIS alert's investigation; enforcement wording refused",
            "http_sql_local")
    def _():
        tpl = C.get(f"{V}/action-templates", headers=H("analyst_a")).json()
        ok = C.post(f"{V}/alerts/{a5}/actions", headers=H("analyst_a"),
                    json={"template_id": "TPL-TRIAGE", "recommendation_row_id": rec_row(a5, "REC-TRIAGE")})
        other_alert = C.post(f"{V}/alerts/{a5}/actions", headers=H("analyst_a"),
                             json={"template_id": "TPL-TRIAGE",
                                   "recommendation_row_id": rec_row(alert_id("EA2", 1), "REC-TRIAGE")})
        wrong_tpl = C.post(f"{V}/alerts/{a5}/actions", headers=H("analyst_a"),
                           json={"template_id": "TPL-MEDIA-POLICY-REVIEW",
                                 "recommendation_row_id": rec_row(a5, "REC-TRIAGE")})
        enforce = C.post(f"{V}/alerts/{a5}/actions", headers=H("analyst_a"),
                         json={"template_id": "TPL-AWARENESS", "notes": "Terminate the employee and revoke access."})
        unknown = C.post(f"{V}/alerts/{a5}/actions", headers=H("analyst_a"), json={"template_id": "TPL-DISABLE-ACCOUNT"})
        codes = {"ok": ok.status_code, "other_alert": other_alert.status_code, "wrong_template": wrong_tpl.status_code,
                 "enforcement_notes": enforce.status_code, "unknown_template": unknown.status_code}
        check(len(tpl) == 10 and codes["ok"] == 201 and all(v in (403, 409, 422) for k, v in codes.items() if k != "ok"),
              codes)
        st["action"] = ok.json()["action_id"]
        return codes

    @R.test("actions: analyst cannot approve; independent senior approves; completion is reported-not-verified; "
            "invalid transitions -> 409; stale expected status -> 412", "http_sql_local")
    def _():
        a_id = st["action"]
        an = C.post(f"{V}/actions/{a_id}/decision", headers=H("analyst_a2"),
                    json={"expected_status": "proposed", "new_status": "approved",
                          "rationale": "An analyst trying to approve an action."})
        ap = C.post(f"{V}/actions/{a_id}/decision", headers=H("senior_a"),
                    json={"expected_status": "proposed", "new_status": "approved",
                          "rationale": "Triage under the incident response plan is appropriate."})
        stale = C.post(f"{V}/actions/{a_id}/decision", headers=H("senior_b"),
                       json={"expected_status": "proposed", "new_status": "rejected",
                             "rationale": "Stale view of the action state, must fail."})
        done = C.post(f"{V}/actions/{a_id}/decision", headers=H("analyst_a"),
                      json={"expected_status": "approved", "new_status": "completed",
                            "rationale": "Triage meeting held (reported)."})
        bad = C.post(f"{V}/actions/{a_id}/decision", headers=H("senior_a"),
                     json={"expected_status": "approved", "new_status": "rejected",
                           "rationale": "Invalid transition after completion."})
        got = C.get(f"{V}/actions/{a_id}", headers=H("analyst_a")).json()
        check(an.status_code == 403 and ap.status_code == 200 and stale.status_code == 412 and done.status_code == 200,
              (an.text, ap.text, stale.text, done.text))
        check(bad.status_code in (409, 412) and got["status"] == "completed"
              and got["verification_status"] == "reported_not_verified", (bad.text, got))
        return {"final": got["status"], "verification": got["verification_status"]}

    @R.test("actions: a senior cannot approve their own proposal (database, 403); idempotent proposal replays",
            "http_sql_local")
    def _():
        h = {**H("senior_a"), "Idempotency-Key": "action-idem-01"}
        body = {"template_id": "TPL-AWARENESS", "notes": "Schedule general data-handling awareness material."}
        p1 = C.post(f"{V}/alerts/{a5}/actions", headers=h, json=body)
        p2 = C.post(f"{V}/alerts/{a5}/actions", headers=h, json=body)
        own = C.post(f"{V}/actions/{p1.json()['action_id']}/decision", headers=H("senior_a"),
                     json={"expected_status": "proposed", "new_status": "approved",
                           "rationale": "Approving my own proposal must fail."})
        check(p1.status_code == 201 and p2.status_code == 200 and p2.json()["action_id"] == p1.json()["action_id"]
              and own.status_code == 403, (p1.text, p2.text, own.text))

    # ------------------------------------------------------------------ similar reviewed incidents --------------
    a11 = alert_id("EA1", 11)

    @R.test("similar reviewed incidents: detection-time view excludes reviews made after the day's cutoff; later "
            "context is opt-in and flagged; cross-employee needs permission", "http_sql_local")
    def _():
        dt = C.get(f"{V}/alerts/{a11}/similar-reviewed?k=10", headers=H("analyst_a")).json()
        later = C.get(f"{V}/alerts/{a11}/similar-reviewed?k=10&include_later_context=true",
                      headers=H("analyst_a")).json()
        cross_an = C.get(f"{V}/alerts/{a11}/similar-reviewed?scope=cross_employee", headers=H("analyst_a"))
        cross_sr = C.get(f"{V}/alerts/{a11}/similar-reviewed?scope=cross_employee&include_later_context=true",
                         headers=H("senior_a"))
        days = sorted(x["activity_date"] for x in later["items"])
        check(dt["items"] == [] and later["items"] and all(x["is_later_context"] for x in later["items"]), (dt, later))
        check(all(x["same_employee"] for x in later["items"]) and cross_an.status_code == 403
              and cross_sr.status_code == 200, (cross_an.text, cross_sr.text[:200]))
        st["retrieval_days"] = days
        return {"detection_time": len(dt["items"]), "later_context_days": days}

    # ------------------------------------------------------------------ candidates -----------------------------
    @R.test("candidates: simulated candidate listed; admin review bound to the exact hash; simulated candidates "
            "can never be approved; one review per admin; analysts cannot review", "http_sql_local")
    def _():
        row = risk_v1_row()
        cfg = candidate_config_from_row(row)
        cfg["ueba_metric_weights"] = {**cfg["ueba_metric_weights"], "k": 2.5}
        h = config_sha256(cfg)
        svc.insert("risk_config_candidates", {
            "candidate_version": "cand_test_sim_k25", "parent_version": "risk_v1.0", "config": cfg,
            "config_sha256": "0" * 64, "python_config_sha256": h, "changes": [{"path": "ueba.k", "from": 2.0, "to": 2.5}],
            "justification": {"note": "test fixture"}, "feedback_source": "simulated_offline",
            "eligible_feedback_count": 40, "feedback_cutoff": "2010-07-01T00:00:00+00:00",
            "partition_version": "risk_eval_v1:tuning", "evaluation": {"baseline": {}, "candidate": {}, "partition":
                                                                        "tuning", "criteria_results": {}, "seeds": [1]},
            "evaluation_sha256": "0" * 64, "evaluation_criteria": {"min_f1_gain": 0.02}, "evaluation_passed": False,
            "recommendation": "research_only", "provenance": {"script": "test", "script_sha256": "0" * 64, "seed": 1,
                                                              "dataset_manifest_sha256": "0" * 64},
            "limitations": ["test fixture"]})
        lst = C.get(f"{V}/candidates", headers=H("auditor")).json()
        det = C.get(f"{V}/candidates/cand_test_sim_k25", headers=H("admin"))
        et = det.headers["etag"]
        rv = {"decision": "approve_for_release_consideration", "rationale": "Trying to approve a simulated candidate."}
        appr = C.post(f"{V}/candidates/cand_test_sim_k25/reviews", headers={**H("admin"), "If-Match": et}, json=rv)
        wrong = C.post(f"{V}/candidates/cand_test_sim_k25/reviews", headers={**H("admin"), "If-Match": f'"{"1" * 64}"'},
                       json={"decision": "reject", "rationale": "Review against a different hash must fail."})
        rej = C.post(f"{V}/candidates/cand_test_sim_k25/reviews", headers={**H("admin"), "If-Match": et},
                     json={"decision": "reject", "rationale": "Simulated feedback only; research use."})
        twice = C.post(f"{V}/candidates/cand_test_sim_k25/reviews", headers={**H("admin"), "If-Match": et},
                       json={"decision": "reject", "rationale": "Second review by the same admin must fail."})
        an = C.post(f"{V}/candidates/cand_test_sim_k25/reviews", headers={**H("senior_a"), "If-Match": et},
                    json={"decision": "reject", "rationale": "Only admins review candidates."})
        cfg_count = sql("select count(*) from risk_scoring_config;")
        check(lst["items"][0]["candidate_version"] == "cand_test_sim_k25" and et == f'"{h}"', (lst, et))
        check(appr.status_code == 422 and wrong.status_code == 412 and rej.status_code == 201
              and twice.status_code == 409 and an.status_code == 403 and cfg_count == "1",
              (appr.text, wrong.text, rej.text, twice.text, an.text, cfg_count))
        return {"python_hash_equals_db": True, "approve_simulated": appr.status_code, "configs": cfg_count}

    # ------------------------------------------------------------------ cutoff consistency --------------------
    @R.test("historical cutoffs: SQL policy == Python mirror (rows read like the analytics endpoint) at every "
            "decision boundary; retrieval returns exactly the eligible earlier days", "http_sql_local")
    def _():
        emp = EMP["EA1"][0]
        dets = {d["id"]: d["activity_date"] for d in svc.select(Query("detection_results", ("id", "activity_date"),
                                                                      [("employee_id", "eq", emp)], limit=100))}
        alerts = svc.select(Query("alerts", ("id", "employee_id", "detection_id", "created_at"),
                                  [("employee_id", "eq", emp)], limit=100))
        from backend.api.data.review_gateway import DECISION_COLS, DISAGREEMENT_COLS, RESOLUTION_COLS
        from backend.services.feedback.analytics import resolutions_by_decision
        decs = svc.select(Query("alert_decisions", DECISION_COLS, [("employee_id", "eq", emp)], limit=500))
        dis = svc.select(Query("decision_disagreements", DISAGREEMENT_COLS, [("employee_id", "eq", emp)], limit=50))
        res = svc.select(Query("decision_resolutions", RESOLUTION_COLS, [("employee_id", "eq", emp)], limit=50))
        rbd = resolutions_by_decision(dis, res)
        EA = [E.Alert(a["id"], a["employee_id"], datetime.fromisoformat(dets[a["detection_id"]]).date(),
                      datetime.fromisoformat(a["created_at"])) for a in alerts]
        ED = [to_decision(d, rbd) for d in decs]
        cuts = set()
        for d in ED:
            for t in (d.created_at, d.effective_from, d.effective_until, d.state_changed_at):
                if t:
                    cuts |= {t - timedelta(microseconds=1), t, t + timedelta(microseconds=1)}
        cuts.add(datetime.now(timezone.utc))
        days = sorted({(a.employee_id, a.activity_date) for a in EA})
        mism, n = [], 0
        for T in sorted(cuts):
            py = {(x.employee_id, x.activity_date): (x.status, x.label) for x in E.employee_day_labels(EA, ED, T)}
            rows = sql(f"select activity_date||'|'||status||'|'||coalesce(label::text,'-') from (select d::date as "
                       f"activity_date, (aura_employee_day_label_at('{emp}', d::date, '{T.isoformat()}')).* from "
                       f"generate_series('{day(1)}'::date, '{day(12)}'::date, interval '1 day') d) x order by 1;")
            for line in rows.splitlines():
                ad, status, lab = line.split("|")
                key = (emp, datetime.fromisoformat(ad).date())
                if key in py:
                    n += 1
                    if py[key] != (status, None if lab == "-" else int(lab)):
                        mism.append((str(T), ad, py[key], status, lab))
        now = datetime.now(timezone.utc) + timedelta(seconds=1)
        elig = sorted(str(x.activity_date) for x in E.employee_day_labels(EA, ED, now)
                      if x.status == "eligible" and x.activity_date < day(11))
        check(not mism and n > 50, mism[:5])
        check(elig == st.get("retrieval_days"), (elig, st.get("retrieval_days")))
        return {"comparisons": n, "cutoffs": len(cuts), "mismatches": 0, "eligible_days": elig}

    @R.test("effective decision + later evidence change: stays in force (it records what was reviewed); a correction "
            "supersedes it and binds the new evidence digest", "http_sql_local")
    def _():
        d0 = sql(f"select evidence_sha256 from alert_decisions where id='{st['a4_decision']}';")
        sql(f"update daily_activity_features set logon_count = logon_count + 2 where employee_id='{EMP['EA1'][0]}' "
            f"and activity_date='{day(4)}';")
        still = sql(f"select state||'|'||(select status from aura_employee_day_label_at('{EMP['EA1'][0]}', "
                    f"'{day(4)}', now())) from alert_decisions where id='{st['a4_decision']}';")
        _, et = alert(a4)
        r = decide(a4, "analyst_a", {"outcome": "false_positive", "reason_code": "data_quality_issue",
                                     "supersedes": st["a4_decision"],
                                     "rationale": "Correction after re-ingestion: counts were a data issue.",
                                     "evidence_refs": [ref("daily_features", daf_id("EA1", 4))]}, et)
        new = r.json()
        old_state = sql(f"select state from alert_decisions where id='{st['a4_decision']}';")
        check(still == "effective|eligible" and r.status_code == 201 and new["evidence_sha256"] != d0
              and old_state == "superseded", (still, r.text, old_state))
        return {"before_correction": still, "old_state_after": old_state}

    # ------------------------------------------------------------------ analytics ------------------------------
    @R.test("analytics use feedback_eligibility_v1: status counts equal the SQL policy; zero vs no-data distinguished",
            "http_sql_local")
    def _():
        r = C.get(f"{V}/feedback/analytics", headers=H("senior_a"))
        a = r.json()
        rows = sql("select (aura_employee_day_label_at(a.employee_id, d.activity_date, now())).status from alerts a "
                   "join detection_results d on d.id = a.detection_id join employees e on e.id = a.employee_id "
                   f"where e.source_dataset = '{DS_A}' group by a.employee_id, d.activity_date;").splitlines()
        sqlc = {s_: rows.count(s_) for s_ in E.STATUSES}
        b = C.get(f"{V}/feedback/analytics", headers=H("analyst_b")).json()
        check(r.status_code == 200 and a["learning_eligibility"]["status_counts"] == sqlc, (a.get("learning_eligibility"),
                                                                                             sqlc))
        check(a["two_person_review"]["note"].startswith("Agreement") and "not detection accuracy" in a["caveats"][0], a)
        check(b["alerts"]["total"] == 3 and b["alerts"]["review_coverage"]["value"] == 0.0
              and b["turnaround"]["alert_created_to_first_decision_in_force"].get("no_data") is True, b["alerts"])
        st["analytics"] = a
        (ROOT / "reports" / "feedback_analytics_local_example.json").write_text(json.dumps(
            {"source": "GET /api/v1/feedback/analytics as senior_a (dataset A) and analyst_b (dataset B) on the local "
                       "009 SQL fixture after the scripted decision scenario; synthetic data, not CERT, not Supabase",
             "dataset_a_senior": a, "dataset_b_analyst": b}, indent=1, default=str), encoding="utf-8")
        return {"status_counts": sqlc, "dataset_b_coverage": b["alerts"]["review_coverage"]}

    # ------------------------------------------------------------------ direct PostgREST bypass ----------------
    @R.test("direct PostgREST-style writes by an analyst are refused: alerts.status, analyst_feedback, decisions, "
            "events, configs, candidates, helper functions", "sql_local")
    def _():
        u = user("analyst_a")
        tries = {
            "update alerts.status": lambda: u.update_where("alerts", {"status": "closed_benign"}, [("id", "eq", a6)]),
            "insert analyst_feedback": lambda: u.insert("analyst_feedback", {"alert_id": a6, "analyst_id": uid(
                "analyst_a"), "review_outcome": "false_positive"}),
            "insert alert_decisions": lambda: u.insert("alert_decisions", {"alert_id": a6}),
            "update alert_decisions": lambda: u.update_where("alert_decisions", {"state": "effective"},
                                                             [("alert_id", "eq", a3)]),
            "delete decision_events": lambda: u.delete_where("decision_events", [("alert_id", "eq", a3)]),
            "insert risk_scoring_config": lambda: u.insert("risk_scoring_config", {"scoring_version": "risk_v9"}),
            "insert risk_config_candidates": lambda: u.insert("risk_config_candidates", {"candidate_version": "cand_x1"}),
            "rpc aura_apply_status": lambda: u.rpc("aura_apply_status", {
                "p_alert_id": a6, "p_from": "open", "p_to": "closed_benign", "p_app": "admin", "p_actor": uid("analyst_a"),
                "p_via": "decision", "p_decision_id": None, "p_rationale": None}),
            "rpc aura_employee_day_label_at": lambda: u.rpc("aura_employee_day_label_at", {
                "p_employee_id": EMP["EA1"][0], "p_activity_date": str(day(3)), "p_at": "2030-01-01T00:00:00+00:00"}),
            "rpc aura_feedback_schema_report": lambda: u.rpc("aura_feedback_schema_report", {}),
        }
        got = {k: err(f) for k, f in tries.items()}
        check(all(v in ("42501", "42883") for v in got.values()) and got["update alerts.status"] == "42501"
              and got["insert analyst_feedback"] == "42501", got)
        return got

    @R.test("forged / missing identity at the database: forged service_role claim, anon, auditor, cross-dataset "
            "analyst all refused by the RPCs", "sql_local")
    def _():
        args = {"p_alert_id": a6, "p_expected_updated_at": None, "p_outcome": "false_positive",
                "p_reason_code": "duplicate_alert", "p_rationale": "Forged identity attempt, must fail.",
                "p_target_status": None, "p_evidence_refs": [], "p_supersedes": None, "p_idempotency_key": "forged-0001"}
        got = {"forged_claim": err(lambda: PsqlBackend(pg, "user", uid=uid("analyst_a"), claim_role="service_role")
                                   .rpc("aura_submit_decision", args)),
               "anon": err(lambda: PsqlBackend(pg, "anon").rpc("aura_submit_decision", args)),
               "auditor": err(lambda: user("auditor").rpc("aura_submit_decision", args)),
               "other_dataset_analyst": err(lambda: user("analyst_b").rpc("aura_submit_decision", {
                   **args, "p_idempotency_key": None, "p_expected_updated_at": "2010-06-07T09:00:00+00:00"})),
               "no_access_row": err(lambda: user("outsider").rpc("aura_submit_decision", args))}
        check(set(got.values()) == {"42501"}, got)
        # AU428 is a pure argument check before any row is read: an existing foreign alert and a random id give the
        # same answer, so it is not an existence oracle
        o1 = err(lambda: user("analyst_b").rpc("aura_submit_decision", {**args, "p_idempotency_key": None}))
        o2 = err(lambda: user("analyst_b").rpc("aura_submit_decision", {
            **args, "p_idempotency_key": None, "p_alert_id": "12345678-1234-4123-8123-123456789abc"}))
        check(o1 == o2 == "AU428", (o1, o2))
        got["no_etag_existing_vs_random_alert"] = f"{o1}/{o2}"
        api_aud = C.post(f"{V}/alerts/{a6}/decisions", headers=H("auditor"), json={}).status_code
        api_b = decide(a6, "analyst_b", {"outcome": "false_positive", "reason_code": "duplicate_alert",
                                         "rationale": "Cross-dataset attempt through the API."}, '"x' + "0" * 20 + '"')
        check(api_aud == 403 and api_b.status_code == 404, (api_aud, api_b.text))
        return got

    @R.test("service-role maintenance path (Revision 4): cannot change status of an alert with a decision, cannot "
            "close/escalate without a decision, cannot delete decided alerts or write decisions; plain maintenance "
            "is still possible and audited", "sql_local")
    def _():
        got = {"reopen_decided_alert": err(lambda: svc.update_where("alerts", {"status": "open"}, [("id", "eq", a3)])),
               "close_without_decision": err(lambda: svc.update_where("alerts", {"status": "closed_benign"},
                                                                      [("id", "eq", alert_id("EA2", 6))])),
               "delete_decided_alert": err(lambda: svc.delete_where("alerts", [("id", "eq", a3)])),
               "insert_decision": err(lambda: svc.insert("alert_decisions", {"alert_id": a6})),
               "insert_feedback": err(lambda: svc.insert("analyst_feedback", {"alert_id": a6, "analyst_id": "svc",
                                                                              "review_outcome": "false_positive"})),
               "rpc_submit": err(lambda: svc.rpc("aura_submit_decision", {
                   "p_alert_id": a6, "p_expected_updated_at": None, "p_outcome": "false_positive",
                   "p_reason_code": "duplicate_alert", "p_rationale": "Service role must not decide.",
                   "p_target_status": None, "p_evidence_refs": [], "p_supersedes": None, "p_idempotency_key": None}))}
        maint = err(lambda: svc.update_where("alerts", {"status": "under_review"}, [("id", "eq", alert_id("EA2", 6))]))
        audited = sql(f"select count(*) from audit_logs where resource_type='alerts' and resource_id='{alert_id('EA2', 6)}'"
                      f" and actor like 'service_role:%';")
        check(set(got.values()) == {"42501"} and maint == "OK" and int(audited) >= 1, (got, maint, audited))
        return {**got, "maintenance_open_to_under_review": maint}

    # ------------------------------------------------------------------ sanitisation (last) ---------------------
    @R.test("no database details in any API error body produced during this run", "http_sql_local")
    def _():
        leaks = []
        for e in ERRORS:
            b = e["body"]
            txt = json.dumps({k: v for k, v in b.items() if k not in ("type", "code")} if isinstance(b, dict) else b)
            if LEAK_RX.search(txt):
                leaks.append((e["path"], e["status"], txt[:200]))
        statuses = sorted({e["status"] for e in ERRORS})
        check(not leaks and len(ERRORS) >= 30, leaks[:5])
        return {"error_responses_checked": len(ERRORS), "statuses": statuses}

    R.blocked("real Supabase Auth identities (analyst, two seniors/admin, auditor, unauthorised user) through the "
              "deployed API", "migration 009 not deployed; Supabase Auth test accounts not created",
              category="supabase_live_user", status="DEFERRED")
    R.blocked("pgvector vector(384)/HNSW behaviour of match_reviewed_incidents on Supabase",
              "pgvector not installed locally (real[] stand-in); requires deployment", category="supabase_live_service",
              status="DEFERRED")


if __name__ == "__main__":
    main()
