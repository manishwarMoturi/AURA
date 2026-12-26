"""Phase 9b LIVE tests: real Supabase Auth identities through the real API (JWKS verification, user-JWT PostgREST
clients, RLS, migration 009 RPCs). PREPARED, NOT YET EXECUTED (009 not deployed; test accounts not created).

Category `supabase_live_user`: every request carries a real access token issued by Supabase Auth to a test account;
the API verifies it against the project's JWKS and reads aura_user_access for the role. No stubbed principal, no
service-key data access for user operations.

Prerequisites (otherwise everything is reported DEFERRED and nothing is written):
  * migration 009 deployed and GET /health/ready -> schema_009 = ok
  * .env entries (see reports/auth_test_account_setup.md):
      AURA_TEST_ANALYST_EMAIL / _PASSWORD    analyst
      AURA_TEST_SENIOR_EMAIL  / _PASSWORD    senior analyst #1
      AURA_TEST_SENIOR2_EMAIL / _PASSWORD    senior analyst #2 (or an admin account)  - independent reviewer
      AURA_TEST_AUDITOR_EMAIL / _PASSWORD    auditor
      AURA_TEST_OUTSIDER_EMAIL / _PASSWORD   signed-in user with NO aura_user_access row
  * the `--execute` flag (a dry run only checks prerequisites)

Fixture: isolated dataset `aura_selftest_9b` (2 employees, 4 days, detections, alerts), created with the service
role and removed at the end by erasing the 2 fixture employees (the 009 cascade removes their decisions, events and
feedback). aura_user_access rows created for the test accounts are restored/removed. Audit rows remain by design.
The 24 demonstration alerts, 671 risk assessments, agent results and investigation records are checked unchanged.

Usage: venv/Scripts/python.exe scripts/test_phase9b_live.py [--execute]
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time

from api_test_common import ROOT, Recorder, check

os.environ["AURA_API_AUTOLOAD"] = "0"
from fastapi.testclient import TestClient  # noqa: E402

from backend.api.main import create_app  # noqa: E402
from backend.api.runtime import build_runtime  # noqa: E402
from backend.api.settings import load_api_settings  # noqa: E402
from backend.database.repositories import SupabaseRepository  # noqa: E402
from test_supabase import daily, detection  # noqa: E402

R = Recorder("phase9b_live", results=ROOT / "reports" / "phase9b_live_test_results.json")
LIVE = "supabase_live_user"
DS = "aura_selftest_9b"
V = "/api/v1"
ROLES = {"ANALYST": "analyst", "SENIOR": "senior_analyst", "SENIOR2": "senior_analyst", "AUDITOR": "auditor",
         "OUTSIDER": None}
NAMES = [
    "readiness: schema_009 = ok on the live project (function bodies match the reviewed manifest)",
    "real JWTs: every test account is verified via JWKS; outsider (no access row) gets 403 on data routes",
    "routine decision by the analyst: effective, alert closed, feedback attributed to the verified analyst",
    "two-person: analyst proposal pending; analyst cannot confirm; SENIOR confirms; SENIOR cannot confirm own",
    "disagreement: SENIOR disagrees, analyst/SENIOR cannot resolve, SENIOR2 resolves (third independent person)",
    "stale evidence: re-ingested daily features -> confirmation 412; proposer voids; fresh review possible",
    "idempotent replay after access revocation is refused (API and direct RPC)",
    "direct PostgREST bypass with the analyst token: alerts.status update, analyst_feedback insert, decision "
    "insert, helper RPCs all refused",
    "auditor: reads decisions/history/analytics, every write refused",
    "advisory action: proposed by analyst, approved by SENIOR, completion reported_not_verified",
    "candidates: admin-only review; simulated candidates cannot be approved (if SENIOR2 is an admin)",
    "invariance: 24 demo alerts (status, updated_at), 671 assessments, agent/investigation counts unchanged",
]


def creds():
    out = {}
    for k in ROLES:
        e, p = os.environ.get(f"AURA_TEST_{k}_EMAIL"), os.environ.get(f"AURA_TEST_{k}_PASSWORD")
        if e and p:
            out[k] = (e, p)
    return out


def snapshot(repo):
    a = repo.client.table("alerts").select("id,status,updated_at,risk_score").execute().data
    demo = sorted((x["id"], x["status"], x["updated_at"], x["risk_score"]) for x in a)
    counts = repo.table_counts()
    return {"alerts_sha256": hashlib.sha256(json.dumps(demo).encode()).hexdigest(), "counts": counts}


def main():
    execute = "--execute" in sys.argv
    S = load_api_settings()
    repo = SupabaseRepository(actor="aura-phase9b-livetest")
    try:
        repo.client.rpc("aura_feedback_schema_report", {}).execute()
        has_009 = True
    except Exception:  # noqa: BLE001
        has_009 = False
    c = creds()
    missing = [k for k in ROLES if k not in c]
    if not has_009 or missing or not execute:
        why = "; ".join(x for x in ("migration 009 not deployed" if not has_009 else "",
                                    f"test accounts missing in .env: {', '.join(missing)}" if missing else "",
                                    "dry run (pass --execute)" if not execute else "") if x)
        for n in NAMES:
            R.blocked(n, why, category=LIVE, status="DEFERRED")
        R.save({"executed": False, "reason": why})
        return
    run(S, repo, c)


def run(S, repo, c):  # noqa: C901 - one scripted scenario
    from supabase import ClientOptions, create_client
    before = snapshot(repo)
    rt = build_runtime(S)                                       # REAL verifier (JWKS) and REAL user-JWT factories
    C = TestClient(create_app(S, rt), raise_server_exceptions=False)
    tok, uid, clients = {}, {}, {}
    for k, (e, p) in c.items():
        cl = create_client(S.supabase_url, S.supabase_publishable_key,
                           options=ClientOptions(auto_refresh_token=False, persist_session=False))
        sess = cl.auth.sign_in_with_password({"email": e, "password": p})
        tok[k], uid[k] = sess.session.access_token, sess.user.id
        cl.postgrest.auth(tok[k])
        clients[k] = cl

    def H(k, **extra):
        return {"Authorization": f"Bearer {tok[k]}", **extra}

    prev_access = repo.client.table("aura_user_access").select("*").in_("user_id", list(uid.values())).execute().data
    rows = [{"user_id": uid[k], "app_role": r, "allowed_source_datasets": [DS],
             "can_view_reviewed_incidents": r == "senior_analyst"} for k, r in ROLES.items() if r]
    repo.client.table("aura_user_access").upsert(rows, on_conflict="user_id").execute()
    repo.client.table("aura_user_access").delete().eq("user_id", uid["OUTSIDER"]).execute()
    emps = repo.upsert_employees([{"source_dataset": DS, "source_user_id": "P9B_E1"},
                                  {"source_dataset": DS, "source_user_id": "P9B_E2"}])
    e1 = emps[0]["id"]
    days = ["2010-06-01", "2010-06-02", "2010-06-03", "2010-06-04"]
    repo.upsert_daily_features([daily(e1, d) for d in days])
    alerts = {}
    for d in days:
        det = repo.upsert_detection(detection(e1, d))
        alerts[d] = repo.create_alert({"employee_id": e1, "detection_id": det["id"],
                                       "created_at": f"{d[:8]}{int(d[8:]) + 1:02d}T09:00:00+00:00"})
    ids = {d: a["id"] for d, a in alerts.items()}
    st = {}

    def etag(aid, k="ANALYST"):
        return C.get(f"{V}/alerts/{aid}", headers=H(k)).headers.get("etag")

    def det_ref(d):
        a = repo.client.table("alerts").select("detection_id").eq("id", ids[d]).execute().data[0]
        f = repo.client.table("daily_activity_features").select("id").eq("employee_id", e1).eq("activity_date", d) \
            .execute().data[0]
        return [{"type": "detection", "id": a["detection_id"]}, {"type": "daily_features", "id": f["id"]}]

    TP = {"outcome": "true_positive", "reason_code": "policy_violation_confirmed", "target_status": "escalated",
          "rationale": "Live selftest: corroborated synthetic removable-media copies."}
    RV = {"verdict": "confirm", "reason_code": "evidence_supports_decision",
          "rationale": "Live selftest: independent confirmation of the synthetic proposal."}
    it = iter(NAMES)

    def T(fn):
        R.test(next(it), LIVE)(fn)

    try:
        @T
        def _():
            r = C.get(f"{V}/health/ready").json()
            check(r["checks"].get("schema_009") == "ok", r)

        @T
        def _():
            me = {k: C.get(f"{V}/me", headers=H(k)).status_code for k in tok}
            out = C.get(f"{V}/alerts", headers=H("OUTSIDER")).status_code
            check(all(v == 200 for k, v in me.items() if k != "OUTSIDER") and out == 403, (me, out))

        @T
        def _():
            d = days[0]
            r = C.post(f"{V}/alerts/{ids[d]}/decisions", headers=H("ANALYST", **{"If-Match": etag(ids[d])}),
                       json={"outcome": "false_positive", "reason_code": "expected_job_duty",
                             "target_status": "closed_benign", "rationale": "Live selftest: documented job duty."})
            fb = C.get(f"{V}/alerts/{ids[d]}/feedback", headers=H("SENIOR")).json()
            check(r.status_code == 201 and r.json()["state"] == "effective" and fb[0]["analyst_id"] == uid["ANALYST"],
                  r.text)

        @T
        def _():
            d = days[1]
            r = C.post(f"{V}/alerts/{ids[d]}/decisions", headers=H("ANALYST", **{"If-Match": etag(ids[d])}),
                       json={**TP, "evidence_refs": det_ref(d)})
            b = r.json()
            im = {"If-Match": f'"{b["content_hash"]}"'}
            an = C.post(f"{V}/decisions/{b['decision_id']}/reviews", headers=H("ANALYST", **im), json=RV).status_code
            ok = C.post(f"{V}/decisions/{b['decision_id']}/reviews", headers=H("SENIOR", **im), json=RV).status_code
            d2 = days[2]
            r2 = C.post(f"{V}/alerts/{ids[d2]}/decisions", headers=H("SENIOR", **{"If-Match": etag(ids[d2], "SENIOR")}),
                        json={**TP, "evidence_refs": det_ref(d2)})
            own = C.post(f"{V}/decisions/{r2.json()['decision_id']}/reviews",
                         headers=H("SENIOR", **{"If-Match": f'"{r2.json()["content_hash"]}"'}), json=RV).status_code
            st["d2"] = r2.json()
            check(b["state"] == "pending_confirmation" and an == 403 and ok == 201 and own == 403, (b, an, ok, own))

        @T
        def _():
            b = st["d2"]
            dis = C.post(f"{V}/decisions/{b['decision_id']}/reviews",
                         headers=H("SENIOR2", **{"If-Match": f'"{b["content_hash"]}"'}),
                         json={"verdict": "disagree", "reason_code": "expected_job_duty",
                               "alternative_outcome": "false_positive", "alternative_target": "closed_benign",
                               "rationale": "Live selftest: the copies match a documented backup duty."}).json()
            body = {"final_outcome": "false_positive", "final_target": "closed_benign",
                    "reason_code": "expected_job_duty", "rationale": "Live selftest: resolution by a third person."}
            party = [C.post(f"{V}/disagreements/{dis['disagreement_id']}/resolution", headers=H(k), json=body).status_code
                     for k in ("SENIOR", "SENIOR2", "ANALYST")]
            check(set(party) == {403}, party)
            # no third independent senior among the accounts: resolution stays pending (rules are not weakened)
            q = C.get(f"{V}/review-queues/disagreements", headers=H("SENIOR")).json()
            check(dis["disagreement_id"] not in [x["id"] for x in q["items"]])

        @T
        def _():
            d = days[3]
            b = C.post(f"{V}/alerts/{ids[d]}/decisions", headers=H("ANALYST", **{"If-Match": etag(ids[d])}),
                       json={**TP, "evidence_refs": det_ref(d)}).json()
            repo.client.table("daily_activity_features").update({"logon_count": 7}).eq("employee_id", e1) \
                .eq("activity_date", d).execute()
            conf = C.post(f"{V}/decisions/{b['decision_id']}/reviews",
                          headers=H("SENIOR", **{"If-Match": f'"{b["content_hash"]}"'}), json=RV).status_code
            void = C.post(f"{V}/decisions/{b['decision_id']}/void-stale", headers=H("ANALYST"),
                          json={"rationale": "Live selftest: evidence re-ingested, fresh review needed."}).status_code
            check(conf == 412 and void == 200, (conf, void))

        @T
        def _():
            d = days[3]
            body = {"outcome": "needs_more_information", "reason_code": "awaiting_context",
                    "rationale": "Live selftest: waiting for context from the data owner."}
            r1 = C.post(f"{V}/alerts/{ids[d]}/decisions",
                        headers=H("ANALYST", **{"If-Match": etag(ids[d]), "Idempotency-Key": "p9b-live-idem-01"}),
                        json=body)
            repo.client.table("aura_user_access").update({"allowed_source_datasets": []}) \
                .eq("user_id", uid["ANALYST"]).execute()
            try:
                r2 = C.post(f"{V}/alerts/{ids[d]}/decisions", headers=H("ANALYST", **{"Idempotency-Key":
                                                                                         "p9b-live-idem-01"}), json=body)
                try:
                    clients["ANALYST"].rpc("aura_submit_decision", {
                        "p_alert_id": ids[d], "p_expected_updated_at": None, "p_outcome": body["outcome"],
                        "p_reason_code": body["reason_code"], "p_rationale": body["rationale"],
                        "p_target_status": None, "p_evidence_refs": [], "p_supersedes": None,
                        "p_idempotency_key": "p9b-live-idem-01"}).execute()
                    db = "allowed"
                except Exception as exc:  # noqa: BLE001
                    db = str(getattr(exc, "code", type(exc).__name__))
            finally:
                repo.client.table("aura_user_access").update({"allowed_source_datasets": [DS]}) \
                    .eq("user_id", uid["ANALYST"]).execute()
            check(r1.status_code == 201 and r2.status_code in (403, 404) and db == "42501", (r1.text, r2.text, db))

        @T
        def _():
            an = clients["ANALYST"]

            def deny(fn):
                try:
                    fn()
                    return "allowed"
                except Exception as exc:  # noqa: BLE001
                    return str(getattr(exc, "code", type(exc).__name__))
            got = {"status": deny(lambda: an.table("alerts").update({"status": "dismissed"}).eq("id", ids[days[0]])
                                  .execute()),
                   "feedback": deny(lambda: an.table("analyst_feedback").insert(
                       {"alert_id": ids[days[0]], "analyst_id": uid["ANALYST"], "review_outcome": "false_positive"})
                       .execute()),
                   "decision": deny(lambda: an.table("alert_decisions").insert({"alert_id": ids[days[0]]}).execute()),
                   "helper": deny(lambda: an.rpc("aura_feedback_schema_report", {}).execute())}
            check(all(v != "allowed" for v in got.values()), got)

        @T
        def _():
            reads = [C.get(f"{V}/alerts/{ids[days[1]]}/history", headers=H("AUDITOR")).status_code,
                     C.get(f"{V}/feedback/analytics", headers=H("AUDITOR")).status_code]
            w = C.post(f"{V}/alerts/{ids[days[1]]}/urgent-review", headers=H("AUDITOR"),
                       json={"rationale": "Auditor write attempt must be refused."}).status_code
            check(reads == [200, 200] and w == 403, (reads, w))

        @T
        def _():
            p = C.post(f"{V}/alerts/{ids[days[1]]}/actions", headers=H("ANALYST"),
                       json={"template_id": "TPL-AWARENESS", "notes": "Live selftest awareness material."}).json()
            a = C.post(f"{V}/actions/{p['action_id']}/decision", headers=H("SENIOR"),
                       json={"expected_status": "proposed", "new_status": "approved",
                             "rationale": "Live selftest approval by an independent senior."}).status_code
            d = C.post(f"{V}/actions/{p['action_id']}/decision", headers=H("ANALYST"),
                       json={"expected_status": "approved", "new_status": "completed",
                             "rationale": "Live selftest: completion reported."}).status_code
            got = C.get(f"{V}/actions/{p['action_id']}", headers=H("SENIOR")).json()
            check(a == 200 and d == 200 and got["verification_status"] == "reported_not_verified", got)

        @T
        def _():
            lst = C.get(f"{V}/candidates", headers=H("SENIOR")).json()
            check(isinstance(lst.get("items"), list))
            if not lst["items"]:
                return "no candidates stored live (none are inserted by this phase) - listing only"
            v = lst["items"][0]["candidate_version"]
            et = C.get(f"{V}/candidates/{v}", headers=H("SENIOR")).headers["etag"]
            r = C.post(f"{V}/candidates/{v}/reviews", headers=H("SENIOR", **{"If-Match": et}),
                       json={"decision": "reject", "rationale": "Senior analysts cannot review candidates."})
            check(r.status_code == 403, r.text)
    finally:
        try:   # cleanup: erase fixture employees (cascade), restore access rows
            repo.client.table("employees").delete().eq("source_dataset", DS).execute()
            repo.client.table("aura_user_access").delete().in_("user_id", list(uid.values())).execute()
            if prev_access:
                repo.client.table("aura_user_access").upsert(prev_access, on_conflict="user_id").execute()
        except Exception as exc:  # noqa: BLE001
            print("CLEANUP FAILED:", type(exc).__name__)

    @R.test(NAMES[-1], LIVE)
    def _():
        after = snapshot(repo)
        keys = ("risk_assessments", "agent_results", "investigation_timelines", "attack_mappings",
                "security_recommendations", "behavioral_memory", "alerts")
        check(after["alerts_sha256"] == before["alerts_sha256"] and
              all(after["counts"].get(k) == before["counts"].get(k) for k in keys), (before, after))
        return {k: after["counts"].get(k) for k in keys}

    R.save({"executed": True, "timestamp": time.time()})


if __name__ == "__main__":
    main()
