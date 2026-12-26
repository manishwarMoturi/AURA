"""
Database-layer tests.

* supabase_live  : real calls to the Supabase project in .env. Once the
                   migrations are applied this runs a full round trip in an
                   isolated 'aura_selftest' namespace, deleted afterwards.
                   Audit rows are append-only and stay, by design. Tests
                   that need end-user JWTs (analyst, senior analyst, auditor)
                   are reported BLOCKED unless test identities are configured.
* local_postgres : results of scripts/validate_migrations_local.py.
* synthetic_unit : LocalRepository contract, error handling, secret hygiene.

Secrets are never printed. The run also scans generated reports for the keys.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
import uuid
from datetime import date, timedelta

import numpy as np

from aura_test_harness import ROOT, Results

from backend.core.config import REPORTS_DIR, Settings, load_settings
from backend.database.client import (
    ConstraintViolation, DatabaseError, DatabaseUnavailable, InvalidCredentials, MissingCredentials,
    PermissionDenied, SchemaNotReady, classify_exception, create_supabase_client, verify_connection,
)
from backend.database.repositories import LocalRepository, SupabaseRepository

LIVE, PG, SYN = "supabase_live", "local_postgres", "synthetic_unit"
TEST_DATASET = "aura_selftest"
FX = "selftest_fx_v1"
AURA_TABLES = ("employees", "daily_activity_features", "behavioral_baselines", "behavioral_memory",
               "detection_results", "alerts", "analyst_feedback", "audit_logs", "aura_user_access")


def daily(eid, d, fx=FX, **kw):
    dow = date.fromisoformat(d).weekday()
    row = {"employee_id": eid, "activity_date": d, "logon_count": 2, "logoff_count": 2, "after_hours_logon": 0,
           "weekend_logon": 0, "distinct_pcs": 1, "usb_connect": 0, "usb_disconnect": 0, "usb_connect_after_hours": 0,
           "http_visits": 30, "http_after_hours": 1, "http_job_sites": 0, "http_leak_sites": 0, "http_cloud_storage": 0,
           "day_of_week": dow, "is_weekend": int(dow >= 5), "email_evidence": {"emails_sent": 3},
           "file_evidence": {"removable_media_file_copies": 0},
           "data_completeness": {s: True for s in ("logon", "device", "http", "email", "file")},
           "completeness_status": "complete", "activity_present": True, "feature_extraction_version": fx,
           "supporting_event_refs": {"source": "synthetic selftest"}}
    if row["is_weekend"]:
        row["weekend_logon"] = row["logon_count"]
    row.update(kw)
    return row


def detection(eid, d, fx=FX, **kw):
    row = {"employee_id": eid, "activity_date": d, "xgboost_score": 0.95, "classification": "suspicious",
           "threshold_value": 0.93, "feature_extraction_version": fx, "model_version": "selftest_model",
           "threshold_version": "selftest_thr", "data_quality_warnings": ["synthetic selftest"]}
    row.update(kw)
    return row


def raises(fn, *exc_types):
    try:
        fn()
        return False, "accepted"
    except exc_types as exc:
        return True, f"{type(exc).__name__}: {str(exc)[:150]}"


def main():
    R = Results("supabase")
    settings = load_settings()

    # ---------------- secret handling / error mapping ----------------
    def t_masking():
        txt = repr(settings) + json.dumps(settings.describe())
        leak = any(k and k in txt for k in (settings.supabase_secret_key, settings.supabase_publishable_key))
        return settings.has_supabase_credentials and not leak, settings.describe()
    R.run("credentials read from .env; repr/describe never expose keys", SYN, t_masking)

    def t_gitignore():
        r = subprocess.run(["git", "check-ignore", "-q", ".env"], cwd=ROOT)
        r2 = subprocess.run(["git", "check-ignore", "-q", ".env.example"], cwd=ROOT)
        return r.returncode == 0 and r2.returncode == 1, f".env ignored={r.returncode == 0}; .env.example tracked={r2.returncode == 1}"
    R.run(".env is git-ignored and .env.example is not", SYN, t_gitignore)

    R.run("missing credentials raise MissingCredentials", SYN,
          lambda: raises(lambda: create_supabase_client(Settings(None, None)), MissingCredentials))

    def t_network_failure():
        s = Settings("http://127.0.0.1:9", "sb_secret_dummy_value_for_network_test", "supabase")
        c = create_supabase_client(s, timeout_sec=2)
        t0 = time.perf_counter()
        try:
            SupabaseRepository(settings=s, client=c).get_employee("x", "y")
            return False, "no error"
        except DatabaseUnavailable as exc:
            return "sb_secret_dummy" not in str(exc), f"DatabaseUnavailable after retries in {time.perf_counter() - t0:.1f}s"
    R.run("network failure is retried then raised as DatabaseUnavailable (no secret in message)", SYN, t_network_failure)

    def t_err_mapping():
        def mk(code):
            class E(Exception):
                pass
            e = E("x")
            e.code = code
            return e
        m = {c: type(classify_exception(mk(c))).__name__ for c in ("PGRST205", "42501", "23505", "23503", "23514")}
        ok = m == {"PGRST205": "SchemaNotReady", "42501": "PermissionDenied", "23505": "ConstraintViolation",
                   "23503": "ConstraintViolation", "23514": "ConstraintViolation"}
        return ok, json.dumps(m)
    R.run("SQLSTATE mapping: missing table / 42501 / unique / FK / CHECK", SYN, t_err_mapping)

    # ---------------- live Supabase ----------------
    status = None

    def t_live_connect():
        nonlocal status
        c = create_supabase_client(settings)
        status = verify_connection(c, settings)
        R.extra["live_connection"] = {k: status[k] for k in ("authenticated", "schema_ready", "latency_sec")}
        R.extra["live_tables"] = status["tables"]
        return status["authenticated"], R.extra["live_connection"]
    R.run("live connection to Supabase authenticates with the secret key", LIVE, t_live_connect)

    def t_live_invalid_key():
        bad = Settings(settings.supabase_url, "sb_secret_" + "x" * 31, "supabase")
        return raises(lambda: SupabaseRepository(settings=bad).get_employee("x", "y"), InvalidCredentials)
    R.run("invalid key is rejected and mapped to InvalidCredentials", LIVE, t_live_invalid_key)

    schema_ready = bool(status and status["schema_ready"])
    R.extra["schema_ready"] = schema_ready

    def t_live_schema():
        missing = [t for t, v in (status or {}).get("tables", {}).items() if v != "ok"]
        if missing:
            return None, (f"BLOCKED: migrations not applied on Supabase (missing: {missing}). "
                          "Run 001/002/003 in the Supabase SQL Editor.")
        return True, "all 9 AURA tables reachable through PostgREST"
    R.run("AURA schema present and recognised by PostgREST", LIVE, t_live_schema)

    live_names = [
        "schema report: 9 tables with RLS, pgvector, vector(384), HNSW cosine index, RPCs, no anon grants",
        "employee upsert is idempotent (namespaced identity)",
        "daily upsert idempotent; a second extraction version coexists without overwrite",
        "server CHECKs reject negative count and day_of_week/date mismatch",
        "baseline storage + future-history baseline rejected",
        "pgvector insert of real MiniLM embeddings; DB cosine == local cosine",
        "RPC filters: future days, other dataset, template and extraction version",
        "composite FKs: cross-employee detection and alert rejected",
        "alert insert-if-absent preserves analyst status on re-ingestion",
        "RPC feedback cutoff: future feedback invisible to historical replay",
        "audit rows written by triggers (employees/daily/detection/alert status/feedback) with actor header",
        "audit log: service_role cannot UPDATE or DELETE audit rows",
        "anonymous (publishable key) cannot read AURA tables or call the RPC",
        "storage usage via aura_storage_usage()",
        "self-test namespace cleaned up",
    ]
    identity_tests = [
        "analyst reads only employees of datasets granted to it",
        "unauthorised authenticated user (no access row) sees no employee data",
        "analyst cannot SELECT behavioral_memory directly (RPC only)",
        "analyst same-employee RPC allowed; cross-employee scopes refused",
        "analyst RPC with an unauthorised source dataset refused",
        "senior analyst with grant may use historical_patterns in its dataset",
        "analyst cannot submit feedback as another analyst; own feedback accepted",
        "analyst may change alerts.status but not risk_score",
        "analyst cannot read or write audit logs",
        "auditor reads audit logs but no employee data",
        "access-permission changes are audited",
    ]
    creds = test_identity_credentials()
    if not schema_ready:
        for name in live_names + identity_tests:
            R.add(name, LIVE, None, "BLOCKED: Supabase schema not applied yet")
    else:
        run_live(R, settings, live_names)
        if creds is None:
            for name in identity_tests:
                R.add(name, LIVE, None,
                      "BLOCKED (DEFERRED by project decision 2026-12-15): Supabase test accounts not created "
                      "(AURA_TEST_{ANALYST,SENIOR,AUDITOR,OUTSIDER}_{EMAIL,PASSWORD}). NOT passed live; the same "
                      "policies are verified only on local PostgreSQL with simulated JWT claims. "
                      "See reports/supabase_test_accounts.md")
        else:
            run_identity_live(R, settings, identity_tests, creds)

    # ---------------- local PostgreSQL migration validation ----------------
    def t_pg():
        p = REPORTS_DIR / "migration_validation_local.json"
        if not p.exists():
            return None, "run scripts/validate_migrations_local.py"
        d = json.loads(p.read_text(encoding="utf-8"))
        return d["n_failed"] == 0, (f"{d['n_passed']}/{d['n_tests']} migration/RLS assertions passed on "
                                    f"{d['postgres_version'][:16]} (pgvector NOT validated locally)")
    R.run("SQL migrations, constraints and RLS validated on real PostgreSQL", PG, t_pg)

    # ---------------- LocalRepository contract ----------------
    run_local_contract(R)
    R.save()

    # ---------------- secret scan over generated artifacts ----------------
    keys = [k for k in (settings.supabase_secret_key, settings.supabase_publishable_key, settings.database_url) if k]
    hits = []
    for p in list(REPORTS_DIR.glob("*.json")) + list(REPORTS_DIR.glob("*.md")) + list(REPORTS_DIR.glob("*.log")) + \
            list((ROOT / "data" / "processed" / "local_db").glob("*.json")):
        txt = p.read_text(encoding="utf-8", errors="ignore")
        if any(k in txt for k in keys):
            hits.append(p.name)
    R.add("no Supabase key appears in any report, log or local snapshot", SYN, not hits, f"files containing a key: {hits}")
    R.save()


# ---------------------------------------------------------------------------
IDENTITY_ROLES = ("ANALYST", "SENIOR", "AUDITOR", "OUTSIDER")


def test_identity_credentials():
    """Email/password of the 4 Supabase test accounts, read from .env (never printed)."""
    out = {}
    for r in IDENTITY_ROLES:
        e, pw = os.getenv(f"AURA_TEST_{r}_EMAIL"), os.getenv(f"AURA_TEST_{r}_PASSWORD")
        if not e or not pw:
            return None
        out[r] = (e.strip(), pw)
    return out


def run_identity_live(R: Results, settings, names, creds):
    """Live RLS / RPC checks with real Supabase users.

    The service role creates temporary aura_user_access rows and a
    two-dataset fixture, each test user signs in with the publishable key,
    and everything except the audit rows is removed at the end."""
    from supabase import ClientOptions, create_client

    svc = SupabaseRepository(settings=settings, actor="aura-selftest-rls")
    try:      # migration 009 deployed? (changes the expected answers of the feedback / status tests)
        svc.client.rpc("aura_feedback_schema_report", {}).execute()
        HAS_009 = True
    except Exception:  # noqa: BLE001
        HAS_009 = False
    ds_a, ds_b = "aura_selftest_rls_a", "aura_selftest_rls_b"
    it = iter(names)
    clients, uids = {}, {}

    def run(fn):
        R.run(next(it), LIVE, fn)

    def sign_in(role):
        c = create_client(settings.supabase_url, settings.supabase_publishable_key,
                          options=ClientOptions(auto_refresh_token=False, persist_session=False))
        email, pw = creds[role]
        sess = c.auth.sign_in_with_password({"email": email, "password": pw})
        c.postgrest.auth(sess.session.access_token)
        return c, sess.user.id

    def deny(fn):
        try:
            res = fn()
            data = getattr(res, "data", None)
            return f"allowed({len(data) if isinstance(data, list) else 'ok'})"
        except Exception as exc:  # noqa: BLE001
            return type(classify_exception(exc, settings)).__name__

    try:
        for role in IDENTITY_ROLES:
            clients[role], uids[role] = sign_in(role)
    except Exception as exc:  # noqa: BLE001
        msg = f"BLOCKED: test account sign-in failed ({type(exc).__name__}); check the accounts and .env"
        for n in names:
            R.add(n, LIVE, None, msg)
        return

    # ---- fixture (service role) ----
    access_rows = [
        {"user_id": uids["ANALYST"], "app_role": "analyst", "allowed_source_datasets": [ds_a]},
        {"user_id": uids["SENIOR"], "app_role": "senior_analyst", "allowed_source_datasets": [ds_a],
         "can_view_reviewed_incidents": True},
        {"user_id": uids["AUDITOR"], "app_role": "auditor", "allowed_source_datasets": []},
    ]
    svc._exec(lambda: svc.client.table("aura_user_access").upsert(access_rows, on_conflict="user_id"))
    ea = svc.upsert_employees([{"source_dataset": ds_a, "source_user_id": "RLS_A1"},
                               {"source_dataset": ds_a, "source_user_id": "RLS_A2"}])
    eb = svc.upsert_employees([{"source_dataset": ds_b, "source_user_id": "RLS_B1"}])
    a1, a2, b1 = ea[0]["id"], ea[1]["id"], eb[0]["id"]
    svc.upsert_daily_features([daily(e, "2010-06-01") for e in (a1, a2, b1)])
    rng = np.random.default_rng(1)
    vec = rng.normal(size=384)
    vec /= np.linalg.norm(vec)
    vers = {"feature_extraction_version": FX, "embedding_model_version": "selftest_emb",
            "summary_template_version": "selftest_tpl"}
    svc.upsert_memories([{"employee_id": e, "activity_date": "2010-06-01", "summary": "selftest", "embedding": vec.tolist(),
                          "evidence_refs": {}, **vers} for e in (a1, a2, b1)])
    det = svc.upsert_detection(detection(a1, "2010-06-01"))
    alert = svc.create_alert({"employee_id": a1, "detection_id": det["id"], "created_at": "2010-06-02T09:00:00+00:00"})

    def rpc(c, scope, dataset=ds_a, emp=None):
        return c.rpc("match_behavioral_memory", {
            "p_query_embedding": vec.tolist(), "p_source_dataset": dataset, "p_before_date": "2010-07-01",
            "p_embedding_model_version": "selftest_emb", "p_summary_template_version": "selftest_tpl",
            "p_feature_extraction_version": FX, "p_scope": scope, "p_employee_id": emp, "p_match_count": 10}).execute()

    an, sn, au, out = clients["ANALYST"], clients["SENIOR"], clients["AUDITOR"], clients["OUTSIDER"]
    try:
        def t_scope():
            ids = {r["source_dataset"] for r in (an.table("employees").select("source_dataset")
                                                 .in_("source_dataset", [ds_a, ds_b]).execute().data or [])}
            n_b = len(an.table("daily_activity_features").select("id").eq("employee_id", b1).execute().data or [])
            return ids == {ds_a} and n_b == 0, f"datasets visible={sorted(ids)}; dataset-B daily rows={n_b}"
        run(t_scope)

        def t_outsider():
            n_e = len(out.table("employees").select("id").in_("source_dataset", [ds_a, ds_b]).execute().data or [])
            n_d = len(out.table("daily_activity_features").select("id").in_("employee_id", [a1, b1]).execute().data or [])
            r = deny(lambda: rpc(out, "same_employee", emp=a1))
            return n_e == 0 and n_d == 0 and r == "PermissionDenied", f"employees={n_e} daily={n_d} rpc={r}"
        run(t_outsider)

        def t_mem_direct():
            r1 = deny(lambda: an.table("behavioral_memory").select("id").limit(1).execute())
            r2 = deny(lambda: sn.table("behavioral_memory").select("id").limit(1).execute())
            return r1 == r2 == "PermissionDenied", f"analyst={r1} senior={r2}"
        run(t_mem_direct)

        def t_scopes():
            same = deny(lambda: rpc(an, "same_employee", emp=a1))
            hp = deny(lambda: rpc(an, "historical_patterns"))
            ri = deny(lambda: rpc(an, "reviewed_incidents"))
            return same == "allowed(1)" and hp == ri == "PermissionDenied", f"same={same} historical={hp} reviewed={ri}"
        run(t_scopes)

        def t_dataset():
            r1 = deny(lambda: rpc(an, "same_employee", dataset=ds_b, emp=b1))
            r2 = deny(lambda: rpc(an, "same_employee", dataset=ds_a, emp=b1))   # alternative filter: B employee via A
            return r1 == "PermissionDenied" and r2 in ("allowed(0)", "PermissionDenied"), f"other dataset={r1}; B employee via A={r2}"
        run(t_dataset)

        def t_senior():
            hp = deny(lambda: rpc(sn, "historical_patterns"))
            other = deny(lambda: rpc(sn, "historical_patterns", dataset=ds_b))
            return hp == "allowed(2)" and other == "PermissionDenied", f"dataset A={hp}; dataset B={other}"
        run(t_senior)

        def t_feedback():
            fake = deny(lambda: an.table("analyst_feedback").insert(
                {"alert_id": alert["id"], "analyst_id": uids["SENIOR"], "review_outcome": "false_positive"},
                returning="minimal").execute())
            own = deny(lambda: an.table("analyst_feedback").insert(
                {"alert_id": alert["id"], "analyst_id": uids["ANALYST"], "review_outcome": "needs_more_information",
                 "review_notes": "selftest"}, returning="minimal").execute())
            backdate = deny(lambda: an.table("analyst_feedback").insert(
                {"alert_id": alert["id"], "analyst_id": uids["ANALYST"], "review_outcome": "false_positive",
                 "reviewed_at": "2010-06-03T00:00:00+00:00"}, returning="minimal").execute())
            if HAS_009:   # 009 revokes direct feedback inserts: every insert must be refused
                return fake == own == backdate == "PermissionDenied", \
                    f"009: as other analyst={fake}; own={own}; backdated={backdate}"
            return fake == "PermissionDenied" and own.startswith("allowed") and backdate == "PermissionDenied", \
                f"as other analyst={fake}; own={own}; backdated={backdate}"
        run(t_feedback)

        def t_columns():
            st_ok = deny(lambda: an.table("alerts").update({"status": "under_review"}, returning="minimal")
                         .eq("id", alert["id"]).execute())
            risk = deny(lambda: an.table("alerts").update({"risk_score": 99}, returning="minimal").eq("id", alert["id"]).execute())
            emp = deny(lambda: an.table("employees").update({"role": "x"}, returning="minimal").eq("id", a1).execute())
            cur = svc.get_alerts(employee_id=a1)[0]
            if HAS_009:   # 009 revokes direct status updates (use aura_change_alert_status / decisions)
                return st_ok == risk == emp == "PermissionDenied", f"009: status={st_ok}; risk={risk}; employees={emp}"
            return st_ok.startswith("allowed") and risk == emp == "PermissionDenied" and cur["status"] == "under_review" \
                and cur["risk_score"] is None, f"status={st_ok} risk_score={risk} employees={emp}"
        run(t_columns)

        def t_analyst_audit():
            rd = len(an.table("audit_logs").select("id").limit(5).execute().data or [])
            wr = deny(lambda: an.table("audit_logs").insert({"actor": "x", "action": "insert", "resource_type": "x"},
                                                            returning="minimal").execute())
            return rd == 0 and wr == "PermissionDenied", f"rows visible={rd}; insert={wr}"
        run(t_analyst_audit)

        def t_auditor():
            rd = len(au.table("audit_logs").select("id").limit(5).execute().data or [])
            emp = len(au.table("employees").select("id").in_("source_dataset", [ds_a, ds_b]).execute().data or [])
            upd = deny(lambda: au.table("audit_logs").update({"action": "x"}, returning="minimal").gt("id", 0).execute())
            return rd > 0 and emp == 0 and upd == "PermissionDenied", f"audit rows={rd}; employees={emp}; update={upd}"
        run(t_auditor)

        def t_access_audit():
            logs = svc._exec(lambda: svc.client.table("audit_logs").select("resource_id,action")
                             .eq("resource_type", "aura_user_access").order("id", desc=True).limit(50)).data
            mine = [l for l in logs if l["resource_id"] in {uids["ANALYST"], uids["SENIOR"], uids["AUDITOR"]}]
            return len(mine) >= 3, f"{len(mine)} aura_user_access audit rows for the test users"
        run(t_access_audit)
    finally:
        svc._exec(lambda: svc.client.table("employees").delete().in_("source_dataset", [ds_a, ds_b]))
        svc._exec(lambda: svc.client.table("aura_user_access").delete().in_(
            "user_id", [uids["ANALYST"], uids["SENIOR"], uids["AUDITOR"]]))
        for c in clients.values():
            try:
                c.auth.sign_out()
            except Exception:  # noqa: BLE001
                pass


# ---------------------------------------------------------------------------
def run_local_contract(R: Results):
    lr = LocalRepository(actor="selftest")
    e = lr.upsert_employees([{"source_dataset": "cert_r4.2", "source_user_id": "AAA0001"}])[0]
    e2 = lr.upsert_employees([{"source_dataset": "cert_r5.2", "source_user_id": "AAA0001"}])[0]
    e3 = lr.upsert_employees([{"source_dataset": "cert_r4.2", "source_user_id": "BBB0002"}])[0]

    R.run("same source_user_id in two datasets -> two employees", SYN,
          lambda: (e["id"] != e2["id"] and len(lr.tables["employees"]) == 3, ""))

    def t_dup():
        lr.upsert_daily_features([daily(e["id"], "2010-06-01")])
        lr.upsert_daily_features([daily(e["id"], "2010-06-01", logon_count=5, logoff_count=5)])
        rows = lr.get_daily_features(e["id"], "2010-06-01", "2010-06-02", FX)
        return len(rows) == 1 and rows[0]["logon_count"] == 5, f"rows={len(rows)}"
    R.run("duplicate daily record (same version) updates in place", SYN, t_dup)

    def t_version_coexist():
        lr.upsert_daily_features([daily(e["id"], "2010-06-01", fx="selftest_fx_v2", logon_count=9, logoff_count=9)])
        v1 = lr.get_daily_features(e["id"], "2010-06-01", "2010-06-02", FX)
        v2 = lr.get_daily_features(e["id"], "2010-06-01", "2010-06-02", "selftest_fx_v2")
        return len(v1) == 1 and len(v2) == 1 and v1[0]["logon_count"] == 5 and v2[0]["logon_count"] == 9, \
            "v1 row untouched (5 logons), v2 row stored separately (9 logons)"
    R.run("a new extraction version never overwrites the old one; reads are version-filtered", SYN, t_version_coexist)

    for name, kw in [("negative count", {"logon_count": -1}), ("fractional count", {"usb_connect": 1.5}),
                     ("boolean as count", {"usb_connect": True}),
                     ("weekend flag inconsistent", {"is_weekend": 1}), ("after-hours > logons", {"after_hours_logon": 9}),
                     ("day_of_week does not match date", {"day_of_week": 4}),
                     ("bad completeness status", {"completeness_status": "maybe"})]:
        R.run(f"invalid daily row rejected: {name}", SYN,
              lambda kw=kw: raises(lambda: lr.upsert_daily_features([daily(e["id"], "2010-06-02", **kw)]),
                                   ConstraintViolation))

    R.run("unknown employee rejected (foreign key)", SYN,
          lambda: raises(lambda: lr.upsert_daily_features([daily(str(uuid.uuid4()), "2010-06-03")]), ConstraintViolation))

    # baselines: version isolation
    def t_baseline_versions():
        base = {"employee_id": e["id"], "baseline_date": "2010-06-08", "window_days": 7, "day_scope": "all",
                "history_start": "2010-06-01", "history_end": "2010-06-07", "n_observations": 5, "min_required": 4,
                "status": "ok", "feature_means": {"logon_count": 2.0}, "baseline_version": "b1",
                "feature_extraction_version": FX}
        lr.upsert_baselines([base, {**base, "feature_extraction_version": "selftest_fx_v2",
                                    "feature_means": {"logon_count": 9.0}}])
        a = lr.get_baselines(e["id"], "2010-06-08", "b1", FX)
        b = lr.get_baselines(e["id"], "2010-06-08", "b1", "selftest_fx_v2")
        return len(a) == 1 and len(b) == 1 and a[0]["feature_means"]["logon_count"] == 2.0, "two baselines, one per version"
    R.run("baselines are keyed by extraction version (no mixing / no overwrite)", SYN, t_baseline_versions)

    def t_baseline_mix_refused():
        from backend.services.baseline_service import BaselineService
        svc = BaselineService(lr, feature_version=FX)
        hist = [daily(e["id"], "2010-06-01"), daily(e["id"], "2010-06-02", fx="selftest_fx_v2")]
        return raises(lambda: svc.build(e["id"], "2010-06-10", persist=False, history=hist), ValueError)
    R.run("BaselineService refuses history that mixes extraction versions", SYN, t_baseline_mix_refused)

    # detections / alerts consistency
    d_own = lr.get_daily_features(e["id"], "2010-06-01", "2010-06-02", FX)[0]
    lr.upsert_daily_features([daily(e3["id"], "2010-06-01")])
    d_other = lr.get_daily_features(e3["id"], "2010-06-01", "2010-06-02", FX)[0]

    R.run("detection referencing another employee's daily record is rejected", SYN,
          lambda: raises(lambda: lr.upsert_detection(detection(e["id"], "2010-06-01", daily_feature_id=d_other["id"])),
                         ConstraintViolation))
    R.run("detection referencing a daily record of another date is rejected", SYN,
          lambda: raises(lambda: lr.upsert_detection(detection(e["id"], "2010-06-02", daily_feature_id=d_own["id"])),
                         ConstraintViolation))
    det = lr.upsert_detection(detection(e["id"], "2010-06-01", daily_feature_id=d_own["id"]))
    det3 = lr.upsert_detection(detection(e3["id"], "2010-06-01", daily_feature_id=d_other["id"]))

    def t_det_versions():
        n0 = len(lr.tables["detection_results"])
        lr.upsert_detection(detection(e["id"], "2010-06-01"))                                   # same key -> update
        lr.upsert_detection(detection(e["id"], "2010-06-01", threshold_version="selftest_thr_v2"))  # new key
        lr.upsert_detection(detection(e["id"], "2010-06-01", fx="selftest_fx_v2"))              # new key
        return len(lr.tables["detection_results"]) == n0 + 2, f"{n0} -> {len(lr.tables['detection_results'])}"
    R.run("detections keyed by extraction/model/threshold version", SYN, t_det_versions)

    R.run("alert referencing another employee's detection is rejected", SYN,
          lambda: raises(lambda: lr.create_alert({"employee_id": e["id"], "detection_id": det3["id"]}), ConstraintViolation))
    R.run("alert dated before its activity day is rejected", SYN,
          lambda: raises(lambda: lr.create_alert({"employee_id": e["id"], "detection_id": det["id"],
                                                  "created_at": "2010-05-30T00:00:00+00:00"}), ConstraintViolation))

    def t_alert_idem():
        a1 = lr.create_alert({"employee_id": e["id"], "detection_id": det["id"], "created_at": "2010-06-02T09:00:00+00:00"})
        lr.update_alert_status(a1["id"], "under_review")
        fb = lr.add_feedback({"alert_id": a1["id"], "analyst_id": "analyst-1", "review_outcome": "benign_explained",
                              "reviewed_at": "2010-06-03T10:00:00+00:00"})
        a2 = lr.create_alert({"employee_id": e["id"], "detection_id": det["id"], "status": "open"})
        cur = lr.get_alerts(employee_id=e["id"])
        ok = (a1["created"] and not a2["created"] and a2["id"] == a1["id"] and len(cur) == 1
              and cur[0]["status"] == "under_review" and len(lr.tables["analyst_feedback"]) == 1 and fb["id"])
        return ok, f"second create returned existing alert; status={cur[0]['status']}"
    R.run("re-ingestion returns the existing alert and preserves review status and feedback", SYN, t_alert_idem)

    R.run("feedback dated before its alert is rejected", SYN,
          lambda: raises(lambda: lr.add_feedback({"alert_id": lr.get_alerts(employee_id=e["id"])[0]["id"],
                                                  "analyst_id": "a", "review_outcome": "false_positive",
                                                  "reviewed_at": "2010-06-01T00:00:00+00:00"}), ConstraintViolation))

    def t_audit():
        types = {}
        for a in lr.audit_logs:
            types.setdefault(a["resource_type"], set()).add(a["action"])
        status_change = [a for a in lr.audit_logs if a["resource_type"] == "alerts" and a["action"] == "update"]
        need = {"employees", "daily_activity_features", "behavioral_baselines", "detection_results", "alerts",
                "analyst_feedback"}
        ok = need <= set(types) and status_change and status_change[0]["details"]["new_status"] == "under_review" \
            and all(a["actor"] == "service_role:selftest" for a in lr.audit_logs)
        return ok, json.dumps({k: sorted(v) for k, v in types.items()})
    R.run("local audit emulation covers ingestion, detection, alert status change and feedback", SYN, t_audit)

    def t_storage():
        u = lr.storage_usage()
        return u["total_bytes"] > 0, u["method"]
    R.run("storage usage estimate available", SYN, t_storage)


# ---------------------------------------------------------------------------
def run_live(R: Results, settings, names):
    repo = SupabaseRepository(settings=settings, actor="aura-selftest")
    uid, uid2 = f"SELFTEST_{uuid.uuid4().hex[:8]}", f"SELFTEST_{uuid.uuid4().hex[:8]}"
    st: dict = {}
    it = iter(names)

    def run(fn):
        R.run(next(it), LIVE, fn)

    def t_schema():
        rep = repo.schema_report()
        R.extra["live_schema_report"] = rep
        tables = rep.get("tables") or {}
        fns = set(rep.get("functions") or [])
        checks = {
            "nine_tables": sorted(tables) == sorted(AURA_TABLES),
            "rls_all": all(tables.values()),
            "vector_extension": bool(rep.get("vector_extension")),
            "embedding_vector384": "vector(384)" in str(rep.get("embedding_type")),
            "hnsw_cosine": "hnsw" in str(rep.get("hnsw_index")) and "vector_cosine_ops" in str(rep.get("hnsw_index")),
            "rpc_match": "match_behavioral_memory" in fns,
            "rpc_storage": "aura_storage_usage" in fns,
            "anon_grants_zero": rep.get("anon_table_grants") == 0,
            "composite_fks": {"dr_daily_feature_same_employee_date", "alerts_detection_same_employee"}
                             <= set(rep.get("constraints") or {}),
            "no_memory_table_policy": not any(p.startswith("behavioral_memory.") for p in rep.get("policies") or []),
        }
        R.extra["live_schema_checks"] = checks
        return all(checks.values()), json.dumps(checks)
    run(t_schema)

    def t_emp():
        a = repo.upsert_employees([{"source_dataset": TEST_DATASET, "source_user_id": uid, "role": "Tester"}])
        b = repo.upsert_employees([{"source_dataset": TEST_DATASET, "source_user_id": uid, "role": "Tester"}])
        repo.upsert_employees([{"source_dataset": TEST_DATASET, "source_user_id": uid2}])
        st["eid"] = repo.get_employee(TEST_DATASET, uid)["id"]
        st["eid2"] = repo.get_employee(TEST_DATASET, uid2)["id"]
        n = len(repo.list_employees(TEST_DATASET))
        return a[0]["id"] == b[0]["id"] == st["eid"] and n == 2, f"{n} selftest employees after 3 upserts"
    run(t_emp)

    def t_daily():
        rows = [daily(st["eid"], f"2010-06-0{i}") for i in range(1, 8)]
        repo.upsert_daily_features(rows)
        repo.upsert_daily_features(rows)
        repo.upsert_daily_features([daily(st["eid"], "2010-06-01", fx="selftest_fx_v2", logon_count=9, logoff_count=9)])
        repo.upsert_daily_features([daily(st["eid2"], "2010-06-01")])
        v1 = repo.get_daily_features(st["eid"], "2010-06-01", "2010-07-01", FX)
        v2 = repo.get_daily_features(st["eid"], "2010-06-01", "2010-07-01", "selftest_fx_v2")
        st["daily1"] = v1[0]
        st["daily_other"] = repo.get_daily_features(st["eid2"], "2010-06-01", "2010-06-02", FX)[0]
        return len(v1) == 7 and len(v2) == 1 and v1[0]["logon_count"] == 2, f"v1 rows={len(v1)} (logons {v1[0]['logon_count']}), v2 rows={len(v2)}"
    run(t_daily)

    def t_checks():
        a = raises(lambda: repo._exec(lambda: repo.client.table("daily_activity_features").insert(
            daily(st["eid"], "2010-06-20", logon_count=-1))), ConstraintViolation)
        b = raises(lambda: repo._exec(lambda: repo.client.table("daily_activity_features").insert(
            daily(st["eid"], "2010-06-21", day_of_week=4, is_weekend=0))), ConstraintViolation)
        return a[0] and b[0], f"negative: {a[1][:70]} | dow: {b[1][:70]}"
    run(t_checks)

    def t_baseline():
        ok_row = {"employee_id": st["eid"], "baseline_date": "2010-06-08", "window_days": 7, "day_scope": "all",
                  "history_start": "2010-06-01", "history_end": "2010-06-07", "n_observations": 7, "min_required": 4,
                  "status": "ok", "feature_means": {"logon_count": 2.0}, "baseline_version": "selftest",
                  "feature_extraction_version": FX}
        repo.upsert_baselines([ok_row])
        bad = raises(lambda: repo._exec(lambda: repo.client.table("behavioral_baselines").insert(
            {**ok_row, "baseline_date": "2010-06-09", "history_end": "2010-06-09"})), ConstraintViolation)
        n = len(repo.get_baselines(st["eid"], "2010-06-08", "selftest", FX))
        return bad[0] and n == 1, f"ok row stored ({n}); leaking row: {bad[1][:80]}"
    run(t_baseline)

    from backend.services.semantic_memory import SemanticMemory
    sem = SemanticMemory()
    texts = ["Weekday activity. A few logons. Several removable USB device connections, several after hours.",
             "Weekday activity. A few logons. Moderate web browsing.",
             "Weekend activity. One logon outside working hours. Files copied to removable media.",
             "Weekday activity. Several emails sent, internal recipients only.",
             "Weekday activity. Many logons across several computers."]
    vecs = sem.embed(texts)
    mem_dates = ["2010-06-01", "2010-06-02", "2010-06-03", "2010-06-04", "2010-06-05"]

    def mem_row(eid, d, txt, v, **kw):
        return {"employee_id": eid, "activity_date": d, "summary": txt, "embedding": v.tolist(), "evidence_refs": {},
                "feature_extraction_version": FX, "embedding_model_version": "selftest_emb",
                "summary_template_version": "selftest_tpl", **kw}

    vers = dict(embedding_model_version="selftest_emb", summary_template_version="selftest_tpl",
                feature_extraction_version=FX)

    def t_vec():
        repo.upsert_memories([mem_row(st["eid"], d, t, v) for d, t, v in zip(mem_dates, texts, vecs)])
        q = sem.embed(["Weekday activity. USB devices connected after hours."])[0]
        res = repo.match_memories(q.tolist(), source_dataset=TEST_DATASET, before_date="2010-06-30",
                                  scope="same_employee", employee_id=st["eid"], k=5, **vers)
        local = {d: float(np.dot(q, v)) for d, v in zip(mem_dates, vecs)}
        diffs = [abs(float(r["similarity"]) - local[str(r["activity_date"])[:10]]) for r in res]
        order_db = [str(r["activity_date"])[:10] for r in res]
        order_local = sorted(local, key=lambda d: -local[d])
        R.extra["live_cosine_comparison"] = {"db": {str(r["activity_date"])[:10]: round(float(r["similarity"]), 6) for r in res},
                                             "local": {k: round(v, 6) for k, v in local.items()},
                                             "max_abs_diff": max(diffs) if diffs else None}
        ok = len(res) == 5 and max(diffs) < 1e-4 and order_db == order_local
        return ok, f"5 vectors stored; max |db-local| cosine = {max(diffs):.2e}; same ranking={order_db == order_local}"
    run(t_vec)

    def t_filters():
        q = vecs[0].tolist()
        repo.upsert_memories([mem_row(st["eid"], "2010-06-01", texts[0], vecs[0], summary_template_version="selftest_tpl_v0"),
                              mem_row(st["eid"], "2010-06-01", texts[0], vecs[0], feature_extraction_version="selftest_fx_v2")])
        before = repo.match_memories(q, source_dataset=TEST_DATASET, before_date="2010-06-03", scope="same_employee",
                                     employee_id=st["eid"], k=10, **vers)
        other_ds = repo.match_memories(q, source_dataset="cert_r4.2", before_date="2010-06-30", scope="same_employee",
                                       employee_id=st["eid"], k=10, **vers)
        dates = sorted(str(r["activity_date"])[:10] for r in before)
        ok = dates == ["2010-06-01", "2010-06-02"] and other_ds == []
        return ok, f"before 06-03 -> {dates} (one row per version only); other dataset -> {len(other_ds)}"
    run(t_filters)

    def t_fk():
        a = raises(lambda: repo.upsert_detection(detection(st["eid"], "2010-06-01", daily_feature_id=st["daily_other"]["id"])),
                   ConstraintViolation)
        det2 = repo.upsert_detection(detection(st["eid2"], "2010-06-01", daily_feature_id=st["daily_other"]["id"]))
        b = raises(lambda: repo.create_alert({"employee_id": st["eid"], "detection_id": det2["id"]}), ConstraintViolation)
        return a[0] and b[0], f"detection: {a[1][:70]} | alert: {b[1][:70]}"
    run(t_fk)

    def t_alert():
        det = repo.upsert_detection(detection(st["eid"], "2010-06-02"))
        st["det"] = det
        a1 = repo.create_alert({"employee_id": st["eid"], "detection_id": det["id"], "status": "open",
                                "created_at": "2010-06-03T09:00:00+00:00", "supporting_evidence": {"note": "selftest"}})
        repo.update_alert_status(a1["id"], "under_review")
        a2 = repo.create_alert({"employee_id": st["eid"], "detection_id": det["id"], "status": "open"})
        cur = repo.get_alerts(employee_id=st["eid"])
        st["alert"] = a1
        ok = a1["created"] and not a2["created"] and len(cur) == 1 and cur[0]["status"] == "under_review" \
            and cur[0]["risk_score"] is None
        return ok, f"status after re-ingestion={cur[0]['status']}; alerts={len(cur)}"
    run(t_alert)

    def t_cutoff():
        a = st["alert"]
        repo.add_feedback({"alert_id": a["id"], "analyst_id": str(uuid.uuid4()), "review_outcome": "false_positive",
                           "review_notes": "selftest", "reviewed_at": "2010-06-05T10:00:00+00:00"})
        repo.add_feedback({"alert_id": a["id"], "analyst_id": str(uuid.uuid4()), "review_outcome": "true_positive",
                           "review_notes": "selftest", "reviewed_at": "2010-06-20T10:00:00+00:00"})
        q = vecs[1].tolist()

        def outcomes(before, cutoff=None):
            res = repo.match_memories(q, source_dataset=TEST_DATASET, before_date=before, scope="reviewed_incidents",
                                      k=10, feedback_cutoff=cutoff, **vers)
            return [r["review_outcome"] for r in res]
        cases = {"2010-06-05": outcomes("2010-06-05"), "2010-06-06": outcomes("2010-06-06"),
                 "2010-06-30": outcomes("2010-06-30"),
                 "2010-06-30 cutoff 06-10": outcomes("2010-06-30", "2010-06-10T00:00:00+00:00"),
                 "2010-06-06 cutoff 2030 (clamped)": outcomes("2010-06-06", "2030-01-01T00:00:00+00:00")}
        R.extra["live_feedback_cutoff_cases"] = cases
        ok = cases == {"2010-06-05": [], "2010-06-06": ["false_positive"], "2010-06-30": ["true_positive"],
                       "2010-06-30 cutoff 06-10": ["false_positive"], "2010-06-06 cutoff 2030 (clamped)": ["false_positive"]}
        return ok, json.dumps(cases)
    run(t_cutoff)

    def t_audit():
        logs = repo.get_audit_logs(limit=200)
        mine = [l for l in logs if "aura-selftest" in (l.get("actor") or "")]
        kinds = {(l["resource_type"], l["action"]) for l in mine}
        status = [l for l in mine if l["resource_type"] == "alerts" and l["action"] == "update"]
        need = {("employees", "insert"), ("daily_activity_features", "insert"), ("detection_results", "insert"),
                ("alerts", "insert"), ("alerts", "update"), ("analyst_feedback", "insert")}
        st["audit_id"] = mine[0]["id"] if mine else None
        return need <= kinds and bool(status), f"{len(mine)} selftest audit rows; kinds={sorted(kinds)}"
    run(t_audit)

    def t_audit_immutable():
        aid = st.get("audit_id")
        if aid is None:
            return False, "no audit row to test"
        up = raises(lambda: repo._exec(lambda: repo.client.table("audit_logs").update({"action": "tampered"}).eq("id", aid)),
                    PermissionDenied, ConstraintViolation, DatabaseError)
        de = raises(lambda: repo._exec(lambda: repo.client.table("audit_logs").delete().eq("id", aid)),
                    PermissionDenied, ConstraintViolation, DatabaseError)
        still = [l for l in repo.get_audit_logs(limit=500) if l["id"] == aid]
        return up[0] and de[0] and still and still[0]["action"] != "tampered", f"update: {up[1][:60]} | delete: {de[1][:60]}"
    run(t_audit_immutable)

    def t_anon():
        if not settings.supabase_publishable_key:
            return None, "BLOCKED: SUPABASE_PUBLISHABLE_KEY not in .env"
        anon = create_supabase_client(settings, use_publishable_key=True)
        out = {}
        for t in AURA_TABLES:
            col = "user_id" if t == "aura_user_access" else "id"
            try:
                res = anon.table(t).select(col).limit(1).execute()
                out[t] = f"returned {len(res.data or [])} rows"
            except Exception as exc:  # noqa: BLE001
                out[t] = type(classify_exception(exc, settings)).__name__
        try:
            anon.rpc("match_behavioral_memory", {"p_query_embedding": vecs[0].tolist(), "p_source_dataset": TEST_DATASET,
                                                 "p_before_date": "2010-06-30", "p_embedding_model_version": "selftest_emb",
                                                 "p_summary_template_version": "selftest_tpl",
                                                 "p_feature_extraction_version": FX, "p_scope": "same_employee",
                                                 "p_employee_id": st["eid"]}).execute()
            out["rpc"] = "allowed"
        except Exception as exc:  # noqa: BLE001
            out["rpc"] = type(classify_exception(exc, settings)).__name__
        ok = all(v in ("PermissionDenied", "InvalidCredentials", "SchemaNotReady") for v in out.values())
        return ok, json.dumps(out)
    run(t_anon)

    def t_storage():
        u = repo.storage_usage()
        R.extra["live_storage_usage"] = u
        return u["total_bytes"] > 0, f"total={u['total_bytes']:,} bytes"
    run(t_storage)

    def t_cleanup():
        repo._exec(lambda: repo.client.table("employees").delete().eq("source_dataset", TEST_DATASET))
        left = repo.list_employees(TEST_DATASET)
        return not left, "selftest employees and cascaded rows deleted (audit rows remain, append-only)"
    run(t_cleanup)


if __name__ == "__main__":
    main()
