"""
Group "009" of validate_migrations_local.py: proposed migration 009 (revision 3) on the throwaway local cluster.

Runs on the REPRESENTATIVE database (001-008 applied and populated by the earlier groups), then a rollback and
re-apply, then (from the caller) a CLEAN database with 001-009. The 009 file and its rollback are executed
byte-for-byte as they are on disk: no text substitution. (Only 002/003 still get the documented local
vector -> real[] stand-in, because pgvector is not installed on this machine.)

Identities are local stand-ins for Supabase Auth: `set role authenticated` + request.jwt.claim.* settings, the
same mechanism PostgREST uses. These are NOT real signed-in Supabase users; the real-user tests stay deferred.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

PROPOSED = ROOT / "backend" / "database" / "migrations" / "proposed"
SQL_009 = PROPOSED / "009_human_centered_feedback.sql"
SQL_009_RB = PROPOSED / "009_rollback.sql"
VERBOSE = "\\set VERBOSITY verbose\n"

PRIV_SNAPSHOT = r"""
select md5(string_agg(x, '|' order by x)) from (
  select 'T:' || grantee || ':' || table_name || ':' || privilege_type
    from information_schema.role_table_grants
   where table_schema = 'public' and grantee in ('anon', 'authenticated', 'service_role', 'PUBLIC')
  union all
  select 'C:' || grantee || ':' || table_name || ':' || column_name || ':' || privilege_type
    from information_schema.column_privileges
   where table_schema = 'public' and grantee in ('anon', 'authenticated', 'service_role', 'PUBLIC')
  union all
  select 'F:' || r.rolname || ':' || p.oid::regprocedure::text
    from pg_proc p join pg_namespace n on n.oid = p.pronamespace
   cross join (values ('anon'), ('authenticated'), ('service_role')) r(rolname)
   where n.nspname = 'public' and has_function_privilege(r.rolname, p.oid, 'EXECUTE')
  union all
  select 'P:' || tablename || ':' || policyname || ':' || coalesce(qual, '') || ':' || coalesce(with_check, '')
    from pg_policies where schemaname = 'public'
  union all
  select 'G:' || tgrelid::regclass::text || ':' || tgname from pg_trigger where not tgisinternal
  union all
  select 'B:' || p.oid::regprocedure::text || ':' || md5(p.prosrc)
    from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname = 'public'
  union all
  select 'K:' || conrelid::regclass::text || ':' || conname || ':' || convalidated
    from pg_constraint where connamespace = 'public'::regnamespace
  union all
  select 'A:' || table_name || ':' || column_name || ':' || data_type
    from information_schema.columns where table_schema = 'public'
) s(x);
"""


def L(s) -> str:
    return "null" if s is None else "'" + str(s).replace("'", "''") + "'"


def J(obj) -> str:
    return L(json.dumps(obj)) + "::jsonb"


def run_009_checks(ctx: dict) -> dict:
    expect_ok, expect_error, q, group = ctx["expect_ok"], ctx["expect_error"], ctx["q"], ctx["group"]
    check, cluster, svc, A, as_role, vec = (ctx["check"], ctx["cluster"], ctx["svc"], ctx["A"], ctx["as_role"],
                                            ctx["vec"])
    e1, e2, det, alert = ctx["e1"], ctx["e2"], ctx["det"], ctx["alert"]
    analyst, senior, outsider, auditor, senior_other = (ctx["analyst"], ctx["senior"], ctx["outsider"],
                                                        ctx["auditor"], ctx["senior_other"])
    admin = "aaaaaaaa-0000-0000-0000-0000000000ad"
    senior2 = "aaaaaaaa-0000-0000-0000-000000000006"
    admin2 = "aaaaaaaa-0000-0000-0000-0000000000ae"
    no_row_user = "aaaaaaaa-0000-0000-0000-00000000ffff"
    group["name"] = "009"
    info: dict = {}

    def V(uid):                       # authenticated + verbose errors (SQLSTATE visible)
        return VERBOSE + A(uid)

    def ok_json(name, sql, setup):
        out = expect_ok(name, sql, setup=setup)
        try:
            return json.loads(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return {}

    def etag(a):
        return L(q(f"select updated_at from alerts where id='{a}';")) + "::timestamptz"

    def submit(a, outcome, reason, rationale, target=None, refs=(), supersedes=None, key=None, et=None):
        return (f"select aura_submit_decision({L(a)}::uuid, {et or etag(a)}, {L(outcome)}, {L(reason)}, {L(rationale)}, "
                f"{L(target)}, {J(list(refs))}, {L(supersedes)}::uuid, {L(key)})::text;")

    def review(d, h, verdict, reason, rationale, alt_o=None, alt_t=None):
        return (f"select aura_review_decision({L(d)}::uuid, {L(h)}, {L(verdict)}, {L(reason)}, {L(rationale)}, "
                f"{L(alt_o)}, {L(alt_t)})::text;")

    def chash(d):
        return q(f"select content_hash from alert_decisions where id='{d}';")

    def label(emp, day, at="now()"):
        return (f"select status || '|' || coalesce(label::text, '-') || '|' || coalesce(final_source, '-') "
                f"from aura_employee_day_label_at('{emp}', '{day}', {at});")

    def parallel(jobs, stagger=0.4):
        out = [None] * len(jobs)

        def run(i, sql, setup):
            out[i] = cluster.psql(sql, setup=setup)
        th = []
        for i, (sql, setup) in enumerate(jobs):
            t = threading.Thread(target=run, args=(i, sql, setup))
            t.start()
            th.append(t)
            time.sleep(stagger)
        for t in th:
            t.join()
        return out

    R = "The evidence was reviewed against the referenced records."        # >= 20 characters
    R2 = "Second reviewer: the referenced evidence supports this decision."

    sql9 = SQL_009.read_text(encoding="utf-8")
    sql9_rb = SQL_009_RB.read_text(encoding="utf-8")
    info["sha256_009"] = hashlib.sha256(SQL_009.read_bytes()).hexdigest()
    info["sha256_009_rollback"] = hashlib.sha256(SQL_009_RB.read_bytes()).hexdigest()

    # ================================ A. migration safety ================================
    check("[009] file names no pgvector type, so it runs byte-identical without pgvector (no harness rewrite)",
          "extensions.vector" not in sql9 and "vector(" not in sql9.replace("_vector(", ""))
    check("[009] file is one transaction (begin ... commit)",
          sql9.count("\nbegin;\n") == 1 and sql9.count("\ncommit;\n") == 1)
    pre_priv = q(PRIV_SNAPSHOT)
    pre_counts = q("select (select count(*) from alerts)||'/'||(select count(*) from analyst_feedback)||'/'||"
                   "(select count(*) from risk_assessments)||'/'||(select count(*) from risk_scoring_config)||'/'||"
                   "(select string_agg(id||':'||status, ',' order by id) from alerts);")
    pre_mbm = q("select md5(prosrc) from pg_proc where proname='match_behavioral_memory';")
    # transactional failure: a conflicting object makes 009 fail half-way -> nothing of 009 may remain
    expect_ok("[009] sabotage object for the failure test", "create table public.security_action_templates(x int);")
    expect_error("[009] migration fails part-way on a conflicting object", sql9, "template_id|column")
    expect_ok("[009] failed run left nothing behind (transaction rolled back: no 009 tables, grants unchanged)",
              "select (select count(*) from pg_class where relname in ('alert_decisions','decision_reviews',"
              "'risk_config_candidates'))||'|'||has_column_privilege('authenticated','public.alerts','status','UPDATE')"
              "||'|'||(select count(*) from pg_proc where proname='aura_submit_decision');",
              expect_output="0|true|0")
    expect_ok("[009] remove the sabotage object", "drop table public.security_action_templates;")
    check("[009] privileges/functions/constraints identical to before the failed run", q(PRIV_SNAPSHOT) == pre_priv)

    expect_ok("[009] apply 009 (exact file) on the representative 001-008 database", sql9)
    expect_ok("[009] re-apply 009 (safe rerun)", sql9)
    expect_ok("[009] existing alerts, feedback, assessments, configurations and alert statuses unchanged by 009",
              "select (select count(*) from alerts)||'/'||(select count(*) from analyst_feedback)||'/'||"
              "(select count(*) from risk_assessments)||'/'||(select count(*) from risk_scoring_config)||'/'||"
              "(select string_agg(id||':'||status, ',' order by id) from alerts);", expect_output=pre_counts)
    expect_ok("[009] 12 new tables, all with RLS",
              "select count(*) from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' "
              "and c.relrowsecurity and c.relname in ('alert_decisions','decision_reviews','decision_disagreements',"
              "'decision_resolutions','decision_events','alert_status_events','urgent_review_requests',"
              "'security_action_templates','security_actions','security_action_events','risk_config_candidates',"
              "'candidate_reviews');", expect_output=12)
    expect_ok("[009] no CHECK constraint contains a subquery (PostgreSQL would reject it; definitions inspected)",
              "select count(*) from pg_constraint where contype='c' and connamespace='public'::regnamespace "
              "and pg_get_constraintdef(oid) ~* '\\(\\s*select\\s';", expect_output=0)
    expect_ok("[009] every SECURITY DEFINER function has a fixed search_path",
              "select count(*) from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' "
              "and p.prosecdef and not exists (select 1 from unnest(coalesce(p.proconfig,'{}')) c "
              "where c like 'search_path=%');", expect_output=0)

    # ================================ B. effective privileges ================================
    expect_ok("[009] authenticated holds NO update privilege on any alerts column (table or column level)",
              "select has_table_privilege('authenticated','public.alerts','UPDATE')::text||"
              "has_any_column_privilege('authenticated','public.alerts','UPDATE')::text;", expect_output="falsefalse")
    expect_error("[009] direct PostgREST-style alert status UPDATE by an analyst is refused",
                 f"update alerts set status='under_review' where id='{alert}';", "permission denied", setup=A(analyst))
    expect_ok("[009] no INSERT privilege on any analyst_feedback column for authenticated or service_role",
              "select has_any_column_privilege('authenticated','public.analyst_feedback','INSERT')::text||"
              "has_any_column_privilege('service_role','public.analyst_feedback','INSERT')::text;",
              expect_output="falsefalse")
    expect_error("[009] direct legacy analyst_feedback INSERT by an analyst is refused",
                 f"insert into analyst_feedback(alert_id, analyst_id, review_outcome) values ('{alert}','{analyst}',"
                 "'false_positive');", "permission denied", setup=A(analyst))
    expect_error("[009] direct legacy analyst_feedback INSERT by the service role is refused",
                 f"insert into analyst_feedback(alert_id, analyst_id, review_outcome) values ('{alert}','svc',"
                 "'false_positive');", "permission denied", setup=svc)
    expect_error("[009] a feedback row without a decision is refused even for the owner (af_decision_required)",
                 f"insert into analyst_feedback(alert_id, analyst_id, review_outcome) values ('{alert}','owner',"
                 "'false_positive');", "af_decision_required")
    expect_ok("[009] a table-level UPDATE grant would override column revokes: none exists via PUBLIC or role inheritance",
              "select count(*) from information_schema.role_table_grants where table_schema='public' "
              "and table_name in ('alerts','analyst_feedback','risk_scoring_config') and privilege_type in "
              "('UPDATE','INSERT') and grantee in ('PUBLIC','authenticated','anon');", expect_output=0)
    expect_ok("[009] proof that has_any_column_privilege sees table-level grants (inside a rolled-back transaction)",
              "begin; grant update on public.alerts to authenticated; "
              "select has_any_column_privilege('authenticated','public.alerts','UPDATE'); rollback;",
              expect_output="t")
    for who, setup in (("authenticated admin", A(admin)), ("service role", svc)):
        expect_error(f"[009] {who} cannot INSERT a scoring configuration (privilege)",
                     "insert into risk_scoring_config(scoring_version) values ('risk_v9');", "permission denied",
                     setup=setup)
    expect_error("[009] even the table owner cannot publish a configuration (frozen in Phase 9b)",
                 "insert into risk_scoring_config select (jsonb_populate_record(null::risk_scoring_config, "
                 "to_jsonb(c) || '{\"scoring_version\":\"risk_v9\"}')).* from risk_scoring_config c limit 1;",
                 "frozen")
    # match_behavioral_memory is 003's function (009 replaces its body only, keeping 003's grants)
    names_009 = sorted(set(re.findall(r"create or replace function public\.(\w+)\(", sql9)) - {"match_behavioral_memory"})
    in_list = ",".join(L(n) for n in names_009)
    expect_ok("[009] of the functions 009 creates, only the eleven RPCs are executable by authenticated; "
              "anon none; service_role only the schema report and the CHECK-constraint validator",
              f"select string_agg(p.proname, ',' order by p.proname) filter (where has_function_privilege('authenticated',"
              f" p.oid, 'EXECUTE'))||'|'||count(*) filter (where has_function_privilege('anon', p.oid, 'EXECUTE'))||'|'||"
              f"string_agg(p.proname, ',' order by p.proname) filter (where has_function_privilege('service_role', p.oid, 'EXECUTE')) "
              f"from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' and p.proname in ({in_list});",
              expect_output="aura_change_alert_status,aura_decide_action,aura_propose_action,aura_request_urgent_review,"
                            "aura_resolve_disagreement,aura_review_candidate,aura_review_decision,aura_submit_decision,"
                            "aura_void_stale_decision,aura_withdraw_decision,match_reviewed_incidents|0|"
                            "aura_config_valid,aura_feedback_schema_report")
    info["functions_created_by_009"] = len(names_009)
    for fn in ("aura_employee_day_label_at('%s','2010-06-02',now())" % e1, "aura_rpc_caller(array['admin'])",
               "aura_evidence_snapshot(null::alerts, null, '[]')", "aura_apply_status(null,'open','x','admin',null,'x',null,null)"):
        expect_error(f"[009] authenticated cannot execute helper {fn.split('(')[0]}", f"select {fn};",
                     "permission denied", setup=A(senior))
    expect_error("[009] service role cannot execute the decision RPC (no service bypass of the workflow)",
                 submit(alert, "false_positive", "expected_job_duty", R), "permission denied", setup=svc)
    expect_error("[009] anon cannot execute the decision RPC", submit(alert, "false_positive", "expected_job_duty", R),
                 "permission denied", setup=as_role("anon"))
    expect_error("[009] auditor write attempt (decision) refused", submit(alert, "false_positive", "expected_job_duty", R),
                 "refused for application role auditor", setup=V(auditor))
    expect_error("[009] user without an access row (NULL application role) refused",
                 submit(alert, "false_positive", "expected_job_duty", R), "no AURA application role",
                 setup=V(no_row_user))
    expect_error("[009] missing identity claims refused", submit(alert, "false_positive", "expected_job_duty", R),
                 "authenticated user session", setup=VERBOSE + "set role authenticated;\n")
    expect_error("[009] forged service_role claim on an authenticated connection refused",
                 submit(alert, "false_positive", "expected_job_duty", R), "authenticated user session",
                 setup=VERBOSE + as_role("authenticated", analyst, claim_role="service_role"))
    expect_error("[009] malformed request.jwt.claims (no per-claim role) refused, no crash",
                 submit(alert, "false_positive", "expected_job_duty", R), "authenticated user session",
                 setup=VERBOSE + "set role authenticated;\n"
                       f"select set_config('request.jwt.claim.sub', '{analyst}', false) is not null as _ \\gset\n"
                       "select set_config('request.jwt.claims', '{not json', false) is not null as _ \\gset\n")
    for tbl in ("alert_decisions", "decision_reviews", "security_actions", "risk_config_candidates"):
        expect_error(f"[009] direct INSERT into {tbl} by an authenticated admin refused",
                     f"insert into {tbl} default values;", "permission denied", setup=A(admin))
    expect_error("[009] service role cannot write decisions directly", "insert into alert_decisions default values;",
                 "permission denied", setup=svc)
    expect_error("[009] auditor cannot read employee-linked decision tables (SELECT is RLS-scoped; 0 rows)",
                 "select 1/(select count(*) from alert_decisions)::int;", "division by zero", setup=A(auditor))

    # ================================ fixtures ================================
    e1_row = q(f"select id from daily_activity_features where employee_id='{e1}' and activity_date='2010-06-02' "
               "and feature_extraction_version='fx1';")
    e1_d1 = q(f"select id from daily_activity_features where employee_id='{e1}' and activity_date='2010-06-01' "
              "and feature_extraction_version='fx1';")
    e2_row = q(f"select id from daily_activity_features where employee_id='{e2}' and activity_date='2010-06-01';")
    ra1 = q(f"select id from risk_assessments where employee_id='{e1}' and activity_date='2010-06-02' "
            "and scoring_version='risk_v1';")
    tid = q(f"select id from investigation_timelines where employee_id='{e1}' and risk_assessment_id='{ra1}' "
            "and mode='detection_time' order by created_at limit 1;")
    tid_retro = q(f"select id from investigation_timelines where employee_id='{e1}' and risk_assessment_id='{ra1}' "
                  "and mode='retrospective' order by created_at limit 1;")
    rec_media = q(f"select id from security_recommendations where timeline_id='{tid}' "
                  "and recommendation_id='REC-MEDIA-POLICY' limit 1;")
    agent_ra1 = q(f"select id from agent_results where risk_assessment_id='{ra1}' limit 1;")
    dr = ("insert into detection_results(id, employee_id, activity_date, daily_feature_id, xgboost_score, classification, "
          "threshold_value, feature_extraction_version, model_version, threshold_version) values ")
    det2, det3, det4, det5, det6, det7 = (f"44444444-4444-4444-4444-44444444440{i}" for i in range(2, 8))
    a2, a3, a4, a5, a6, a7 = (f"55555555-5555-5555-5555-55555555550{i}" for i in range(2, 8))
    expect_ok("[009] fixtures: users (second senior, second admin) and alerts on several employee-days", f"""
        insert into aura_user_access(user_id, app_role, allowed_source_datasets, can_view_reviewed_incidents) values
          ('{senior2}','senior_analyst','{{cert_r4.2}}',false), ('{admin2}','admin','{{cert_r4.2}}',false);
        {dr} ('{det2}','{e1}','2010-06-02',{e1_row},0.95,'suspicious',0.9271,'fx1','m2','t'),
             ('{det3}','{e1}','2010-06-01',{e1_d1},0.96,'suspicious',0.9271,'fx1','m','t'),
             ('{det4}','{e2}','2010-06-01',{e2_row},0.94,'suspicious',0.9271,'fx1','m2','t'),
             ('{det5}','{e1}','2010-06-09',null,0.95,'suspicious',0.9271,'fx1','m','t'),
             ('{det6}','{e1}','2010-06-10',null,0.95,'suspicious',0.9271,'fx1','m','t'),
             ('{det7}','{e1}','2010-06-11',null,0.95,'suspicious',0.9271,'fx1','m','t');
        insert into alerts(id, employee_id, detection_id, created_at) values
          ('{a2}','{e1}','{det2}','2010-06-03 10:00+00'), ('{a3}','{e1}','{det3}','2010-06-02 09:00+00'),
          ('{a4}','{e2}','{det4}','2010-06-02 09:00+00'), ('{a5}','{e1}','{det5}','2010-06-10 09:00+00'),
          ('{a6}','{e1}','{det6}','2010-06-11 09:00+00'), ('{a7}','{e1}','{det7}','2010-06-12 09:00+00');""",
              setup=svc)
    check("[009] fixture references resolved (assessment, timeline, recommendation, agent result)",
          all([e1_row, e1_d1, e2_row, ra1, tid, rec_media, agent_ra1]),
          f"{e1_row}|{e1_d1}|{e2_row}|{ra1}|{tid}|{rec_media}|{agent_ra1}")
    refs_a1 = [{"type": "risk_assessment", "id": ra1}, {"type": "detection", "id": det}]

    # ================================ C. structured decisions ================================
    expect_error("[009] missing ETag -> AU428",
                 submit(alert, "false_positive", "expected_job_duty", R, "closed_benign", refs_a1, et="null"),
                 "AU428", setup=V(analyst))
    expect_error("[009] stale ETag -> AU412",
                 submit(alert, "false_positive", "expected_job_duty", R, "closed_benign", refs_a1,
                        et="'2001-01-01'::timestamptz"), "AU412", setup=V(analyst))
    expect_error("[009] rationale too short refused", submit(alert, "false_positive", "expected_job_duty", "short"),
                 "rationale of 20-4000", setup=V(analyst))
    expect_error("[009] reason code that does not fit the outcome refused",
                 submit(alert, "false_positive", "policy_violation_confirmed", R), "not valid for outcome",
                 setup=V(analyst))
    expect_error("[009] outcome/status combination not allowed (false positive -> closed_policy_violation)",
                 submit(alert, "false_positive", "expected_job_duty", R, "closed_policy_violation"),
                 "cannot lead to status", setup=V(analyst))
    expect_error("[009] evidence: another employee's detection is refused",
                 submit(alert, "false_positive", "expected_job_duty", R, refs=[{"type": "detection", "id": ctx["e2_det"]}]),
                 "does not belong", setup=V(analyst))
    expect_error("[009] evidence: an id that does not exist is refused",
                 submit(alert, "false_positive", "expected_job_duty", R,
                        refs=[{"type": "agent_result", "id": "99999999-9999-9999-9999-999999999999"}]),
                 "does not exist", setup=V(analyst))
    expect_error("[009] evidence: arbitrary strings are refused (typed references only)",
                 f"select aura_submit_decision('{alert}', {etag(alert)}, 'false_positive', 'expected_job_duty', "
                 f"{L(R)}, null, '[\"see the logs\"]'::jsonb, null, null);", "evidence_refs must be", setup=V(analyst))
    expect_error("[009] evidence: a timeline of another alert's investigation is refused",
                 submit(a7, "false_positive", "expected_job_duty", R, refs=[{"type": "timeline", "id": tid}]),
                 "does not belong", setup=V(analyst))
    expect_error("[009] analyst of another dataset cannot decide (42501)",
                 submit(alert, "false_positive", "expected_job_duty", R), "not authorised", setup=V(outsider))

    refs_snap = refs_a1 + ([{"type": "timeline", "id": tid_retro}] if tid_retro else []) + \
        [{"type": "agent_result", "id": agent_ra1}]
    d1 = ok_json("[009] routine false-positive closure by one analyst takes effect (atomic decision + status + feedback)",
                 submit(alert, "false_positive", "expected_job_duty", R, "closed_benign", refs_snap, key="key-a1-routine-1"),
                 setup=V(analyst))
    d1id = d1.get("decision_id")
    expect_ok("[009] ... alert closed_benign, decision effective, feedback row linked, two status events logged",
              f"select (select status from alerts where id='{alert}')||'|'||(select state from alert_decisions where "
              f"id='{d1id}')||'|'||(select count(*) from analyst_feedback where decision_id='{d1id}')||'|'||"
              f"(select string_agg(from_status||'>'||to_status, ',' order by id) from alert_status_events "
              f"where alert_id='{alert}');",
              expect_output="closed_benign|effective|1|open>under_review,under_review>closed_benign")
    snap = q(f"select evidence_snapshot::text from alert_decisions where id='{d1id}';")
    try:
        snapj = json.loads(snap)
    except ValueError:
        snapj = {}
    check("[009] snapshot binds detection and assessment versions + digests; every reference carries a digest",
          bool(snapj.get("detection", {}).get("digest")) and bool(snapj.get("assessment", {}).get("digest"))
          and all(e.get("digest") for e in snapj.get("detection_time_evidence", []) + snapj.get("retrospective_evidence", [])),
          snap[:300])
    check("[009] detection-time and retrospective evidence are kept in separate lists",
          (not tid_retro) or (any(e["id"] == tid_retro for e in snapj.get("retrospective_evidence", []))
                              and not any(e["id"] == tid_retro for e in snapj.get("detection_time_evidence", []))),
          f"retrospective timeline present={bool(tid_retro)}")
    expect_ok("[009] content hash = SHA-256 of the canonical jsonb document (recomputed independently)",
              f"select content_hash = encode(sha256(convert_to(aura_decision_content(d)::text,'UTF8')),'hex') "
              f"from alert_decisions d where id='{d1id}';", expect_output="t")
    r1 = ok_json("[009] idempotent replay (same key, same content) returns the same decision",
                 submit(alert, "false_positive", "expected_job_duty", R, "closed_benign", refs_snap, key="key-a1-routine-1",
                        et="'2001-01-01'::timestamptz"), setup=V(analyst))
    check("[009] ... replayed=true, same id", r1.get("replayed") is True and r1.get("decision_id") == d1id, str(r1))
    expect_error("[009] same key with different evidence references -> AU409",
                 submit(alert, "false_positive", "expected_job_duty", R, "closed_benign", refs_a1, key="key-a1-routine-1"),
                 "AU409", setup=V(analyst))
    expect_ok("[009] revoke the analyst's dataset access", f"update aura_user_access set allowed_source_datasets="
              f"'{{cert_r6.2}}' where user_id='{analyst}';", setup=svc)
    expect_error("[009] revoked user cannot retrieve the decision through an idempotent replay (fresh check)",
                 submit(alert, "false_positive", "expected_job_duty", R, "closed_benign", refs_snap, key="key-a1-routine-1"),
                 "not authorised", setup=V(analyst))
    expect_ok("[009] restore the analyst's access", f"update aura_user_access set allowed_source_datasets="
              f"'{{cert_r4.2}}' where user_id='{analyst}';", setup=svc)
    expect_error("[009] a closed alert takes no new decision until reopened",
                 submit(alert, "benign_explained", "approved_exception", R, supersedes=d1id), "reopen",
                 setup=V(analyst))
    chg = lambda a, s_, rat=None: (f"select aura_change_alert_status('{a}', {etag(a)}, {L(s_)}, {L(rat)})::text;")
    expect_error("[009] analyst cannot reopen", chg(alert, "under_review", R), "requires a senior", setup=V(analyst))
    expect_error("[009] reopening requires a rationale", chg(alert, "under_review"), "rationale", setup=V(senior))
    expect_error("[009] a consequential status cannot be set through the plain status RPC",
                 chg(alert, "closed_policy_violation", R), "structured decision", setup=V(senior))
    t_before_reopen = q("select now();")
    ok_json("[009] senior reopens with a rationale", chg(alert, "under_review", "Reopened: new context from HR "
                                                                                "requires a second look."),
            setup=V(senior))
    expect_ok("[009] reopening SUSPENDS the previous decision (no longer a learning label; history kept)",
              f"select state||'|'||(effective_until is not null)||'|'||"
              f"(select count(*) from decision_events where decision_id='{d1id}' and event='suspended' "
              f"and rationale like 'Reopened%') from alert_decisions where id='{d1id}';", expect_output="suspended|true|1")
    expect_ok("[009] label as of before the reopen is unaffected (historical period preserved)",
              f"select label from aura_decision_label_at('{alert}', {L(t_before_reopen)}::timestamptz);",
              expect_output="0")

    # ---- two-person: evidence sufficiency, stale evidence, recovery ----
    expect_error("[009] consequential decision with insufficient evidence (one reference) refused",
                 submit(alert, "true_positive", "policy_violation_confirmed", R, "escalated",
                        [{"type": "agent_result", "id": agent_ra1}]), "at least two evidence", setup=V(analyst))
    refs_tp = [{"type": "risk_assessment", "id": ra1}, {"type": "daily_features", "id": e1_row},
               {"type": "timeline", "id": tid}]
    p1 = ok_json("[009] consequential (escalation) decision enters pending_confirmation; status unchanged",
                 submit(alert, "true_positive", "policy_violation_confirmed", R, "escalated", refs_tp), setup=V(analyst))
    p1id = p1.get("decision_id")
    check("[009] ... pending, alert still under_review", p1.get("state") == "pending_confirmation"
          and p1.get("alert_status") == "under_review", str(p1))
    expect_ok("[009] pending decision is not a completed decision and not a label",
              label(e1, "2010-06-02"), expect_output="outstanding_review|-|-")
    ok_json("[009] analyst may request urgent senior review while confirmation is pending",
            f"select aura_request_urgent_review('{alert}', 'Urgent: possible ongoing data transfer, please review.')::text;",
            setup=V(analyst))
    expect_error("[009] analyst cannot confirm (senior/admin only)",
                 review(p1id, chash(p1id), "confirm", "evidence_supports_decision", R2), "refused for application role",
                 setup=V(analyst))
    expect_error("[009] confirmation bound to the exact content hash (wrong hash -> AU412)",
                 review(p1id, "0" * 64, "confirm", "evidence_supports_decision", R2), "AU412", setup=V(senior))
    expect_ok("[009] evidence record changes after the proposal (re-ingested daily features)",
              f"update daily_activity_features set logon_count = logon_count + 1 where id={e1_row};", setup=svc)
    expect_error("[009] confirmation re-checks evidence: changed record -> stale (AU412), fresh review required",
                 review(p1id, chash(p1id), "confirm", "evidence_supports_decision", R2), "AU412.*fresh review",
                 setup=V(senior))
    ok_json("[009] recovery: a stale pending decision is voided by a senior analyst",
            f"select aura_void_stale_decision('{p1id}', 'Evidence was re-ingested; a fresh review is needed.')::text;",
            setup=V(senior))
    expect_error("[009] voiding again is refused (no longer pending)",
                 f"select aura_void_stale_decision('{p1id}', 'Evidence was re-ingested; a fresh review is needed.');",
                 "AU409", setup=V(senior))
    p2 = ok_json("[009] fresh proposal on the current evidence", submit(alert, "true_positive",
                 "policy_violation_confirmed", R, "escalated", refs_tp), setup=V(analyst))
    p2id = p2.get("decision_id")
    expect_error("[009] a decision that is not stale cannot be voided",
                 f"select aura_void_stale_decision('{p2id}', 'Trying to void a decision that is current.');", "AU409",
                 setup=V(senior))
    ok_json("[009] independent reviewer disagrees (records an alternative position)",
            review(p2id, chash(p2id), "disagree", "expected_job_duty", "Disagree: the copy matches an approved "
                   "project transfer.", "false_positive", "closed_benign"), setup=V(senior2))
    dis2 = q(f"select id from decision_disagreements where decision_id='{p2id}';")
    expect_error("[009] no new decision while a disagreement is unresolved",
                 submit(alert, "needs_more_information", "awaiting_context", R, supersedes=None), "AU409",
                 setup=V(analyst))
    res = lambda d_, o, t, rc: (f"select aura_resolve_disagreement('{d_}', {L(o)}, {L(t)}, {L(rc)}, "
                                f"'Resolution: both positions reviewed against the snapshot.')::text;")
    expect_error("[009] reviewer cannot resolve their own disagreement (third person required)",
                 res(dis2, "true_positive", "escalated", "policy_violation_confirmed"), "independent", setup=V(senior2))
    expect_error("[009] analyst cannot resolve", res(dis2, "true_positive", "escalated", "policy_violation_confirmed"),
                 "refused for application role", setup=V(analyst))
    expect_error("[009] consequential resolution must match the proposer's or reviewer's position",
                 res(dis2, "needs_more_information", "escalated", "requires_senior_review"), "must match",
                 setup=V(senior))
    ok_json("[009] third independent senior resolves in favour of the proposer (two people support escalation)",
            res(dis2, "true_positive", "escalated", "policy_violation_confirmed"), setup=V(senior))
    expect_ok("[009] ... alert escalated, decision resolved, label uses the resolution",
              f"select (select status from alerts where id='{alert}')||'|'||(select state from alert_decisions where "
              f"id='{p2id}')||'|'||(select final_source from aura_decision_label_at('{alert}', now()+interval '1 second'));",
              expect_output="escalated|resolved|resolution")
    expect_ok("[009] employee-day with a second, unreviewed alert (other detection version) is partially_reviewed",
              label(e1, "2010-06-02", "now()+interval '1 second'"), expect_output="partially_reviewed|-|-")
    ok_json("[009] second alert of the same employee-day closed as false positive",
            submit(a2, "false_positive", "model_feature_artifact", R, "closed_benign",
                   [{"type": "detection", "id": det2}]), setup=V(analyst))
    expect_ok("[009] conflicting effective outcomes on one employee-day -> conflict (no label, no duplicate sample)",
              label(e1, "2010-06-02", "now()+interval '1 second'"), expect_output="conflict|-|-")

    # ---- confirmation path + concurrent confirmations ----
    refs_a3 = [{"type": "detection", "id": det3}, {"type": "daily_features", "id": e1_d1}]
    p3 = ok_json("[009] proposal: confirmed policy violation (two-person)",
                 submit(a3, "true_positive", "data_handling_breach", R, "closed_policy_violation", refs_a3),
                 setup=V(analyst))
    p3id = p3.get("decision_id")
    h3 = chash(p3id)
    jobs = [("begin;\n" + review(p3id, h3, "confirm", "evidence_supports_decision", R2) + "select pg_sleep(1.5);\ncommit;",
             V(senior)),
            (review(p3id, h3, "confirm", "evidence_supports_decision", R2), V(senior2))]
    res3 = parallel(jobs)
    n_ok = sum(1 for ok_, _ in res3 if ok_)
    check("[009] concurrent confirmations: exactly one succeeds, the other is refused after waiting (AU409)",
          n_ok == 1 and any((not ok_) and "AU409" in out for ok_, out in res3), str([o[:120] for _, o in res3]))
    expect_ok("[009] ... one review row, alert closed_policy_violation, feedback attributed to the proposer",
              f"select (select count(*) from decision_reviews where decision_id='{p3id}')||'|'||"
              f"(select status from alerts where id='{a3}')||'|'||(select analyst_id from analyst_feedback "
              f"where decision_id='{p3id}');", expect_output=f"1|closed_policy_violation|{analyst}")
    expect_error("[009] duplicate confirmation refused (AU409)",
                 review(p3id, h3, "confirm", "evidence_supports_decision", R2), "AU409", setup=V(senior2))
    expect_ok("[009] eligible employee-day: label 1 from a confirmation",
              label(e1, "2010-06-01", "now()+interval '1 second'"), expect_output="eligible|1|confirmation")
    t_after_confirm = q("select now() + interval '1 second';")
    time.sleep(1.2)

    # ---- self-confirmation, withdrawal, edit invalidates approval, stale dispute recovery ----
    refs_a4 = [{"type": "detection", "id": det4}, {"type": "daily_features", "id": e2_row}]
    p4s = ok_json("[009] senior analyst proposes an escalation", submit(a4, "true_positive", "unauthorized_device_use",
                  R, "escalated", refs_a4), setup=V(senior))
    p4sid = p4s.get("decision_id")
    expect_error("[009] self-confirmation refused", review(p4sid, chash(p4sid), "confirm", "evidence_supports_decision",
                                                           R2), "own decision", setup=V(senior))
    expect_error("[009] only the proposer may withdraw",
                 f"select aura_withdraw_decision('{p4sid}', 'Withdrawn by someone who did not propose it.');",
                 "only the proposer", setup=V(senior2))
    ok_json("[009] proposer withdraws with a rationale",
            f"select aura_withdraw_decision('{p4sid}', 'Withdrawn: proposal made on the wrong alert context.')::text;",
            setup=V(senior))
    expect_ok("[009] withdrawal rationale preserved; withdrawn decision never effective",
              f"select state||'|'||(effective_from is null)||'|'||(select rationale from decision_events where "
              f"decision_id='{p4sid}' and event='withdrawn') from alert_decisions where id='{p4sid}';",
              expect_output="withdrawn|true|Withdrawn: proposal made on the wrong alert context.")
    p4 = ok_json("[009] analyst proposes again", submit(a4, "true_positive", "unauthorized_device_use", R, "escalated",
                                                         refs_a4), setup=V(analyst))
    p4id, h4 = p4.get("decision_id"), None
    h4 = chash(p4id)
    p4e = ok_json("[009] proposer edits the pending decision (new record supersedes it)",
                  submit(a4, "true_positive", "unauthorized_device_use", R + " Edited.", "escalated", refs_a4,
                         supersedes=p4id), setup=V(analyst))
    p4eid = p4e.get("decision_id")
    expect_error("[009] approval of the superseded version is refused", review(p4id, h4, "confirm",
                 "evidence_supports_decision", R2), "AU409", setup=V(senior))
    expect_error("[009] an earlier approval hash does not carry over to the edited decision",
                 review(p4eid, h4, "confirm", "evidence_supports_decision", R2), "AU412", setup=V(senior))
    expect_error("[009] another analyst cannot edit someone else's pending decision",
                 submit(a4, "true_positive", "unauthorized_device_use", R, "escalated", refs_a4, supersedes=p4eid),
                 "only the proposer", setup=V(senior2))
    ok_json("[009] reviewer disagrees with the edited decision", review(p4eid, chash(p4eid), "disagree",
            "insufficient_evidence", "Disagree: more context is needed first.", "needs_more_information", None),
            setup=V(senior2))
    dis4 = q(f"select id from decision_disagreements where decision_id='{p4eid}';")
    expect_ok("[009] evidence of the disputed decision changes", f"update daily_activity_features set "
              f"logon_count = logon_count + 1 where id={e2_row};", setup=svc)
    expect_error("[009] resolution re-checks evidence: stale -> AU412",
                 res(dis4, "true_positive", "escalated", "unauthorized_device_use"), "AU412", setup=V(senior))
    ok_json("[009] recovery: the stale disputed decision is voided (disagreement voided, opinions preserved)",
            f"select aura_void_stale_decision('{p4eid}', 'Evidence changed during the dispute; restart review.')::text;",
            setup=V(senior))
    expect_ok("[009] ... decision stale, disagreement voided, both opinions still stored",
              f"select (select state from alert_decisions where id='{p4eid}')||'|'||(select status from "
              f"decision_disagreements where id='{dis4}')||'|'||(select count(*) from decision_reviews where "
              f"decision_id='{p4eid}');", expect_output="stale|voided|1")
    ok_json("[009] a fresh routine needs-more-information record is now possible",
            submit(a4, "needs_more_information", "awaiting_context", R, None, refs_a4), setup=V(analyst))
    expect_ok("[009] needs_more_information is never a positive or negative label",
              label(e2, "2010-06-01", "now()+interval '1 second'"), expect_output="needs_more_information|-|-")

    # ---- concurrency: submission and idempotency key ----
    et5 = etag(a5)
    res5 = parallel([("begin;\n" + submit(a5, "false_positive", "expected_job_duty", R, "closed_benign",
                                          [{"type": "detection", "id": det5}], et=et5) + "select pg_sleep(1.5);\ncommit;",
                      V(analyst)),
                     (submit(a5, "benign_explained", "approved_exception", R, "closed_benign",
                             [{"type": "detection", "id": det5}], et=et5), V(senior2))])
    check("[009] concurrent submissions on one alert: one wins, the other gets AU412 (no conflicting effective decisions)",
          sum(1 for ok_, _ in res5 if ok_) == 1 and any("AU412" in o for ok_, o in res5 if not ok_),
          str([o[:120] for _, o in res5]))
    et6 = etag(a6)
    same = submit(a6, "false_positive", "expected_job_duty", R, "closed_benign", [{"type": "detection", "id": det6}],
                  key="key-a6-concurrent", et=et6)
    res6 = parallel([("begin;\n" + same + "select pg_sleep(1.5);\ncommit;", V(analyst)), (same, V(analyst))])
    ids6 = {json.loads(o.strip().splitlines()[-1]).get("decision_id") for ok_, o in res6 if ok_ and o.strip()}
    check("[009] concurrent requests with one idempotency key: both succeed, one decision (second is a replay)",
          all(ok_ for ok_, _ in res6) and len(ids6) == 1
          and q(f"select count(*) from alert_decisions where idempotency_key='key-a6-concurrent';") == "1",
          str([o[:120] for _, o in res6]))
    d5 = q(f"select id from alert_decisions where alert_id='{a5}' and state='effective';")
    ok_json("[009] senior reopens alert 5", chg(a5, "under_review", "Reopened to re-check the device evidence."),
            setup=V(senior))
    expect_error("[009] ambiguous supersession: naming a suspended (not current) decision is refused",
                 submit(a5, "false_positive", "expected_job_duty", R, "closed_benign", supersedes=d5), "AU409",
                 setup=V(analyst))

    # ---- future supersession does not change history ----
    ok_json("[009] senior reopens alert 3 (confirmed violation) for a correction",
            chg(a3, "under_review", "Reopened: HR confirmed an approved exception for this transfer."), setup=V(senior))
    ok_json("[009] corrected decision: benign_explained", submit(a3, "benign_explained", "approved_exception", R,
            "closed_benign", refs_a3), setup=V(analyst))
    expect_ok("[009] label as of the earlier cutoff is still 1 (later correction does not leak backwards)",
              label(e1, "2010-06-01", L(t_after_confirm) + "::timestamptz"), expect_output="eligible|1|confirmation")
    expect_ok("[009] label now reflects the correction (0)", label(e1, "2010-06-01", "now()+interval '1 second'"),
              expect_output="eligible|0|routine")
    eff = q(f"select effective_from from alert_decisions where alert_id='{a3}' and state='effective';")
    expect_ok("[009] cutoff boundary: a decision is not visible AT its effective_from, only after",
              f"select coalesce((select label::text from aura_decision_label_at('{a3}', {L(eff)}::timestamptz)),'none')"
              f"||'|'||(select label from aura_decision_label_at('{a3}', {L(eff)}::timestamptz + interval '1 microsecond'));",
              expect_output="none|0")

    # ---- immutability ----
    expect_error("[009] decision content immutable even for the owner",
                 f"update alert_decisions set rationale='rewritten history of the decision' where id='{d1id}';",
                 "immutable")
    expect_error("[009] decision events append-only", "update decision_events set rationale='x';", "immutable")
    expect_error("[009] alert_decisions cannot be truncated", "truncate alert_decisions cascade;", "immutable")
    expect_error("[009] review rows immutable", "update decision_reviews set rationale='x';", "immutable")

    # ================================ D. advisory actions ================================
    prop = lambda tpl, rec, notes=None, key=None: (f"select aura_propose_action('{alert}', {L(tpl)}, {L(rec)}::uuid, "
                                                   f"{L(notes)}, {L(key)})::text;")
    expect_error("[009] template that needs a NIST recommendation refused without one",
                 prop("TPL-MEDIA-POLICY-REVIEW", None), "must be linked", setup=V(analyst))
    expect_error("[009] template not applicable to the recommendation refused",
                 prop("TPL-DLP-REVIEW", rec_media), "does not apply", setup=V(analyst))
    expect_error("[009] recommendation from another alert's investigation refused",
                 f"select aura_propose_action('{a7}', 'TPL-MEDIA-POLICY-REVIEW', '{rec_media}', null, null);",
                 "not part of an investigation", setup=V(analyst))
    expect_error("[009] unknown template refused", prop("TPL-SUSPEND-ACCOUNT", None), "unknown action template",
                 setup=V(analyst))
    expect_error("[009] enforcement wording in notes refused (defence in depth behind the template allow-list)",
                 prop("TPL-MEDIA-POLICY-REVIEW", rec_media, "Then terminate the employee and disable the account."),
                 "sa_notes_no_enforcement", setup=V(analyst))
    act = ok_json("[009] analyst proposes an allow-listed advisory action linked to a NIST recommendation",
                  prop("TPL-MEDIA-POLICY-REVIEW", rec_media, "Check media approvals for the computers involved.",
                       "key-action-0001"), setup=V(analyst))
    aid = act.get("action_id")
    rep_a = ok_json("[009] action idempotent replay", prop("TPL-MEDIA-POLICY-REVIEW", rec_media,
                    "Check media approvals for the computers involved.", "key-action-0001"), setup=V(analyst))
    check("[009] ... same action returned", rep_a.get("action_id") == aid and rep_a.get("replayed") is True, str(rep_a))
    expect_error("[009] action key reused with different content -> AU409",
                 prop("TPL-MEDIA-POLICY-REVIEW", rec_media, "Different notes entirely.", "key-action-0001"), "AU409",
                 setup=V(analyst))
    dec = lambda exp, new, rat: f"select aura_decide_action('{aid}', {L(exp)}, {L(new)}, {L(rat)})::text;"
    expect_error("[009] analyst cannot approve actions", dec("proposed", "approved", R2), "senior", setup=V(analyst))
    ok_json("[009] independent senior approves", dec("proposed", "approved", R2), setup=V(senior))
    expect_error("[009] stale expected status refused (AU412)", dec("proposed", "rejected", R2), "AU412", setup=V(senior))
    out_c = ok_json("[009] proposer reports completion (recorded as reported, not verified)",
                    dec("approved", "completed", "Media approvals checked."), setup=V(analyst))
    check("[009] ... verification_status reported_not_verified", out_c.get("verification_status") ==
          "reported_not_verified", str(out_c))
    expect_error("[009] invalid action transition completed -> approved refused", dec("completed", "approved", R2),
                 "not allowed", setup=V(senior))
    act2 = ok_json("[009] senior proposes an awareness action (no recommendation needed)",
                   prop("TPL-AWARENESS", None), setup=V(senior))
    expect_error("[009] proposer cannot approve their own action",
                 f"select aura_decide_action('{act2.get('action_id')}', 'proposed', 'approved', {L(R2)});",
                 "independent", setup=V(senior))

    # ================================ E. candidate governance ================================
    from backend.database.repositories import risk_config_row
    from backend.services.feedback.canonical import candidate_config_from_row, config_sha256
    base = json.loads((ROOT / "models" / "risk_scoring" / "scoring_config_v1.json").read_text(encoding="utf-8"))
    cfg_v1 = candidate_config_from_row(risk_config_row(base, "0" * 64))
    cand = json.loads(json.dumps(cfg_v1))
    cand["band_thresholds"]["high"] = 95.5
    py_hash = config_sha256(cand)

    def cand_sql(ver, cfg, phash, source="operational", rec="eligible_for_review", passed="true"):
        ev = {"baseline": {"f1": 0.4}, "candidate": {"f1": 0.41}, "partition": "tuning", "criteria_results": {},
              "seeds": [42]}
        prov = {"script": "scripts/feedback_learning.py", "script_sha256": "0" * 64, "seed": 42,
                "dataset_manifest_sha256": "0" * 64}
        return ("insert into risk_config_candidates(candidate_version, parent_version, config, config_sha256, "
                "python_config_sha256, changes, justification, feedback_source, eligible_feedback_count, "
                "feedback_cutoff, partition_version, evaluation, evaluation_sha256, evaluation_criteria, "
                "evaluation_passed, recommendation, provenance, limitations, created_by) values ("
                f"{L(ver)}, 'risk_v1', {J(cfg)}, 'x', {L(phash)}, '[]', '{{}}', {L(source)}, 120, now(), 'p1', "
                f"{J(ev)}, 'x', '{{}}', {passed}, {L(rec)}, {J(prov)}, '[\"local test\"]', 'x');")
    expect_ok("[009] real risk_v1.0 content passes aura_config_valid()",
              f"select aura_config_valid(aura_config_canonical({J(cfg_v1)}));", expect_output="t")
    expect_ok("[009] candidate accepted; database hash equals the independently computed Python hash",
              cand_sql("cand_test_1", cand, py_hash) + "select config_sha256 from risk_config_candidates "
              "where candidate_version='cand_test_1';", setup=svc, expect_output=py_hash)
    bad = []
    c1 = json.loads(json.dumps(cand)); c1.pop("coverage"); bad.append(("missing key", c1))
    c2 = json.loads(json.dumps(cand)); c2["band_thresholds"]["high"] = 99.9; bad.append(("bands out of order", c2))
    c3 = json.loads(json.dumps(cand)); c3["source_weights"]["xgboost"]["weight"] = 1.5; bad.append(("weight > 1", c3))
    c4 = json.loads(json.dumps(cand)); c4["temporal"]["half_life_days"] = 9; bad.append(("half-life mismatch", c4))
    c5 = json.loads(json.dumps(cand)); c5["required_sources"] = ["xgboost"]; bad.append(("required/optional mismatch", c5))
    c6 = json.loads(json.dumps(cand)); c6["aggregation_method"] = "magic"; bad.append(("unknown method", c6))
    c7 = json.loads(json.dumps(cand)); c7["band_thresholds"]["medium"] = "81"; bad.append(("string where number", c7))
    c8 = json.loads(json.dumps(cand)); c8["coverage"]["min_required_coverage"] = 0; bad.append(("coverage 0", c8))
    for i, (why, cfg) in enumerate(bad):
        expect_error(f"[009] invalid candidate configuration refused ({why})",
                     cand_sql(f"cand_bad_{i}", cfg, config_sha256(cfg)), "rcc_config_valid", setup=svc)
    expect_error("[009] supplied hash that does not match the content refused (tamper)",
                 cand_sql("cand_test_2", dict(cand, band_basis="max"), py_hash), "hash mismatch", setup=svc)
    expect_error("[009] same content under a new version (rename) refused", cand_sql("cand_test_3", cand, py_hash),
                 "rcc_config_hash_unique", setup=svc)
    expect_error("[009] simulated-feedback candidate can never be eligible for review",
                 cand_sql("cand_sim_1", dict(cand, band_basis="max"), config_sha256(dict(cand, band_basis="max")),
                          source="simulated_offline"), "rcc_simulated_never_eligible", setup=svc)
    cs = dict(cand, band_basis="max")
    expect_ok("[009] simulated candidate stored as research_only",
              cand_sql("cand_sim_2", cs, config_sha256(cs), source="simulated_offline", rec="research_only",
                       passed="false"), setup=svc)
    expect_error("[009] candidates are immutable", "update risk_config_candidates set recommendation='do_not_promote';",
                 "immutable")
    rc = lambda ver, h, d_: f"select aura_review_candidate({L(ver)}, {L(h)}, {L(d_)}, {L(R2)})::text;"
    expect_error("[009] only admins review candidates", rc("cand_test_1", py_hash, "reject"),
                 "refused for application role", setup=V(senior))
    expect_error("[009] review bound to the exact configuration hash", rc("cand_test_1", "f" * 64, "reject"), "AU412",
                 setup=V(admin))
    expect_error("[009] simulated candidate cannot be approved", rc("cand_sim_2", config_sha256(cs),
                 "approve_for_release_consideration"), "not eligible", setup=V(admin))
    r_ap = ok_json("[009] admin approves an operational candidate for release consideration (does not activate)",
                   rc("cand_test_1", py_hash, "approve_for_release_consideration"), setup=V(admin))
    check("[009] ... activated=false", r_ap.get("activated") is False and
          r_ap.get("review_status") == "approved_for_release_consideration", str(r_ap))
    expect_error("[009] duplicate review by the same admin refused", rc("cand_test_1", py_hash, "reject"), "AU409",
                 setup=V(admin))
    r_rj = ok_json("[009] conflicting review: second admin rejects -> veto", rc("cand_test_1", py_hash, "reject"),
                   setup=V(admin2))
    check("[009] ... rejection is a veto (status rejected)", r_rj.get("review_status") == "rejected", str(r_rj))
    expect_error("[009] no activation path: publishing the candidate content as a configuration is refused (owner)",
                 "insert into risk_scoring_config select (jsonb_populate_record(null::risk_scoring_config, "
                 "to_jsonb(c) || '{\"scoring_version\":\"cand_test_1\"}')).* from risk_scoring_config c limit 1;",
                 "frozen")
    expect_ok("[009] risk_scoring_config unchanged (frozen)", "select count(*) from risk_scoring_config;",
              expect_output=pre_counts.split("/")[3])

    # ================================ F. eligibility: SQL == Python mirror ================================
    from backend.services.feedback import eligibility as elig
    raw = q("select json_build_object("
            "'alerts', (select json_agg(json_build_object('id', a.id, 'employee_id', a.employee_id, 'activity_date', "
            "dr.activity_date, 'created_at', a.created_at)) from alerts a join detection_results dr on dr.id = a.detection_id),"
            "'decisions', (select json_agg(json_build_object('id', d.id, 'alert_id', d.alert_id, 'decision_kind', "
            "d.decision_kind, 'state', d.state, 'outcome', d.outcome, 'reason_code', d.reason_code, 'rationale', d.rationale,"
            "'created_at', d.created_at, 'state_changed_at', d.state_changed_at, 'effective_from', d.effective_from, "
            "'effective_until', d.effective_until, 'resolution_id', rs.id, 'final_outcome', rs.final_outcome, "
            "'final_reason_code', rs.reason_code, 'final_rationale', rs.rationale)) from alert_decisions d "
            "left join decision_disagreements dd on dd.decision_id = d.id left join decision_resolutions rs on "
            "rs.id = dd.resolution_id));")
    data = json.loads(raw)
    ts = lambda v: datetime.fromisoformat(v) if v else None
    from datetime import date as _date
    alerts_py = [elig.Alert(a["id"], a["employee_id"], _date.fromisoformat(a["activity_date"]), ts(a["created_at"]))
                 for a in data["alerts"]]
    decs_py = [elig.Decision(d["id"], d["alert_id"], d["decision_kind"], d["state"], d["outcome"], d["reason_code"],
                             d["rationale"], ts(d["created_at"]), ts(d["state_changed_at"]), ts(d["effective_from"]),
                             ts(d["effective_until"]), d["resolution_id"], d["final_outcome"], d["final_reason_code"],
                             d["final_rationale"]) for d in data["decisions"]]
    cut = set()
    for d in decs_py:
        for t_ in (d.created_at, d.state_changed_at, d.effective_from, d.effective_until):
            if t_:
                cut.update({t_, t_ - timedelta(microseconds=1), t_ + timedelta(microseconds=1)})
    for a in alerts_py:
        cut.update({a.created_at, a.created_at + timedelta(microseconds=1)})
    cut.add(max(cut) + timedelta(hours=1))
    cuts = sorted(cut)
    days = sorted({(a.employee_id, a.activity_date) for a in alerts_py} | {(e1, _date(2010, 6, 3))}, key=str)
    sql_rows = json.loads(q(
        "select json_agg(json_build_object('e', x.e, 'd', x.d, 't', t, 'r', to_jsonb(l))) from "
        f"unnest(array[{','.join(L(c.isoformat()) for c in cuts)}]::timestamptz[]) t cross join (values "
        + ",".join(f"({L(e)}::uuid, {L(d.isoformat())}::date)" for e, d in days)
        + ") x(e, d) cross join lateral aura_employee_day_label_at(x.e, x.d, t) l;"))
    mism, statuses = [], {}
    for row in sql_rows:
        t_ = datetime.fromisoformat(row["t"])
        py = elig.employee_day_label(alerts_py, decs_py, row["e"], _date.fromisoformat(row["d"]), t_)
        r = row["r"]
        statuses[py.status] = statuses.get(py.status, 0) + 1
        same = (r["status"] == py.status and r["label"] == py.label and r["outcome"] == py.outcome
                and r["reason_code"] == py.reason_code and r["final_source"] == py.final_source
                and list(r["decision_ids"]) == list(py.decision_ids) and r["n_alerts"] == py.n_alerts
                and r["n_decided"] == py.n_decided and (ts(r["effective_from"]) == py.effective_from))
        if not same:
            mism.append((row["e"], row["d"], row["t"], r["status"], py.status))
    info["eligibility_equivalence"] = {"n_evaluations": len(sql_rows), "n_cutoffs": len(cuts), "n_days": len(days),
                                       "mismatches": len(mism), "status_counts": statuses}
    check(f"[009] eligibility: SQL aura_employee_day_label_at == Python mirror on {len(sql_rows)} (employee-day, cutoff)"
          f" evaluations", len(sql_rows) > 100 and not mism, str(mism[:3]))
    check("[009] equivalence evaluations cover every status except no_alert-only edge cases",
          all(statuses.get(s_, 0) > 0 for s_ in ("eligible", "outstanding_review", "no_effective_decision",
                                                  "partially_reviewed", "needs_more_information", "conflict",
                                                  "no_alert")), str(statuses))

    # ================================ similar reviewed incidents + legacy bypass ================================
    qmem = q(f"select id from behavioral_memory where employee_id='{e1}' and activity_date='2010-06-20' "
             "and embedding_model_version='m1' and summary_template_version='t1' and feature_extraction_version='fx1';")
    mri = lambda scope, later="false", cutoff="null", sel="string_agg(summary||':'||label||':'||is_later_context, '|')": (
        f"select coalesce({sel}, 'none') from match_reviewed_incidents({qmem}, {L(scope)}, 10, {cutoff}, {later});")
    expect_ok("[009] similar incidents at detection time (default cutoff = start of the query day): later reviews "
              "invisible (no future feedback leakage)", mri("same_employee"), setup=A(analyst), expect_output="none")
    expect_ok("[009] with later context requested: only ELIGIBLE employee-days, flagged as later context "
              "(06-02 conflict excluded, 06-01 corrected label 0)",
              mri("same_employee", later="true"), setup=A(analyst), expect_output="day one:0:true")
    expect_error("[009] analyst cannot run cross-employee retrieval", mri("cross_employee"), "not permitted",
                 setup=V(analyst))
    expect_ok("[009] authorised senior may run cross-employee retrieval", mri("cross_employee", later="true",
              sel="count(*)::text"), setup=A(senior), expect_output="1")
    expect_error("[009] analyst of another dataset cannot query the memory", mri("same_employee"), "not authorised",
                 setup=V(outsider))
    legacy = (f"select coalesce(string_agg(summary||':'||review_outcome, '|' order by activity_date), 'none') from "
              f"match_behavioral_memory({vec(3)}, 'cert_r4.2', {{d}}, 'm1', 't1', 'fx1', 'reviewed_incidents', null, 10, null);")
    expect_ok("[009] legacy 003 retrieval no longer sees pre-009 analyst_feedback rows (bypass closed)",
              legacy.replace("{d}", "'2010-07-01'"), setup=svc, expect_output="none")
    expect_ok("[009] legacy 003 retrieval now returns only employee-days eligible under the single policy",
              legacy.replace("{d}", "'2030-01-01'"), setup=svc, expect_output="day one:benign_explained")
    expect_ok("[009] legacy function keeps its signature and grants (body replaced only)",
              "select count(*)||'|'||bool_or(has_function_privilege('service_role', oid, 'EXECUTE'))||'|'||"
              "bool_or(has_function_privilege('anon', oid, 'EXECUTE')) from pg_proc where proname='match_behavioral_memory';",
              expect_output="1|true|false")
    expect_ok("[009] service-only schema report shows effective privileges closed and publication frozen",
              "select (aura_feedback_schema_report()->'effective_privileges')::text||'|'||"
              "(aura_feedback_schema_report()->>'config_publication_frozen');", setup=svc,
              expect_output='{"service_config_insert_any_column": false, "service_feedback_insert_any_column": false, '
                            '"authenticated_alerts_update_any_column": false, "authenticated_config_insert_any_column": '
                            'false, "authenticated_feedback_insert_any_column": false}|true')
    expect_ok("[009] 008 trigger still enforces transitions for authenticated direct writes (privilege also gone)",
              "select count(*) from pg_trigger where tgname='trg_alerts_transition';", expect_output=1)
    expect_ok("[009] every 009 status change was audited",
              "select (select count(*) from alert_status_events) <= (select count(*) from audit_logs where "
              "resource_type='alerts');", expect_output="t")

    # ================== F2. Revision 4: service-role maintenance path cannot bypass human decisions ==========
    held = q("select alert_id from alert_decisions where state in ('effective','confirmed','resolved') "
             "order by created_at limit 1;")
    before_h = q(f"select status||'|'||(select string_agg(state, ',' order by id) from alert_decisions "
                 f"where alert_id='{held}') from alerts where id='{held}';")
    expect_error("[009r4] service_role cannot change the status of an alert whose decision is in force",
                 f"update alerts set status='open' where id='{held}';", "decision in force or outstanding", setup=svc)
    expect_ok("[009r4] ... and the alert and its decision are unchanged (label not silently left in force)",
              f"select status||'|'||(select string_agg(state, ',' order by id) from alert_decisions "
              f"where alert_id='{held}') from alerts where id='{held}';", expect_output=before_h)
    pend = q("select alert_id from alert_decisions where state in ('pending_confirmation','disputed') limit 1;")
    if pend:
        expect_error("[009r4] service_role cannot change the status of an alert with an outstanding decision",
                     f"update alerts set status='open' where id='{pend}';", "decision in force or outstanding", setup=svc)
    r4_det, r4_alert = "44444444-4444-4444-4444-4444444444f4", "55555555-5555-5555-5555-5555555555f4"
    expect_ok("[009r4] fixture: alert without any decision",
              f"insert into detection_results(id, employee_id, activity_date, xgboost_score, classification, "
              f"threshold_value, feature_extraction_version, model_version, threshold_version) values "
              f"('{r4_det}','{e1}','2010-06-27',0.95,'suspicious',0.9271,'fx1','m','t'); "
              f"insert into alerts(id, employee_id, detection_id, created_at) values "
              f"('{r4_alert}','{e1}','{r4_det}','2010-06-28 09:00+00');", setup=svc)
    for st in ("closed_benign", "closed_policy_violation", "dismissed"):
        expect_error(f"[009r4] service_role cannot set {st} without a structured decision",
                     f"update alerts set status='{st}' where id='{r4_alert}';", "structured human decision", setup=svc)
    expect_error("[009r4] service_role cannot escalate without a structured decision",
                 f"update alerts set status='under_review' where id='{r4_alert}'; "
                 f"update alerts set status='escalated' where id='{r4_alert}';", "structured human decision", setup=svc)
    expect_ok("[009r4] service_role maintenance open -> under_review -> open on an alert without decisions still works "
              "and is audited",
              f"update alerts set status='under_review' where id='{r4_alert}'; "
              f"update alerts set status='open' where id='{r4_alert}'; "
              f"select status||'|'||(select count(*) from audit_logs where resource_type='alerts' and resource_id='{r4_alert}' "
              f"and action='update' and actor like 'service_role:%') from alerts where id='{r4_alert}';",
              setup=svc, expect_output="open|2")
    sub = submit(r4_alert, "false_positive", "duplicate_alert", "Revision 4 check: routine decision through the RPC.",
                 target="closed_benign").replace("::text;", "->>'alert_status';")
    expect_ok("[009r4] the review RPCs are not affected by the guard (a routine decision closes the alert)", sub,
              setup=V(analyst), expect_output="closed_benign")
    expect_error("[009r4] guard trigger function is not executable by API roles (trigger-only)",
                 "select public.aura_guard_status_maintenance();", "permission denied|trigger functions", setup=V(analyst))
    expect_ok("[009r4] schema report exposes the guard",
              "select aura_feedback_schema_report()->>'status_maintenance_guard';", setup=svc, expect_output="true")

    # ================================ G. rollback and re-apply ================================
    expect_ok("[009] rollback script runs", sql9_rb)
    expect_ok("[009] after rollback: no 009 tables, frozen trigger gone, analyst_feedback.decision_id gone",
              "select (select count(*) from pg_class where relname in ('alert_decisions','risk_config_candidates',"
              "'security_actions'))||'|'||(select count(*) from pg_trigger where tgname='trg_rsc_frozen')||'|'||"
              "(select count(*) from information_schema.columns where table_name='analyst_feedback' "
              "and column_name='decision_id');", expect_output="0|0|0")
    expect_ok("[009] after rollback: 003 match_behavioral_memory body restored exactly",
              "select md5(prosrc) from pg_proc where proname='match_behavioral_memory';", expect_output=pre_mbm)
    post_rb = q(PRIV_SNAPSHOT)
    check("[009] after rollback: grants, column grants, function privileges, policies, triggers, constraints and "
          "columns identical to the pre-009 snapshot", post_rb == pre_priv, f"pre={pre_priv} post={post_rb}")
    expect_ok("[009] re-apply 009 after rollback", sql9)
    expect_ok("[009] re-applied: templates seeded, publication frozen, privileges closed",
              "select (select count(*) from security_action_templates)||'|'||(select count(*) from pg_trigger "
              "where tgname='trg_rsc_frozen')||'|'||has_any_column_privilege('authenticated','public.alerts','UPDATE');",
              expect_output="10|1|false")
    info["pre_009_privilege_snapshot_md5"] = pre_priv
    return info


def run_clean_database(cluster, check, shim_sql, shim_vector, migrations_dir: Path) -> None:
    """001-009 on an empty database (no data): proves a clean install works with the exact 009 file."""
    def p(sql, db):
        return cluster.psql(sql, db=db)
    ok, out = p("drop database if exists aura_clean; create database aura_clean;", "postgres")
    check("[009-clean] create empty database", ok, out)
    ok, out = p(shim_sql, "aura_clean")
    check("[009-clean] shim objects", ok, out)
    for f in sorted(migrations_dir.glob("*.sql")):
        sql = f.read_text(encoding="utf-8")
        sql = sql if f.name == "001_initial_schema.sql" else shim_vector(sql)
        ok, out = p(sql, "aura_clean")
        check(f"[009-clean] apply {f.name}", ok, out[-300:])
    sql9 = SQL_009.read_text(encoding="utf-8")
    ok, out = p(sql9, "aura_clean")
    check("[009-clean] apply 009 (exact file) on a clean 001-008 database", ok, out[-300:])
    ok, out = p(sql9, "aura_clean")
    check("[009-clean] re-apply 009 on the clean database", ok, out[-300:])
    ok, out = p("select (select count(*) from pg_class c join pg_namespace n on n.oid=c.relnamespace where "
                "n.nspname='public' and c.relkind='r')||'|'||(select count(*) from security_action_templates)||'|'||"
                "(select count(*) from pg_trigger where tgname='trg_rsc_frozen');", "aura_clean")
    check("[009-clean] 29 tables (17 + 12), 10 templates, publication frozen", ok and out.strip() == "29|10|1", out)
    ok, out = p("drop database aura_clean;", "postgres")
    check("[009-clean] drop the clean database", ok, out)
