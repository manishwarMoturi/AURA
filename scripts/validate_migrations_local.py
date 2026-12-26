"""
Validate the AURA SQL migrations on a THROWAWAY local PostgreSQL 17
cluster (initdb in a temp directory, non-default port, stopped and
removed afterwards). Nothing touches Supabase or any existing cluster.

What is real here: PostgreSQL parsing/execution of 001/002/003, all
constraints, triggers, unique keys, ON CONFLICT upserts, GRANT/REVOKE and
Row Level Security behaviour for anon / authenticated / service_role.

What is shimmed (Supabase-provided objects that do not exist locally):
  * roles anon / authenticated / service_role (service_role BYPASSRLS)
  * auth.uid() / auth.role() reading request.jwt.claim.* settings
  * Supabase default privileges (ALL on new public tables/sequences and
    EXECUTE on new functions for anon/authenticated/service_role), so the
    REVOKEs in 003 are genuinely exercised
  * pgvector is NOT installed locally, so for this run only
    `extensions.vector(384)` is replaced with `real[]`, the cosine
    operator `<=>` is provided by a SQL shim, the `create extension
    vector` line and the HNSW index statement are skipped.
    => The pgvector-specific lines are validated only when applied on
       Supabase; everything else in 002 is validated here.

Usage: python validate_migrations_local.py [--workdir DIR] [--port 55432]
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")

ROOT = Path(__file__).resolve().parent.parent
MIGRATIONS = ROOT / "backend" / "database" / "migrations"
REPORTS = ROOT / "reports"
PG_BIN = Path(r"C:\Program Files\PostgreSQL\17\bin")

SHIM_SQL = r"""
do $$ begin
  if not exists (select 1 from pg_roles where rolname = 'anon') then create role anon nologin; end if;
  if not exists (select 1 from pg_roles where rolname = 'authenticated') then create role authenticated nologin; end if;
  if not exists (select 1 from pg_roles where rolname = 'service_role') then create role service_role nologin bypassrls; end if;
end $$;
create schema if not exists auth;
create or replace function auth.uid() returns uuid language sql stable as
  $$ select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;
create or replace function auth.role() returns text language sql stable as
  $$ select nullif(current_setting('request.jwt.claim.role', true), '') $$;
grant usage on schema auth to anon, authenticated, service_role;
grant usage on schema public to anon, authenticated, service_role;
-- Supabase grants table privileges to API roles by default; emulate that
-- so the REVOKEs in 003 are actually exercised.
alter default privileges in schema public grant all on tables to anon, authenticated, service_role;
alter default privileges in schema public grant all on sequences to anon, authenticated, service_role;
alter default privileges in schema public grant execute on functions to anon, authenticated, service_role;
create schema if not exists extensions;
grant usage on schema extensions to anon, authenticated, service_role;
create or replace function extensions.shim_cosine_distance(a real[], b real[])
returns double precision language sql immutable as $$
  select 1 - (sum(x * y) / (sqrt(sum(x * x)) * sqrt(sum(y * y))))
  from unnest(a, b) as t(x, y)
$$;
do $$ begin
  if not exists (select 1 from pg_operator where oprname = '<=>' and oprleft = 'real[]'::regtype) then
    create operator extensions.<=> (leftarg = real[], rightarg = real[], function = extensions.shim_cosine_distance);
  end if;
end $$;
"""


def shim_vector(sql: str) -> str:
    sql = re.sub(r"create extension if not exists vector[^;]*;", "-- [shim] pgvector extension skipped", sql)
    sql = re.sub(r"create index if not exists idx_bm_embedding_hnsw[^;]*;", "-- [shim] HNSW index skipped", sql, flags=re.S)
    sql = sql.replace("extensions.vector(384)", "real[]")
    sql = sql.replace("extensions.vector,", "real[],")
    return sql


class Cluster:
    def __init__(self, workdir: Path, port: int):
        self.workdir = workdir
        self.datadir = workdir / "pgdata"
        self.port = port
        self.started = False

    def _run(self, args, **kw):
        return subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", **kw)

    def init_and_start(self):
        r = self._run([str(PG_BIN / "initdb.exe"), "-D", str(self.datadir), "-U", "postgres",
                       "-A", "trust", "--encoding=UTF8", "--no-locale"])
        if r.returncode != 0:
            raise RuntimeError("initdb failed: " + r.stderr[-800:])
        # The server process inherits pg_ctl's handles; capturing them
        # through pipes would block forever, so send output to a file.
        with open(self.workdir / "pg_ctl.out", "w") as fh:
            rc = subprocess.call([str(PG_BIN / "pg_ctl.exe"), "-D", str(self.datadir), "-o", f"-p {self.port}",
                                  "-l", str(self.workdir / "server.log"), "-w", "start"],
                                 stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        self.started = True  # attempt stop even on failure
        if rc != 0:
            raise RuntimeError("pg_ctl start failed; see " + str(self.workdir / "server.log"))

    def stop(self):
        if self.started:
            subprocess.call([str(PG_BIN / "pg_ctl.exe"), "-D", str(self.datadir), "-m", "fast", "-w", "stop"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
            self.started = False

    def psql(self, sql: str, *, setup: str = "", db: str = "postgres") -> tuple[bool, str]:
        """Run SQL in one session. Returns (ok, combined output)."""
        script = "\\set ON_ERROR_STOP 1\n" + setup + "\n" + sql + "\n"
        r = self._run([str(PG_BIN / "psql.exe"), "-X", "-q", "-At", "-h", "localhost",
                       "-p", str(self.port), "-U", "postgres", "-d", db],
                      input=script)
        return r.returncode == 0, (r.stdout + r.stderr).strip()




def as_role(role, sub=None, claim_role=None, actor_header=None):
    """Session setup emulating a PostgREST request for the given role."""
    claim_role = claim_role or role
    s = f"set role {role};\nselect set_config('request.jwt.claim.role', '{claim_role}', false) is not null as _ \\gset\n"
    if sub:
        s += f"select set_config('request.jwt.claim.sub', '{sub}', false) is not null as _ \\gset\n"
    if actor_header:
        s += (f"select set_config('request.headers', '{{\"x-aura-actor\": \"{actor_header}\"}}', false) "
              f"is not null as _ \\gset\n")
    return s


def dow(d: str) -> int:
    from datetime import date
    return date.fromisoformat(d).weekday()


T9 = ("'employees','daily_activity_features','behavioral_baselines','behavioral_memory',"
      "'detection_results','alerts','analyst_feedback','audit_logs','aura_user_access'")


def vec(seed: int) -> str:
    return "ARRAY[" + ",".join(str(round(((i * seed) % 17) / 17 + 0.01, 4)) for i in range(384)) + "]::real[]"


def run_004_checks(expect_ok, expect_error, q, group, svc, A, as_role, e1, e2, det, e2_det, alert,
                   analyst, outsider, sql_004):
    """Migration 004 (adaptive risk scoring) applied onto the populated 001-003 database."""
    group["name"] = "004"
    expect_ok("[004] apply 004_risk_scoring.sql onto a database with existing data", sql_004)
    expect_ok("[004] re-apply 004 (idempotency)", sql_004)
    T11 = T9 + ",'risk_scoring_config','risk_assessments'"
    expect_ok("[004] RLS enabled on all 11 tables",
              f"select count(*) from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' "
              f"and c.relname in ({T11}) and c.relrowsecurity;", expect_output=11)
    expect_ok("[004] no unconditional policies after 004",
              "select count(*) from pg_policies where schemaname='public' and (qual='true' or with_check='true');",
              expect_output=0)
    expect_ok("[004] existing alert kept its data; risk columns added and NULL",
              f"select status||'|'||coalesce(risk_score::text,'null')||'|'||coalesce(risk_scoring_version,'null') "
              f"from alerts where id='{alert}';", expect_output="under_review|null|null")

    cfg_cols = ("scoring_version, aggregation_method, source_weights, required_sources, optional_sources, normalization, "
                "ueba_metric_weights, corroboration, coverage, band_thresholds, band_basis, temporal, half_life_days, "
                "config_sha256, provenance")

    def cfg(ver, bands='{"medium":40,"high":70,"critical":90}', extra_cols="", extra_vals=""):
        return (f"insert into risk_scoring_config({cfg_cols}{extra_cols}) values ('{ver}','weighted_mean_corroboration',"
                f"'{{\"xgboost\":{{\"weight\":1}}}}','{{xgboost,ueba}}','{{isolation_forest}}','{{}}','{{}}','{{}}',"
                f"'{{}}','{bands}','daily','{{\"half_life_days\":7}}',7,'{'a' * 64}','{{}}'{extra_vals});")

    expect_ok("[004] service_role publishes a scoring configuration; created_by comes from the session",
              cfg("risk_v1", extra_cols=", created_by", extra_vals=", 'forged-user'")
              + "select created_by from risk_scoring_config where scoring_version='risk_v1';",
              setup=svc)
    expect_ok("[004] created_by is not client-controlled",
              "select (created_by <> 'forged-user')::text from risk_scoring_config where scoring_version='risk_v1';",
              expect_output="true")
    expect_error("[004] configurations are immutable (UPDATE blocked)",
                 "update risk_scoring_config set band_basis='max' where scoring_version='risk_v1';",
                 "immutable|permission denied", setup=svc)
    expect_error("[004] configurations are immutable even for the table owner (UPDATE)",
                 "update risk_scoring_config set band_basis='max' where scoring_version='risk_v1';", "immutable")
    expect_error("[004] configurations cannot be deleted (owner)",
                 "delete from risk_scoring_config where scoring_version='risk_v1';", "immutable")
    expect_error("[004] unordered band thresholds rejected",
                 cfg("risk_bad", bands='{"medium":80,"high":70,"critical":90}'), "rsc_bands_ordered", setup=svc)
    expect_ok("[004] configuration publication is audited",
              "select count(*) from audit_logs where resource_type='risk_scoring_config' and resource_id='risk_v1';",
              expect_output=1)
    admin = "aaaaaaaa-0000-0000-0000-0000000000ad"
    expect_ok("[004] grant an admin access row", f"insert into aura_user_access(user_id, app_role, allowed_source_datasets) "
              f"values ('{admin}','admin','{{cert_r4.2}}');", setup=svc)
    expect_ok("[004] admin may publish a new configuration version", cfg("risk_v2")
              + "select created_by from risk_scoring_config where scoring_version='risk_v2';",
              setup=A(admin), expect_output=f"authenticated:{admin}")
    expect_error("[004] analyst may NOT publish configurations", cfg("risk_v3"), "row-level security", setup=A(analyst))
    expect_ok("[004] analyst can read configurations", "select count(*) from risk_scoring_config;",
              setup=A(analyst), expect_output=2)

    ra = ("insert into risk_assessments(employee_id, activity_date, detection_id, feature_extraction_version, "
          "model_version, baseline_version, scoring_version, daily_score, accumulated_score, risk_band, "
          "assessment_status, coverage, contributions) values ")

    def row(emp, d, dt, fx="fx1", model="m", ver="risk_v1", score="72.5", acc="40", band="high", status="complete",
            cov="1"):
        dts = f"'{dt}'" if dt else "null"
        return ra + (f"('{emp}','{d}',{dts},'{fx}','{model}','b1','{ver}',{score},{acc},"
                     f"{'null' if band is None else repr(band)},'{status}',{cov},'[]');")

    expect_ok("[004] assessment consistent with its detection accepted", row(e1, "2010-06-02", det), setup=svc)
    expect_error("[004] assessment for another employee's detection rejected", row(e2, "2010-06-02", det),
                 "ra_detection_consistent", setup=svc)
    expect_error("[004] assessment with a different date than its detection rejected", row(e1, "2010-06-03", det),
                 "ra_detection_consistent", setup=svc)
    expect_error("[004] assessment with a different extraction version than its detection rejected",
                 row(e1, "2010-06-02", det, fx="fx2"), "ra_detection_consistent", setup=svc)
    expect_error("[004] duplicate assessment for the same versions rejected (idempotency key)",
                 row(e1, "2010-06-02", det), "ra_unique", setup=svc)
    expect_ok("[004] a second scoring version coexists for the same day",
              row(e1, "2010-06-02", det, ver="risk_v2", score="55", band="medium")
              + f"select count(*) from risk_assessments where employee_id='{e1}' and activity_date='2010-06-02';",
              setup=svc, expect_output=2)
    expect_error("[004] not_assessed with a score rejected",
                 row(e1, "2010-06-01", None, score="10", band=None, status="not_assessed"),
                 "ra_not_assessed_has_no_score", setup=svc)
    expect_error("[004] incomplete assessment presented as low rejected",
                 row(e1, "2010-06-01", None, score="5", band="low", status="incomplete", cov="0.5"),
                 "ra_incomplete_not_low", setup=svc)
    expect_error("[004] score outside 0-100 rejected", row(e1, "2010-06-01", None, score="120"), "check constraint",
                 setup=svc)
    expect_ok("[004] not_assessed without score/band accepted",
              row(e1, "2010-06-01", None, score="null", acc="10", band=None, status="not_assessed", cov="0"), setup=svc)
    expect_ok("[004] assessment inserts are audited",
              "select coalesce(sum((details->>'n_rows')::int),0) from audit_logs "
              "where resource_type='risk_assessments' and action='insert';", expect_output=3)

    ra1 = q(f"select id from risk_assessments where employee_id='{e1}' and activity_date='2010-06-02' "
            f"and scoring_version='risk_v1';")
    ra2 = q(f"select id from risk_assessments where employee_id='{e1}' and activity_date='2010-06-02' "
            f"and scoring_version='risk_v2';")
    expect_error("[004] alert risk_score without a linked assessment rejected",
                 f"update alerts set risk_score=72.5 where id='{alert}';", "alerts_risk_score_needs_assessment", setup=svc)
    expect_error("[004] alert risk_score that differs from the assessment's score rejected",
                 f"update alerts set risk_score=99, risk_assessment_id='{ra1}', risk_scoring_version='risk_v1' "
                 f"where id='{alert}';", "must equal the daily score", setup=svc)
    expect_ok("[004] alert risk_score populated from its persisted assessment",
              f"update alerts set risk_score=72.5, risk_assessment_id='{ra1}', risk_scoring_version='risk_v1' "
              f"where id='{alert}'; select risk_score||'|'||status from alerts where id='{alert}';",
              setup=svc, expect_output="72.50|under_review")
    expect_ok("[004] risk-score attachment is audited",
              f"select count(*) from audit_logs where resource_type='alerts' and action='risk_score_set' "
              f"and resource_id='{alert}';", expect_output=1)
    expect_error("[004] a score from another scoring version does not silently replace it",
                 f"update alerts set risk_score=55, risk_assessment_id='{ra2}', risk_scoring_version='risk_v2' "
                 f"where id='{alert}';", "is not replaced", setup=svc)
    expect_error("[004] an assessment of another employee cannot be attached",
                 f"insert into alerts(employee_id, detection_id, alert_source, risk_score, risk_assessment_id, "
                 f"risk_scoring_version, created_at) values ('{e2}','{e2_det}','risk_engine',55,'{ra2}','risk_v2',"
                 f"'2010-06-02 09:00+00');", "alerts_risk_assessment_same_employee", setup=svc)
    expect_error("[004] unknown alert_source rejected",
                 f"insert into alerts(employee_id, detection_id, alert_source, created_at) values "
                 f"('{e2}','{e2_det}','made_up','2010-06-02 09:00+00');", "alerts_source_known", setup=svc)
    expect_ok("[004] analyst status change still works and leaves the risk score untouched",
              f"update alerts set status='escalated' where id='{alert}'; "
              f"select status||'|'||risk_score from alerts where id='{alert}';",
              setup=A(analyst), expect_output="escalated|72.50")
    expect_error("[004] analyst cannot write risk_score / assessment link",
                 f"update alerts set risk_assessment_id=null where id='{alert}';", "permission denied", setup=A(analyst))
    expect_ok("[004] analyst sees assessments of permitted datasets", "select count(*) > 0 from risk_assessments;",
              setup=A(analyst), expect_output="t")
    expect_ok("[004] analyst of another dataset sees no assessments", "select count(*) from risk_assessments;",
              setup=A(outsider), expect_output=0)
    expect_error("[004] analyst cannot insert assessments", row(e1, "2010-06-04", None, ver="risk_v1"),
                 "permission denied", setup=A(analyst))
    for tbl in ("risk_scoring_config", "risk_assessments"):
        expect_error(f"[004] anon denied SELECT on {tbl}", f"select count(*) from {tbl};", "permission denied",
                     setup=as_role("anon"))
    expect_error("[004] service_role cannot DELETE assessments", "delete from risk_assessments;", "permission denied",
                 setup=svc)
    expect_error("[004] service_role cannot TRUNCATE assessments", "truncate risk_assessments;", "permission denied",
                 setup=svc)
    expect_ok("[004] every SECURITY DEFINER function still has a fixed search_path",
              "select count(*) from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' "
              "and p.prosecdef and not exists (select 1 from unnest(coalesce(p.proconfig,'{}')) c "
              "where c like 'search_path=%');", expect_output=0)
    expect_ok("[004] anon/PUBLIC cannot EXECUTE any AURA function (incl. 004)",
              "select count(*) from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' "
              "and p.proname like 'aura\\_%' and has_function_privilege('anon', p.oid, 'EXECUTE');", expect_output=0)
    expect_ok("[004] aura_storage_usage() covers the 11 tables", "select count(*) from aura_storage_usage();",
              setup=svc, expect_output=11)
    expect_ok("[004] aura_risk_schema_report() available to service_role",
              "select (aura_risk_schema_report()->'tables'->>'risk_assessments');", setup=svc, expect_output="true")
    expect_error("[004] authenticated denied aura_risk_schema_report()", "select aura_risk_schema_report();",
                 "permission denied", setup=A(analyst))


def run_005_checks(expect_ok, expect_error, q, group, svc, A, as_role, e1, e2, analyst, outsider, auditor, sql_005):
    """Migration 005 (agent intelligence) applied onto the populated 001-004 database."""
    group["name"] = "005"
    snap_sql = ("select md5(string_agg(id::text||coalesce(daily_score::text,'-')||coalesce(accumulated_score::text,'-')"
                "||coalesce(risk_band,'-')||assessment_status, ',' order by id)) from risk_assessments;")
    alert_sql = ("select md5(string_agg(id::text||status||coalesce(risk_score::text,'-')||coalesce(risk_scoring_version,'-'),"
                 " ',' order by id)) from alerts;")
    ra_before, al_before = q(snap_sql), q(alert_sql)
    expect_ok("[005] apply 005_agent_intelligence.sql onto a database with existing data", sql_005)
    expect_ok("[005] re-apply 005 (idempotency)", sql_005)
    T14 = T9 + ",'risk_scoring_config','risk_assessments','agent_results','agent_narratives','llm_invocations'"
    expect_ok("[005] RLS enabled on all 14 tables",
              f"select count(*) from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' "
              f"and c.relname in ({T14}) and c.relrowsecurity;", expect_output=14)
    expect_ok("[005] no unconditional policies after 005",
              "select count(*) from pg_policies where schemaname='public' and (qual='true' or with_check='true');",
              expect_output=0)
    ra1 = q(f"select id from risk_assessments where employee_id='{e1}' and activity_date='2010-06-02' "
            f"and scoring_version='risk_v1';")
    cols = ("risk_assessment_id, employee_id, activity_date, feature_extraction_version, model_version, scoring_version, "
            "result_kind, agent_name, agent_version, schema_version, status, signal_strength, finding, disclaimer")

    def ar(emp=None, d="2010-06-02", fx="fx1", model="m", ver="risk_v1", kind="agent", name="device", av="agent_v1",
           sv="schema_v1", status="ok", sig="0.42", ra=None):
        return (f"insert into agent_results({cols}) values ('{ra or ra1}','{emp or e1}','{d}','{fx}','{model}','{ver}',"
                f"'{kind}','{name}','{av}','{sv}','{status}',{sig},'USB connections above own history','decision support');")

    expect_ok("[005] agent result consistent with its assessment accepted", ar(), setup=svc)
    expect_error("[005] agent result for another employee's assessment rejected", ar(emp=e2, av="agent_x1"),
                 "ar_assessment_consistent", setup=svc)
    expect_error("[005] agent result with another date than its assessment rejected", ar(d="2010-06-03", av="agent_x2"),
                 "ar_assessment_consistent", setup=svc)
    expect_error("[005] agent result with another extraction version rejected", ar(fx="fx2", av="agent_x3"),
                 "ar_assessment_consistent", setup=svc)
    expect_error("[005] agent result claiming another scoring version rejected", ar(ver="risk_v9", av="agent_x4"),
                 "ar_assessment_consistent", setup=svc)
    expect_error("[005] duplicate (assessment, agent, versions) rejected (idempotency key)", ar(), "ar_unique", setup=svc)
    expect_ok("[005] a new agent version coexists for the same assessment",
              ar(av="agent_v2") + f"select count(*) from agent_results where risk_assessment_id='{ra1}';",
              setup=svc, expect_output=2)
    expect_error("[005] not_available with a signal strength rejected (missing is never zero risk)",
                 ar(name="communication", status="not_available", sig="0"), "ar_signal_only_when_ok", setup=svc)
    expect_error("[005] failed agent with a signal strength rejected",
                 ar(name="file_access", status="failed", sig="0.1"), "ar_signal_only_when_ok", setup=svc)
    expect_ok("[005] insufficient_history without a signal accepted",
              ar(name="behavior", status="insufficient_history", sig="null"), setup=svc)
    expect_error("[005] signal strength outside 0-1 rejected", ar(name="communication", sig="1.5"), "check constraint",
                 setup=svc)
    expect_error("[005] consensus row with a signal rejected", ar(kind="consensus", name="consensus", sig="0.5"),
                 "ar_consensus_has_no_signal", setup=svc)
    expect_error("[005] result_kind / agent_name mismatch rejected", ar(kind="consensus", name="device", av="agent_v3", sig="null"),
                 "ar_kind_matches_name", setup=svc)
    expect_ok("[005] consensus row accepted", ar(kind="consensus", name="consensus", sig="null"), setup=svc)
    expect_error("[005] agent results are immutable (service_role UPDATE has no privilege)",
                 "update agent_results set finding='x';", "permission denied", setup=svc)
    expect_error("[005] agent results are immutable even for the table owner (trigger)",
                 "update agent_results set finding='x';", "immutable")
    expect_error("[005] service_role cannot DELETE agent results", "delete from agent_results;", "permission denied",
                 setup=svc)
    expect_error("[005] service_role cannot TRUNCATE agent results", "truncate agent_results;", "permission denied",
                 setup=svc)
    expect_ok("[005] agent result inserts are audited",
              "select coalesce(sum((details->>'n_rows')::int),0) from audit_logs "
              "where resource_type='agent_results' and action='insert';", expect_output=4)

    dev_id = q(f"select id from agent_results where agent_name='device' and agent_version='agent_v1';")
    ncols = ("agent_result_id, employee_id, task, provider, model, prompt_version, schema_version, sanitizer_version, "
             "policy_scope, payload_sha256, narrative, grounding")

    def an(emp=None, grounding='{"passed": true}', provider="groq", rid=None, pv="p1"):
        return (f"insert into agent_narratives({ncols}) values ('{rid or dev_id}','{emp or e1}','agent_narrative',"
                f"'{provider}','openai/gpt-oss-20b','{pv}','s1','san1','scope1','{'b' * 64}','{{}}','{grounding}');")

    expect_ok("[005] validated narrative stored separately from the finding", an(), setup=svc)
    expect_error("[005] narrative that failed grounding rejected", an(grounding='{"passed": false}', pv="p2"),
                 "an_grounding_passed", setup=svc)
    expect_error("[005] narrative attached to another employee's result rejected", an(emp=e2, pv="p3"),
                 "an_result_same_employee", setup=svc)
    expect_error("[005] template/unknown provider narratives are not stored", an(provider="template", pv="p4"),
                 "check constraint", setup=svc)
    expect_error("[005] duplicate narrative (same result/provider/model/prompt) rejected", an(), "an_unique", setup=svc)
    expect_error("[005] narratives are immutable (owner UPDATE blocked by trigger)",
                 "update agent_narratives set model='x';", "immutable")

    icols = "task, provider, model, prompt_version, schema_version, sanitizer_version, policy_scope, status, attempt"
    expect_ok("[005] invocation metadata insert; actor comes from the session",
              f"insert into llm_invocations({icols}) values ('agent_narrative','fake','fake-1','p1','s1','san1','scope1',"
              f"'policy_blocked',0); select actor from llm_invocations order by id desc limit 1;",
              setup=as_role("service_role", actor_header="aura-agents"), expect_output="service_role:aura-agents")
    expect_error("[005] client cannot set the invocation actor (column not granted)",
                 f"insert into llm_invocations(actor, {icols}) values ('forged','agent_narrative','fake','m','p1','s1',"
                 f"'san1','scope1','ok',0);", "permission denied", setup=svc)
    expect_error("[005] unknown invocation status rejected",
                 f"insert into llm_invocations({icols}) values ('agent_narrative','fake','m','p1','s1','san1','scope1',"
                 f"'made_up',0);", "check constraint", setup=svc)
    expect_error("[005] llm_invocations UPDATE blocked (no privilege)", "update llm_invocations set status='ok';",
                 "permission denied", setup=svc)
    expect_error("[005] llm_invocations DELETE blocked (no privilege)", "delete from llm_invocations;",
                 "permission denied", setup=svc)
    expect_error("[005] llm_invocations append-only even for the owner (UPDATE)", "update llm_invocations set status='ok';",
                 "immutable")
    expect_error("[005] llm_invocations append-only even for the owner (DELETE)", "delete from llm_invocations;",
                 "immutable")
    expect_error("[005] llm_invocations append-only even for the owner (TRUNCATE)", "truncate llm_invocations;",
                 "immutable")
    expect_ok("[005] no prompt/response text column exists on llm_invocations",
              "select count(*) from information_schema.columns where table_name='llm_invocations' "
              "and column_name ~ '(prompt|response|text|content|payload)$' and column_name <> 'payload_sha256';",
              expect_output=0)

    expect_ok("[005] analyst sees agent results of permitted datasets", "select count(*) > 0 from agent_results;",
              setup=A(analyst), expect_output="t")
    expect_ok("[005] analyst of another dataset sees no agent results", "select count(*) from agent_results;",
              setup=A(outsider), expect_output=0)
    expect_ok("[005] analyst sees narratives of permitted datasets", "select count(*) from agent_narratives;",
              setup=A(analyst), expect_output=1)
    expect_ok("[005] analyst cannot read invocation metadata (0 rows via RLS)", "select count(*) from llm_invocations;",
              setup=A(analyst), expect_output=0)
    expect_ok("[005] auditor can read invocation metadata", "select count(*) > 0 from llm_invocations;",
              setup=A(auditor), expect_output="t")
    expect_ok("[005] auditor cannot read agent results (no dataset access)", "select count(*) from agent_results;",
              setup=A(auditor), expect_output=0)
    expect_error("[005] analyst cannot insert agent results", ar(av="agent_v9"), "permission denied", setup=A(analyst))
    for tbl in ("agent_results", "agent_narratives", "llm_invocations"):
        expect_error(f"[005] anon denied SELECT on {tbl}", f"select count(*) from {tbl};", "permission denied",
                     setup=as_role("anon"))
    expect_ok("[005] existing risk assessments unchanged by 005 and agent writes", snap_sql, expect_output=ra_before)
    expect_ok("[005] existing alerts (status, risk score, version) unchanged", alert_sql, expect_output=al_before)
    expect_ok("[005] every SECURITY DEFINER function still has a fixed search_path",
              "select count(*) from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' "
              "and p.prosecdef and not exists (select 1 from unnest(coalesce(p.proconfig,'{}')) c "
              "where c like 'search_path=%');", expect_output=0)
    expect_ok("[005] anon/PUBLIC cannot EXECUTE any AURA function (incl. 005)",
              "select count(*) from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' "
              "and p.proname like 'aura\\_%' and has_function_privilege('anon', p.oid, 'EXECUTE');", expect_output=0)
    expect_ok("[005] aura_storage_usage() covers the 14 tables", "select count(*) from aura_storage_usage();",
              setup=svc, expect_output=14)
    expect_ok("[005] aura_agent_schema_report() available to service_role",
              "select aura_agent_schema_report()->'tables'->>'agent_results';", setup=svc, expect_output="true")
    expect_error("[005] authenticated denied aura_agent_schema_report()", "select aura_agent_schema_report();",
                 "permission denied", setup=A(analyst))
    expect_ok("[005] employee erasure still cascades through agent results and narratives",
              f"begin; delete from employees where id='{e1}'; "
              f"select (select count(*) from agent_results where employee_id='{e1}')+"
              f"(select count(*) from agent_narratives where employee_id='{e1}'); rollback;",
              setup=svc, expect_output=0)


def run_008_checks(expect_ok, expect_error, q, group, svc, A, alert, analyst, senior, outsider, auditor, sql_008):
    """008 (alert workflow trigger). Approved 2026-12-17; applied to Supabase manually."""
    group["name"] = "008"
    st = f"select status from alerts where id='{alert}';"
    upd = lambda s_: f"update alerts set status='{s_}' where id='{alert}'; "
    expect_ok("[008] apply 008_alert_workflow.sql", sql_008)
    expect_ok("[008] re-apply 008 (idempotency)", sql_008)
    expect_ok("[008] service role may set any status (pipeline/repair path)", upd("open") + st, setup=svc,
              expect_output="open")
    expect_error("[008] analyst: open -> closed_benign refused (must review first)", upd("closed_benign"),
                 "not allowed", setup=A(analyst))
    expect_ok("[008] analyst: open -> under_review allowed", upd("under_review") + st, setup=A(analyst),
              expect_output="under_review")
    expect_ok("[008] analyst: under_review -> closed_benign allowed", upd("closed_benign") + st, setup=A(analyst),
              expect_output="closed_benign")
    expect_error("[008] analyst cannot reopen a closed alert", upd("under_review"), "not allowed", setup=A(analyst))
    expect_ok("[008] senior analyst may reopen (closed_benign -> under_review)", upd("under_review") + st,
              setup=A(senior), expect_output="under_review")
    expect_ok("[008] analyst: under_review -> escalated allowed", upd("escalated") + st, setup=A(analyst),
              expect_output="escalated")
    expect_error("[008] analyst: escalated -> open refused", upd("open"), "not allowed", setup=A(analyst))
    expect_error("[008] analyst: escalated -> dismissed refused", upd("dismissed"), "not allowed", setup=A(analyst))
    expect_ok("[008] status unchanged after the refused updates", st, setup=svc, expect_output="escalated")
    expect_ok("[008] analyst: escalated -> under_review allowed", upd("under_review") + st, setup=A(analyst),
              expect_output="under_review")
    expect_ok("[008] analyst of another dataset updates 0 rows (RLS)",
              upd("dismissed") + st, setup=A(outsider), expect_output="")
    expect_ok("[008] auditor updates 0 rows (RLS role check)", upd("dismissed") + st, setup=A(auditor),
              expect_output="")
    # role ONLY in the JSON form (request.jwt.claims); sub also set per-claim because the local auth.uid()
    # stand-in reads request.jwt.claim.sub (Supabase's reads the JSON form)
    claims_setup = ("set role authenticated;\n"
                    f"select set_config('request.jwt.claim.sub', '{analyst}', false) is not null as _ \\gset\n"
                    f"select set_config('request.jwt.claims', '{{\"role\":\"authenticated\",\"sub\":\"{analyst}\"}}', false) "
                    "is not null as _ \\gset\n")
    expect_error("[008] enforced when PostgREST passes claims as JSON (request.jwt.claims)",
                 upd("open") + st + upd("closed_policy_violation"), "not allowed", setup=claims_setup)
    expect_ok("[008] authenticated cannot EXECUTE the trigger function directly",
              "select has_function_privilege('authenticated', 'public.aura_check_alert_transition()', 'EXECUTE');",
              expect_output="f")

    # ---- fail-closed corrections (2026-12-17): context is decided on current_user, never on a claim alone ----
    expect_ok("[008] trigger function is SECURITY INVOKER (sees the caller's real database role)",
              "select prosecdef from pg_proc where proname='aura_check_alert_transition';", expect_output="f")
    expect_ok("[008] trigger still fires although EXECUTE is revoked from client roles",
              "select count(*) from pg_trigger where tgname='trg_alerts_transition' and tgenabled='O';", expect_output=1)
    expect_error("[008] service_role WITHOUT a JWT role claim is refused (no implicit bypass)",
                 upd("open"), "without a service_role JWT claim", setup="set role service_role;\n")
    expect_error("[008] service_role with a mismatched claim (authenticated) is refused",
                 upd("open"), "without a service_role JWT claim",
                 setup=as_role("service_role", claim_role="authenticated"))
    expect_error("[008] authenticated with a FORGED service_role claim is still enforced",
                 upd("open") + st + upd("closed_policy_violation"), "not allowed",
                 setup=as_role("authenticated", analyst, claim_role="service_role"))
    bad_json = ("set role authenticated;\n"
                f"select set_config('request.jwt.claim.sub', '{analyst}', false) is not null as _ \\gset\n"
                "select set_config('request.jwt.claims', '{not json', false) is not null as _ \\gset\n")
    expect_error("[008] malformed request.jwt.claims JSON: enforced, no crash or bypass",
                 upd("open") + st + upd("closed_benign"), "not allowed", setup=bad_json)

    # Defence in depth below RLS: open the alert to every authenticated user / a custom role INSIDE a
    # transaction that is rolled back, so the trigger itself (not RLS) must refuse. Nothing persists.
    def opened(role_setup, body, extra=""):
        return ("begin;\n"
                f"update alerts set status='closed_benign' where id='{alert}';\n"      # owner: maintenance path
                "create policy t008_sel on alerts for select to authenticated using (true);\n"
                "create policy t008_upd on alerts for update to authenticated using (true) with check (true);\n"
                + extra + role_setup + body + "\nrollback;\n")
    no_row_user = "aaaaaaaa-0000-0000-0000-00000000ffff"
    expect_error("[008] authenticated with NO claims at all is refused (no AURA role), even if RLS let it through",
                 opened("set role authenticated;\n", upd("under_review")), "no AURA application role")
    expect_error("[008] authenticated user without an access row is refused (NULL application role)",
                 opened(as_role("authenticated", no_row_user), upd("under_review")), "no AURA application role")
    expect_error("[008] NULL-safety: reopen by a NULL-role user is refused (the old IF NULL path let it through)",
                 opened(as_role("authenticated", no_row_user), upd("under_review") + st), "no AURA application role")
    expect_error("[008] auditor (unauthorised application role) is refused by the trigger itself",
                 opened(as_role("authenticated", auditor), upd("under_review")), "application role auditor")
    expect_error("[008] analyst cannot reopen even when RLS is opened (role rule is in the trigger)",
                 opened(as_role("authenticated", analyst), upd("under_review")), "not allowed")
    t008_role = ("create role t008_other;\n"
                 "grant usage on schema public to t008_other;\n"
                 "grant select, update (status) on alerts to t008_other;\n"
                 "create policy t008_other_sel on alerts for select to t008_other using (true);\n"
                 "create policy t008_other_upd on alerts for update to t008_other using (true) with check (true);\n")
    expect_error("[008] unexpected database role (custom role with grants and a policy) is refused",
                 opened("set role t008_other;\n", upd("under_review"), extra=t008_role),
                 "refused for database role t008_other")
    import hashlib
    body_008 = sql_008.split("as $$", 1)[1].split("\n$$;", 1)[0] + "\n"
    md5_008 = hashlib.md5(body_008.replace("\r", "").encode()).hexdigest()
    group["prosrc_md5"] = md5_008
    expect_ok("[008] stored function body md5(prosrc) equals the md5 computed from the file (live comparison key)",
              "select md5(replace(prosrc, chr(13), '')) from pg_proc where proname='aura_check_alert_transition';",
              expect_output=md5_008)
    # the read-only SQL handed to the user for the live check must run and report the expected properties
    vsql = (Path(__file__).resolve().parent / "sql" / "verify_008_readonly.sql").read_text(encoding="utf-8")
    vout = q(vsql)
    try:
        vj = json.loads(vout)
    except ValueError:
        vj = {}
    (Path(__file__).resolve().parent.parent / "reports" / "migration_008_expected_local.json").write_text(
        json.dumps(vj, indent=1), encoding="utf-8")
    fn = vj.get("function") or {}
    expect_ok("[008] verify_008_readonly.sql runs and reports SECURITY INVOKER, revoked EXECUTE, matching body md5",
              "select " + ("1" if (fn.get("security_invoker") is True and fn.get("execute_anon") is False
                                   and fn.get("execute_authenticated") is False
                                   and fn.get("execute_service_role") is False
                                   and fn.get("body_md5") == md5_008
                                   and (vj.get("trigger") or {}).get("enabled") == "O") else "0") + ";",
              expect_output=1)
    expect_ok("[008] table owner (SQL Editor maintenance) may set any status",
              f"begin; update alerts set status='dismissed' where id='{alert}'; {st} rollback;",
              expect_output="dismissed")
    expect_ok("[008] the temporary policies and role were rolled back",
              "select (select count(*) from pg_policies where policyname like 't008%') + "
              "(select count(*) from pg_roles where rolname = 't008_other');", expect_output=0)
    # the JSON-claims test above legitimately moved the alert under_review -> open before its refused step
    expect_ok("[008] alert left in its prior state (open) by the refused and rolled-back checks", st, setup=svc,
              expect_output="open")


def run_007_checks(expect_ok, expect_error, q, group, sql_007):
    """Corrective 007: adds am_post_assessment_phase to a 006 deployed without it (the live state)."""
    group["name"] = "007"
    expect_ok("[007] simulate the deployed 006 (constraint absent)",
              "alter table public.attack_mappings drop constraint if exists am_post_assessment_phase;")
    expect_ok("[007] constraint absent before 007",
              "select count(*) from pg_constraint where conname='am_post_assessment_phase';", expect_output=0)
    expect_ok("[007] apply 007_post_assessment_phase.sql", sql_007)
    expect_ok("[007] constraint present after 007",
              "select count(*) from pg_constraint where conname='am_post_assessment_phase' "
              "and conrelid='public.attack_mappings'::regclass;", expect_output=1)
    expect_ok("[007] re-apply 007 (idempotency)", sql_007)
    expect_ok("[007] still exactly one constraint",
              "select count(*) from pg_constraint where conname='am_post_assessment_phase';", expect_output=1)
    expect_ok("[007] constraint definition",
              "select pg_get_constraintdef(oid) like '%post_assessment_context%' from pg_constraint "
              "where conname='am_post_assessment_phase';", expect_output="t")


def run_006_checks(expect_ok, expect_error, q, group, svc, A, e1, e2, alert, analyst, outsider, auditor, sql_006):
    """Migration 006 (timelines, ATT&CK mappings, NIST recommendations) onto the populated 001-005 database."""
    group["name"] = "006"
    snaps = {
        "risk_assessments": ("select md5(string_agg(id::text||coalesce(daily_score::text,'-')||coalesce(risk_band,'-')"
                             "||assessment_status, ',' order by id)) from risk_assessments;"),
        "alerts": ("select md5(string_agg(id::text||status||coalesce(risk_score::text,'-'), ',' order by id)) "
                   "from alerts;"),
        "agent_results": "select md5(string_agg(id::text||status||finding, ',' order by id)) from agent_results;",
    }
    before = {k: q(v) for k, v in snaps.items()}
    expect_ok("[006] apply 006_timeline_frameworks.sql onto a database with existing data", sql_006)
    expect_ok("[006] re-apply 006 (idempotency)", sql_006)
    T17 = T9 + (",'risk_scoring_config','risk_assessments','agent_results','agent_narratives','llm_invocations',"
                "'investigation_timelines','attack_mappings','security_recommendations'")
    expect_ok("[006] RLS enabled on all 17 tables",
              f"select count(*) from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' "
              f"and c.relname in ({T17}) and c.relrowsecurity;", expect_output=17)
    expect_ok("[006] no unconditional policies after 006",
              "select count(*) from pg_policies where schemaname='public' and (qual='true' or with_check='true');",
              expect_output=0)
    ra1 = q(f"select id from risk_assessments where employee_id='{e1}' and activity_date='2010-06-02' "
            f"and scoring_version='risk_v1';")
    cols = ("employee_id, source_dataset, activity_date, risk_assessment_id, alert_id, mode, window_start, window_end, "
            "cutoff, normalization_version, index_version, builder_version, sequence_rules_version, url_category_version, "
            "timeline_key, items, patterns, n_items, disclaimer")
    counter = {"n": 0}

    def tl(emp=None, ds="cert_r4.2", d="2010-06-02", ra="ra", al="null", mode="detection_time", ws="2010-05-30",
           we="2010-06-02", cutoff=None, items='[{"kind":"usb_window","refs":["device:{A1}"]}]', n=1, bv="tb_v1",
           key=None, ret=False):
        counter["n"] += 1
        k = key or f"{counter['n']:064x}"
        ra_v = f"'{ra1}'" if ra == "ra" else ra
        co = cutoff or f"('{we}'::date + 1)::timestamp"
        sql = (f"insert into investigation_timelines({cols}) values ('{emp or e1}','{ds}','{d}',{ra_v},{al},'{mode}',"
               f"'{ws}','{we}',{co},'norm_v2','idx_v1','{bv}','rules_v1','url_v1','{k}','{items}'::jsonb,'[]'::jsonb,"
               f"{n},'decision support')")
        return sql + (" returning id;" if ret else ";")

    expect_ok("[006] detection-time timeline consistent with employee, dataset and assessment accepted", tl(), setup=svc)
    tid = q(f"select id from investigation_timelines where employee_id='{e1}' and mode='detection_time' limit 1;")
    expect_error("[006] duplicate timeline identity rejected (idempotency key)", tl(), "it_unique", setup=svc)
    expect_error("[006] timeline claiming another source dataset than the employee's rejected",
                 tl(ds="cert_r5.2", bv="tb_x1"), "it_employee_dataset", setup=svc)
    expect_error("[006] timeline linked to another employee's assessment rejected", tl(emp=e2, bv="tb_x2"),
                 "it_assessment_consistent", setup=svc)
    expect_error("[006] timeline linked to an assessment of another date rejected",
                 tl(d="2010-06-01", ws="2010-05-29", we="2010-06-01", bv="tb_x3"), "it_assessment_consistent", setup=svc)
    expect_error("[006] timeline linked to another employee's alert rejected",
                 tl(emp=e2, ra="null", al=f"'{alert}'", bv="tb_x4"), "it_alert_same_employee", setup=svc)
    expect_error("[006] detection-time timeline extending past the assessed day rejected",
                 tl(we="2010-06-03", bv="tb_x5"), "it_detection_time_no_future", setup=svc)
    expect_error("[006] window longer than 30 days rejected",
                 tl(mode="retrospective", ws="2010-05-01", we="2010-06-02", bv="tb_x6"), "it_window_span", setup=svc)
    expect_error("[006] window not containing the assessed day rejected",
                 tl(mode="retrospective", ws="2010-06-03", we="2010-06-05", bv="tb_x7"), "it_window_contains_day",
                 setup=svc)
    expect_error("[006] cutoff different from the end of the window rejected",
                 tl(cutoff="'2010-06-04 00:00'", bv="tb_x8"), "it_cutoff_is_window_end", setup=svc)
    expect_error("[006] raw URL in stored items rejected",
                 tl(items='[{"kind":"web_block","url":"http://example.org/x"}]', bv="tb_x9"),
                 "it_no_urls_or_addresses", setup=svc)
    expect_error("[006] email address in stored items rejected",
                 tl(items='[{"kind":"email","to":"someone@example.org"}]', bv="tb_x10"), "it_no_urls_or_addresses",
                 setup=svc)
    expect_error("[006] n_items not matching the stored items rejected", tl(n=2, bv="tb_x11"), "it_items_shape",
                 setup=svc)
    expect_ok("[006] retrospective timeline (+/-3 days) for the same day coexists",
              tl(mode="retrospective", we="2010-06-05"), setup=svc)
    expect_ok("[006] timeline for an alert of the same employee (no assessment link) accepted",
              tl(ra="null", al=f"'{alert}'", bv="tb_alert"), setup=svc)

    am_cols = ("timeline_id, employee_id, technique_id, technique_name, tactics, attack_version, framework_source_sha256, "
               "mapping_rule_id, mapping_rule_version, mapping_table_version, status, evidence_strength, "
               "supporting_patterns, reference_url, phase, disclaimer")
    sha = "0" * 64

    def am(emp=None, tech="T1052.001", status="candidate_mapping", strength="limited", pats="{P1}", rule="M-USB-01",
           url="https://attack.mitre.org/techniques/T1052/001", rv="1.0"):
        return (f"insert into attack_mappings({am_cols}) values ('{tid}','{emp or e1}','{tech}','Exfiltration over USB',"
                f"'{{exfiltration}}','20.1','{sha}','{rule}','{rv}','amt_v1','{status}','{strength}','{pats}','{url}',"
                f"'assessed_day','decision support');")

    expect_ok("[006] candidate ATT&CK mapping citing a pattern accepted", am(), setup=svc)
    expect_error("[006] duplicate mapping (timeline, technique, rule, versions) rejected", am(), "am_unique", setup=svc)
    expect_error("[006] no_mapping carrying an evidence strength rejected",
                 am(tech="T1074.001", status="no_mapping", strength="weak", pats="{}", rule="M-STAGE-01",
                    url="https://attack.mitre.org/techniques/T1074/001"), "am_strength_status", setup=svc)
    expect_error("[006] post-assessment mapping labelled as an assessed-day finding rejected",
                 am(rv="1.2").replace("phase, disclaimer)", "phase, disclaimer, post_assessment_context)")
                 .replace("'assessed_day','decision support');", "'assessed_day','decision support',true);"),
                 "am_post_assessment_phase", setup=svc)
    expect_ok("[006] post-assessment mapping with phase 'after' accepted",
              am(rv="1.3").replace("phase, disclaimer)", "phase, disclaimer, post_assessment_context)")
              .replace("'assessed_day','decision support');", "'after','decision support',true);"), setup=svc)
    expect_error("[006] candidate mapping without a supporting pattern rejected",
                 am(rv="1.1", pats="{}"), "am_mapping_needs_pattern", setup=svc)
    expect_error("[006] context_only mapping without a supporting pattern rejected",
                 am(tech="T1567.002", status="context_only", strength="weak", pats="{}", rule="M-CLOUD-01",
                    url="https://attack.mitre.org/techniques/T1567/002"), "am_mapping_needs_pattern", setup=svc)
    expect_error("[006] unknown pattern id rejected", am(rv="1.2", pats="{P9}"), "am_patterns_known", setup=svc)
    expect_error("[006] probability-like strength label rejected", am(rv="1.3", strength="0.87"), "check constraint",
                 setup=svc)
    expect_error("[006] non-ATT&CK reference URL rejected", am(rv="1.4", url="https://example.org/t1052"),
                 "check constraint", setup=svc)
    expect_error("[006] malformed technique id rejected", am(rv="1.5", tech="TA0010"), "check constraint", setup=svc)
    expect_error("[006] mapping attached to another employee's timeline rejected", am(emp=e2, rv="1.6"),
                 "am_timeline_same_employee", setup=svc)
    expect_ok("[006] no_mapping with strength none accepted",
              am(tech="T1074.001", status="no_mapping", strength="none", pats="{}", rule="M-STAGE-01",
                 url="https://attack.mitre.org/techniques/T1074/001"), setup=svc)

    sr_cols = ("timeline_id, employee_id, recommendation_id, rule_version, kb_version, framework, framework_version, "
               "control_id, official_text, trigger, explanation, organizational_action, source_url, disclaimer")

    def sr(emp=None, rid="REC-MEDIA-POLICY", fw="NIST SP 800-53 Rev. 5", cid="MP-7", action="Review media-use policy.",
           url="https://doi.org/10.6028/NIST.SP.800-53r5", trig='{"type":"evidence"}', rv="rules_v1"):
        return (f"insert into security_recommendations({sr_cols}) values ('{tid}','{emp or e1}','{rid}','{rv}','kb_v1',"
                f"'{fw}','Rev. 5','{cid}','Media Use','{trig}'::jsonb,'Copies observed.','{action}','{url}',"
                f"'organisational review only');")

    expect_ok("[006] NIST recommendation accepted", sr(), setup=svc)
    expect_ok("[006] CSF 2.0 outcome identifier accepted",
              sr(rid="REC-TRIAGE", fw="NIST CSF 2.0", cid="RS.MA-02", url="https://doi.org/10.6028/NIST.CSWP.29"),
              setup=svc)
    expect_error("[006] duplicate recommendation rejected", sr(), "sr_unique", setup=svc)
    expect_error("[006] recommendation proposing termination rejected",
                 sr(rv="r2", action="Terminate the employee."), "sr_no_employment_actions", setup=svc)
    expect_error("[006] recommendation proposing access revocation rejected",
                 sr(rv="r3", action="Revoke the account access automatically."), "sr_no_employment_actions", setup=svc)
    expect_error("[006] recommendation proposing surveillance rejected",
                 sr(rv="r4", action="Start covert surveillance."), "sr_no_employment_actions", setup=svc)
    expect_error("[006] malformed control id rejected", sr(rv="r5", cid="MP7"), "check constraint", setup=svc)
    expect_error("[006] non-NIST source URL rejected", sr(rv="r6", url="https://example.org/nist"), "check constraint",
                 setup=svc)
    expect_error("[006] unknown framework rejected", sr(rv="r7", fw="ISO 27001"), "check constraint", setup=svc)
    expect_error("[006] untyped trigger rejected", sr(rv="r8", trig='{"type":"score"}'), "sr_trigger_typed",
                 setup=svc)
    expect_error("[006] recommendation attached to another employee's timeline rejected", sr(emp=e2, rv="r9"),
                 "sr_timeline_same_employee", setup=svc)

    for tbl, col in (("investigation_timelines", "n_items"), ("attack_mappings", "status"),
                     ("security_recommendations", "control_id")):
        val = "0" if col == "n_items" else "'x'"
        expect_error(f"[006] service_role cannot UPDATE {tbl} (no privilege)", f"update {tbl} set {col}={val};",
                     "permission denied", setup=svc)
        expect_error(f"[006] {tbl} immutable even for the owner (trigger)", f"update {tbl} set {col}={val};",
                     "immutable")
        expect_error(f"[006] service_role cannot DELETE {tbl}", f"delete from {tbl};", "permission denied", setup=svc)
        expect_error(f"[006] {tbl} cannot be truncated even by the owner", f"truncate {tbl} cascade;", "immutable")
        expect_error(f"[006] anon denied SELECT on {tbl}", f"select count(*) from {tbl};", "permission denied",
                     setup="set role anon;")
    expect_ok("[006] inserts into the three tables are audited",
              "select count(distinct resource_type) from audit_logs where resource_type in "
              "('investigation_timelines','attack_mappings','security_recommendations');", expect_output=3)
    expect_ok("[006] analyst sees timelines of permitted datasets", "select count(*) > 0 from investigation_timelines;",
              setup=A(analyst), expect_output="t")
    expect_ok("[006] analyst sees mappings and recommendations of permitted datasets",
              "select (select count(*) from attack_mappings) > 0 and (select count(*) from security_recommendations) > 0;",
              setup=A(analyst), expect_output="t")
    expect_ok("[006] analyst of another dataset sees no timelines, mappings or recommendations",
              "select (select count(*) from investigation_timelines)+(select count(*) from attack_mappings)"
              "+(select count(*) from security_recommendations);", setup=A(outsider), expect_output=0)
    expect_ok("[006] auditor (no dataset access) sees no timelines", "select count(*) from investigation_timelines;",
              setup=A(auditor), expect_output=0)
    expect_error("[006] analyst cannot insert timelines", tl(bv="tb_analyst"), "permission denied", setup=A(analyst))
    for k, v in snaps.items():
        expect_ok(f"[006] existing {k} unchanged by 006 and timeline writes", v, expect_output=before[k])
    expect_ok("[006] every SECURITY DEFINER function still has a fixed search_path",
              "select count(*) from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' "
              "and p.prosecdef and not exists (select 1 from unnest(coalesce(p.proconfig,'{}')) c "
              "where c like 'search_path=%');", expect_output=0)
    expect_ok("[006] anon/PUBLIC cannot EXECUTE any AURA function (incl. 006)",
              "select count(*) from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' "
              "and p.proname like 'aura\\_%' and has_function_privilege('anon', p.oid, 'EXECUTE');", expect_output=0)
    expect_ok("[006] aura_storage_usage() covers the 17 tables", "select count(*) from aura_storage_usage();",
              setup=svc, expect_output=17)
    expect_ok("[006] aura_timeline_schema_report() available to service_role",
              "select aura_timeline_schema_report()->'tables'->>'investigation_timelines';", setup=svc,
              expect_output="true")
    expect_error("[006] authenticated denied aura_timeline_schema_report()", "select aura_timeline_schema_report();",
                 "permission denied", setup=A(analyst))
    expect_ok("[006] employee erasure cascades through timelines, mappings and recommendations",
              f"begin; delete from employees where id='{e1}'; "
              f"select (select count(*) from investigation_timelines where employee_id='{e1}')+"
              f"(select count(*) from attack_mappings where employee_id='{e1}')+"
              f"(select count(*) from security_recommendations where employee_id='{e1}'); rollback;",
              setup=svc, expect_output=0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", default=None)
    ap.add_argument("--port", type=int, default=55432)
    args = ap.parse_args()

    workdir = Path(args.workdir) if args.workdir else Path(tempfile.mkdtemp(prefix="aura_pg_validate_"))
    workdir.mkdir(parents=True, exist_ok=True)
    if (workdir / "pgdata").exists():
        shutil.rmtree(workdir / "pgdata")

    cluster = Cluster(workdir, args.port)
    results = []
    group = {"name": "existing"}

    def check(name, ok, detail=""):
        results.append({"test": name, "group": group["name"], "passed": bool(ok), "detail": detail[:500]})
        print(f"  [{'PASS' if ok else 'FAIL'}] ({group['name']}) {name}" + (f" -- {detail[:220]}" if not ok else ""))

    def expect_ok(name, sql, setup="", expect_output=None):
        ok, out = cluster.psql(sql, setup=setup)
        if expect_output is not None:
            check(name, ok and out.strip() == str(expect_output), f"output={out!r}")
        else:
            check(name, ok, out)
        return out

    def expect_error(name, sql, pattern, setup=""):
        ok, out = cluster.psql(sql, setup=setup)
        check(name, (not ok) and re.search(pattern, out, re.I) is not None, f"output={out!r}")

    def q(sql, setup=""):
        return cluster.psql(sql, setup=setup)[1].strip()

    pg_version = None
    info_009 = {}
    t0 = time.time()
    try:
        print(f"Throwaway cluster: {workdir} (port {args.port})")
        cluster.init_and_start()
        pg_version = q("select version();")
        print(" ", pg_version)

        # =============================== apply ===============================
        expect_ok("shim objects (Supabase roles/auth/default privileges/vector stand-in)", SHIM_SQL)
        mig = {p.name: p.read_text(encoding="utf-8") for p in sorted(MIGRATIONS.glob("*.sql"))}
        order = list(mig)
        check("migration files execute in order 001 -> 002 -> 003 (-> 004)",
              order[:3] == ["001_initial_schema.sql", "002_vector_memory.sql", "003_security_policies.sql"]
              and order[3:] in ([], ["004_risk_scoring.sql"], ["004_risk_scoring.sql", "005_agent_intelligence.sql"],
                                ["004_risk_scoring.sql", "005_agent_intelligence.sql", "006_timeline_frameworks.sql"],
                                ["004_risk_scoring.sql", "005_agent_intelligence.sql", "006_timeline_frameworks.sql",
                                 "007_post_assessment_phase.sql"],
                                ["004_risk_scoring.sql", "005_agent_intelligence.sql", "006_timeline_frameworks.sql",
                                 "007_post_assessment_phase.sql", "008_alert_workflow.sql"]),
              str(order))
        # 004 and 005 are applied later, onto a database that already holds data (as on the live project)
        mig_004 = mig.pop("004_risk_scoring.sql", None)
        mig_005 = mig.pop("005_agent_intelligence.sql", None)
        mig_006 = mig.pop("006_timeline_frameworks.sql", None)
        mig_007 = mig.pop("007_post_assessment_phase.sql", None)
        mig_008 = mig.pop("008_alert_workflow.sql", None)
        applied = {n: (shim_vector(s) if n != "001_initial_schema.sql" else s) for n, s in mig.items()}
        for n, s in applied.items():
            expect_ok(f"apply {n}", s)
        for n, s in applied.items():
            expect_ok(f"re-apply {n} (idempotency)", s)

        expect_ok("all 9 tables exist",
                  f"select count(*) from information_schema.tables where table_schema='public' and table_name in ({T9});",
                  expect_output=9)
        expect_ok("RLS enabled on all 9 tables",
                  f"select count(*) from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' "
                  f"and c.relname in ({T9}) and c.relrowsecurity;", expect_output=9)
        expect_ok("no policy uses an unconditional `true` qual",
                  "select count(*) from pg_policies where schemaname='public' and (qual='true' or with_check='true');",
                  expect_output=0)

        svc = as_role("service_role")
        e1, e2, e3 = ("11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222",
                      "33333333-3333-3333-3333-333333333333")
        expect_ok("service_role inserts employees", f"""
            insert into employees(id, source_dataset, source_user_id, role) values
              ('{e1}','cert_r4.2','AAA0001','Analyst'), ('{e2}','cert_r4.2','BBB0002','Engineer'),
              ('{e3}','cert_r5.2','AAA0001','Analyst');""", setup=svc)
        expect_error("duplicate (source_dataset, source_user_id) rejected",
                     "insert into employees(source_dataset, source_user_id) values ('cert_r4.2','AAA0001');",
                     "employees_source_identity_uq", setup=svc)
        expect_error("invalid source_dataset format rejected",
                     "insert into employees(source_dataset, source_user_id) values ('CERT R4.2!','X');",
                     "employees_source_dataset_fmt", setup=svc)

        cols = ("employee_id, activity_date, logon_count, logoff_count, after_hours_logon, weekend_logon, distinct_pcs, "
                "usb_connect, usb_disconnect, usb_connect_after_hours, http_visits, http_after_hours, http_job_sites, "
                "http_leak_sites, http_cloud_storage, day_of_week, is_weekend, data_completeness, completeness_status, "
                "activity_present, feature_extraction_version")

        def daf(emp, d, logon=1, ah=0, fx="fx1", dw=None, wk=None, extra="", status="complete"):
            dw = dow(d) if dw is None else dw
            wk = int(dw >= 5) if wk is None else wk
            return (f"insert into daily_activity_features({cols}) values ('{emp}','{d}',{logon},1,{ah},0,1,0,0,0,10,0,0,0,0,"
                    f"{dw},{wk},'{{\"logon\":true}}','{status}',true,'{fx}') {extra};")

        upsert = ("on conflict (employee_id, activity_date, feature_extraction_version) "
                  "do update set logon_count = excluded.logon_count")
        expect_ok("insert daily features", daf(e1, "2010-06-01") + daf(e1, "2010-06-02") + daf(e2, "2010-06-01"), setup=svc)
        expect_ok("idempotent upsert (ON CONFLICT DO UPDATE) keeps 1 row",
                  daf(e1, "2010-06-01", logon=3, extra=upsert)
                  + f"select count(*)||':'||max(logon_count) from daily_activity_features where employee_id='{e1}' "
                    f"and activity_date='2010-06-01' and feature_extraction_version='fx1';",
                  setup=svc, expect_output="1:3")
        expect_error("negative activity count rejected", daf(e1, "2010-06-03", logon=-1), "check constraint", setup=svc)
        expect_error("inconsistent is_weekend rejected", daf(e1, "2010-06-05", wk=0), "daf_weekend_consistent", setup=svc)
        expect_error("after_hours_logon > logon_count rejected", daf(e1, "2010-06-04", logon=1, ah=2),
                     "daf_after_hours_le_logons", setup=svc)
        expect_error("invalid completeness_status rejected", daf(e1, "2010-06-07", status="unknown"),
                     "completeness_status", setup=svc)

        group["name"] = "new"
        expect_error("day_of_week inconsistent with activity_date rejected", daf(e1, "2010-06-08", dw=4),
                     "daf_dow_matches_date", setup=svc)
        expect_ok("[1.3] a second feature_extraction_version for the same day coexists (no overwrite)",
                  daf(e1, "2010-06-01", logon=7, fx="fx2", extra=upsert)
                  + f"select string_agg(feature_extraction_version||'='||logon_count, ',' order by feature_extraction_version) "
                    f"from daily_activity_features where employee_id='{e1}' and activity_date='2010-06-01';",
                  setup=svc, expect_output="fx1=3,fx2=7")

        group["name"] = "existing"
        bb = ("insert into behavioral_baselines(employee_id, baseline_date, window_days, history_start, history_end, "
              "n_observations, min_required, status, feature_means, feature_extraction_version, baseline_version) values ")
        expect_error("baseline using current/future history rejected",
                     bb + f"('{e1}','2010-06-10',7,'2010-06-03','2010-06-10',5,4,'ok',null,'fx1','b1');",
                     "bb_no_future_history", setup=svc)
        expect_error("baseline window wider than window_days rejected",
                     bb + f"('{e1}','2010-06-10',7,'2010-05-01','2010-06-09',5,4,'ok',null,'fx1','b1');",
                     "bb_window_bounds", setup=svc)
        expect_error("insufficient-history baseline cannot carry statistics",
                     bb + f"('{e1}','2010-06-10',7,'2010-06-03','2010-06-09',2,4,'insufficient_history','{{\"x\":1}}','fx1','b1');",
                     "bb_stats_only_when_ok", setup=svc)
        expect_ok("valid baseline accepted",
                  bb + f"('{e1}','2010-06-10',7,'2010-06-03','2010-06-09',5,4,'ok','{{\"logon_count\":1.2}}','fx1','b1');",
                  setup=svc)
        group["name"] = "new"
        expect_error("baseline claiming more observations than window days rejected",
                     bb + f"('{e1}','2010-06-11',7,'2010-06-04','2010-06-10',9,4,'ok',null,'fx1','b1');",
                     "bb_obs_within_window", setup=svc)
        expect_ok("[1.3] baselines for two extraction versions coexist for the same day/window",
                  bb + f"('{e1}','2010-06-10',7,'2010-06-03','2010-06-09',5,4,'ok',null,'fx2','b1');"
                  + f"select count(*) from behavioral_baselines where employee_id='{e1}' and baseline_date='2010-06-10';",
                  setup=svc, expect_output=2)

        group["name"] = "existing"
        bm = ("insert into behavioral_memory(employee_id, activity_date, summary, embedding, feature_extraction_version, "
              "embedding_model_version, summary_template_version) values ")
        expect_ok("insert behavioral_memory rows", bm + f"""
              ('{e1}','2010-06-01','day one', {vec(3)}, 'fx1','m1','t1'),
              ('{e1}','2010-06-02','day two', {vec(5)}, 'fx1','m1','t1'),
              ('{e1}','2010-06-20','future day', {vec(3)}, 'fx1','m1','t1'),
              ('{e2}','2010-06-01','other employee', {vec(3)}, 'fx1','m1','t1'),
              ('{e3}','2010-06-01','other dataset', {vec(3)}, 'fx1','m1','t1');""", setup=svc)
        group["name"] = "new"
        expect_ok("[1.3] memories with another template / extraction version coexist for the same day", bm + f"""
              ('{e1}','2010-06-01','day one t2', {vec(3)}, 'fx1','m1','t2'),
              ('{e1}','2010-06-01','day one fx2', {vec(3)}, 'fx2','m1','t1');
              select count(*) from behavioral_memory where employee_id='{e1}' and activity_date='2010-06-01';""",
                  setup=svc, expect_output=3)

        def rpc(scope, emp=None, before="2010-06-10", ds="cert_r4.2", tpl="t1", fx="fx1", cutoff=None, k=10,
                select="string_agg(summary, '|' order by activity_date, summary)"):
            emp_sql = f"'{emp}'" if emp else "null"
            cut_sql = f"'{cutoff}'" if cutoff else "null"
            return (f"select {select} from match_behavioral_memory({vec(3)}, '{ds}', '{before}', 'm1', '{tpl}', '{fx}', "
                    f"'{scope}', {emp_sql}, {k}, {cut_sql});")

        group["name"] = "existing"
        expect_ok("RPC same_employee excludes future days, other employees and other datasets",
                  rpc("same_employee", e1), setup=svc, expect_output="day one|day two")
        expect_ok("RPC historical_patterns stays in source dataset and before date (service_role)",
                  rpc("historical_patterns", select="count(*)"), setup=svc, expect_output=3)
        expect_ok("RPC date boundary is strict (< before_date)",
                  rpc("same_employee", e1, before="2010-06-01", select="count(*)"), setup=svc, expect_output=0)
        group["name"] = "new"
        expect_ok("[1.3] RPC filters by summary template version",
                  rpc("same_employee", e1, tpl="t2"), setup=svc, expect_output="day one t2")
        expect_ok("[1.3] RPC filters by feature extraction version",
                  rpc("same_employee", e1, fx="fx2"), setup=svc, expect_output="day one fx2")
        expect_ok("[1.4] same_employee with an employee from another dataset returns nothing (alternative filter)",
                  rpc("same_employee", e3, select="count(*)"), setup=svc, expect_output=0)

        # ---------------- detections / alerts / feedback ----------------
        group["name"] = "existing"
        dr = ("insert into detection_results(id, employee_id, activity_date, daily_feature_id, xgboost_score, classification, "
              "threshold_value, feature_extraction_version, model_version, threshold_version) values ")
        expect_error("detection: score present but classification not_scored rejected",
                     dr + f"(gen_random_uuid(),'{e1}','2010-06-02',null,0.5,'not_scored',null,'fx1','m','t');",
                     "dr_score_iff_scored", setup=svc)
        expect_error("detection: score outside [0,1] rejected",
                     dr + f"(gen_random_uuid(),'{e1}','2010-06-02',null,1.5,'suspicious',0.9,'fx1','m','t');",
                     "check constraint", setup=svc)
        group["name"] = "new"
        expect_error("detection: threshold without score rejected",
                     dr + f"(gen_random_uuid(),'{e1}','2010-06-02',null,null,'not_scored',0.9,'fx1','m','t');",
                     "dr_threshold_iff_scored", setup=svc)
        e2_row = q(f"select id from daily_activity_features where employee_id='{e2}' and activity_date='2010-06-01';")
        e1_row = q(f"select id from daily_activity_features where employee_id='{e1}' and activity_date='2010-06-02' "
                   f"and feature_extraction_version='fx1';")
        expect_error("[1.2] detection referencing ANOTHER employee's daily record rejected",
                     dr + f"(gen_random_uuid(),'{e1}','2010-06-01',{e2_row},0.1,'normal',0.9,'fx1','m','t');",
                     "dr_daily_feature_same_employee_date", setup=svc)
        expect_error("[1.2] detection referencing the employee's record for a DIFFERENT date rejected",
                     dr + f"(gen_random_uuid(),'{e1}','2010-06-01',{e1_row},0.1,'normal',0.9,'fx1','m','t');",
                     "dr_daily_feature_same_employee_date", setup=svc)

        det = "44444444-4444-4444-4444-444444444444"
        alert = "55555555-5555-5555-5555-555555555555"
        expect_ok("[1.2] detection referencing its own employee/date record accepted",
                  dr + f"('{det}','{e1}','2010-06-02',{e1_row},0.97,'suspicious',0.9271,'fx1','m','t');", setup=svc)
        e2_det = "66666666-6666-6666-6666-666666666666"
        expect_ok("detection for second employee",
                  dr + f"('{e2_det}','{e2}','2010-06-01',{e2_row},0.2,'normal',0.9271,'fx1','m','t');", setup=svc)
        expect_error("[1.2] alert whose employee differs from its detection's employee rejected",
                     f"insert into alerts(employee_id, detection_id, created_at) values ('{e2}','{det}','2010-06-03 09:00+00');",
                     "alerts_detection_same_employee", setup=svc)
        expect_error("[1.1] alert created before its activity date rejected",
                     f"insert into alerts(employee_id, detection_id, created_at) values ('{e1}','{det}','2010-05-01 09:00+00');",
                     "precedes its activity date", setup=svc)
        expect_ok("replay alert created the morning after the activity day",
                  f"insert into alerts(id, employee_id, detection_id, created_at) values "
                  f"('{alert}','{e1}','{det}','2010-06-03 09:00+00');", setup=svc)
        expect_error("[1.1] feedback dated before its alert was created rejected",
                     f"insert into analyst_feedback(alert_id, analyst_id, review_outcome, reviewed_at) values "
                     f"('{alert}','svc','false_positive','2010-06-02 12:00+00');", "precedes alert creation", setup=svc)
        expect_ok("replay feedback: false_positive on 2010-06-05, revised to true_positive on 2010-06-20",
                  f"insert into analyst_feedback(alert_id, analyst_id, review_outcome, reviewed_at) values "
                  f"('{alert}','svc','false_positive','2010-06-05 10:00+00'), "
                  f"('{alert}','svc','true_positive','2010-06-20 10:00+00');", setup=svc)
        group["name"] = "existing"
        expect_error("second alert for the same detection rejected",
                     f"insert into alerts(employee_id, detection_id) values ('{e1}','{det}');", "alerts_one_per_detection",
                     setup=svc)
        expect_error("alert risk_score outside 0-100 rejected",
                     f"update alerts set risk_score = 150 where id='{alert}';", "check constraint", setup=svc)

        group["name"] = "new"
        sel_ro = "coalesce(string_agg(summary||':'||review_outcome, '|'), 'none')"
        expect_ok("[1.1] evaluating 2010-06-05: feedback reviewed later that day is NOT visible",
                  rpc("reviewed_incidents", before="2010-06-05", select=sel_ro), setup=svc, expect_output="none")
        expect_ok("[1.1] evaluating 2010-06-06: only the 06-05 outcome (false_positive) is visible",
                  rpc("reviewed_incidents", before="2010-06-06", select=sel_ro), setup=svc,
                  expect_output="day two:false_positive")
        expect_ok("[1.1] a caller-supplied FUTURE cutoff is clamped to the evaluated day",
                  rpc("reviewed_incidents", before="2010-06-06", cutoff="2030-01-01 00:00+00", select=sel_ro), setup=svc,
                  expect_output="day two:false_positive")
        expect_ok("[1.1] evaluating 2010-06-30: the later revised outcome (true_positive) is used",
                  rpc("reviewed_incidents", before="2010-06-30", select=sel_ro), setup=svc,
                  expect_output="day two:true_positive")
        expect_ok("[1.1] an earlier caller-supplied cutoff is respected",
                  rpc("reviewed_incidents", before="2010-06-30", cutoff="2010-06-04 00:00+00", select=sel_ro), setup=svc,
                  expect_output="none")
        expect_ok("[1.1] same_employee scope shows only outcomes available before the cutoff",
                  rpc("same_employee", e1, before="2010-06-06",
                      select="string_agg(summary||':'||coalesce(review_outcome,'-'), '|' order by activity_date)"),
                  setup=svc, expect_output="day one:-|day two:false_positive")

        # ---------------- audit ----------------
        expect_ok("[1.5] triggers wrote audit rows for employees, daily features, baselines, memory, detections, alerts, feedback",
                  "select string_agg(distinct resource_type, ',' order by resource_type) from audit_logs;",
                  expect_output="alerts,analyst_feedback,behavioral_baselines,behavioral_memory,daily_activity_features,"
                                "detection_results,employees")
        expect_ok("[1.5] backend actor header is recorded for service_role",
                  "insert into employees(source_dataset, source_user_id) values ('cert_r4.2','HDR0001');"
                  "select actor from audit_logs where resource_type='employees' order by id desc limit 1;",
                  setup=as_role("service_role", actor_header="analyst:alice"), expect_output="service_role:analyst:alice")
        n_before = q("select count(*) from audit_logs;")
        ok_dup, _ = cluster.psql("insert into employees(source_dataset, source_user_id) values ('cert_r4.2','AAA0001');",
                                 setup=svc)
        ok_rb, _ = cluster.psql("begin; insert into employees(source_dataset, source_user_id) values ('cert_r4.2','RBK0001'); "
                                "rollback;", setup=svc)
        n_after = q("select count(*) from audit_logs;")
        check("[1.5] audit entries are transactional (failed or rolled-back operations leave none)",
              (not ok_dup) and ok_rb and n_before == n_after, f"before={n_before} after={n_after}")
        expect_error("[1.5] service_role cannot UPDATE audit_logs (no privilege)", "update audit_logs set actor='x';",
                     "permission denied", setup=svc)
        expect_error("[1.5] service_role cannot DELETE audit_logs (no privilege)", "delete from audit_logs;",
                     "permission denied", setup=svc)
        expect_error("[1.5] service_role cannot TRUNCATE audit_logs (no privilege)", "truncate audit_logs;",
                     "permission denied", setup=svc)
        expect_error("[1.5] even the table owner's UPDATE is blocked by the append-only trigger",
                     "update audit_logs set actor='x';", "append-only")
        expect_error("[1.5] even the table owner's DELETE is blocked by the append-only trigger",
                     "delete from audit_logs;", "append-only")
        expect_error("[1.5] even the table owner's TRUNCATE is blocked by trigger", "truncate audit_logs;", "append-only")

        # ---------------- least privilege ----------------
        tables = [t.strip("'") for t in T9.split(",")]
        values = ",".join(f"('{t}')" for t in tables)
        expect_ok("[1.6] service_role has no TRUNCATE on any AURA table",
                  f"select count(*) from (values {values}) v(t) "
                  f"where has_table_privilege('service_role', 'public.'||v.t, 'TRUNCATE');", expect_output=0)
        expect_ok("[1.6] service_role cannot DELETE daily features, detections, baselines, memory, alerts, feedback or audit",
                  "select count(*) from (values ('daily_activity_features'),('detection_results'),('behavioral_baselines'),"
                  "('behavioral_memory'),('alerts'),('analyst_feedback'),('audit_logs')) v(t) "
                  "where has_table_privilege('service_role', 'public.'||v.t, 'DELETE');", expect_output=0)
        expect_ok("[1.6] anon has no privilege of any kind on any AURA table",
                  f"select count(*) from information_schema.role_table_grants where grantee='anon' and table_schema='public' "
                  f"and table_name in ({T9});", expect_output=0)
        expect_ok("[1.6] anon/PUBLIC cannot EXECUTE any AURA function",
                  "select count(*) from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' "
                  "and (p.proname like 'aura\\_%' or p.proname='match_behavioral_memory') "
                  "and has_function_privilege('anon', p.oid, 'EXECUTE');", expect_output=0)
        expect_ok("[1.6] every SECURITY DEFINER function in public has a fixed search_path",
                  "select count(*) from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' "
                  "and p.prosecdef and not exists (select 1 from unnest(coalesce(p.proconfig,'{}')) c "
                  "where c like 'search_path=%');", expect_output=0)
        expect_ok("[1.6] authenticated cannot EXECUTE service-only functions",
                  "select count(*) from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' "
                  "and p.proname in ('aura_storage_usage','aura_schema_report','aura_is_service','aura_audit_actor',"
                  "'aura_can_view_cross_employee') and has_function_privilege('authenticated', p.oid, 'EXECUTE');",
                  expect_output=0)
        expect_ok("[2.3] aura_schema_report() (service_role) lists 9 tables, all with RLS",
                  "select count(*) from jsonb_each(aura_schema_report()->'tables') where value = 'true'::jsonb;",
                  setup=svc, expect_output=9)

        # ---------------- RLS / authorisation ----------------
        analyst, senior, outsider, auditor, senior_other = (
            "aaaaaaaa-0000-0000-0000-000000000001", "aaaaaaaa-0000-0000-0000-000000000002",
            "aaaaaaaa-0000-0000-0000-000000000003", "aaaaaaaa-0000-0000-0000-000000000004",
            "aaaaaaaa-0000-0000-0000-000000000005")
        expect_error("[1.4] cross-employee flag on a plain analyst is rejected",
                     f"insert into aura_user_access values ('{analyst}','analyst','{{cert_r4.2}}',true);",
                     "aua_cross_requires_senior", setup=svc)
        group["name"] = "existing"
        expect_ok("grant access rows", f"""
            insert into aura_user_access(user_id, app_role, allowed_source_datasets, can_view_reviewed_incidents) values
              ('{analyst}','analyst','{{cert_r4.2}}',false), ('{senior}','senior_analyst','{{cert_r4.2}}',true),
              ('{outsider}','analyst','{{cert_r6.2}}',false), ('{auditor}','auditor','{{cert_r4.2}}',false),
              ('{senior_other}','senior_analyst','{{cert_r5.2}}',true);""", setup=svc)
        group["name"] = "new"
        expect_ok("[1.5] access-permission changes are audited (5 grants + 2 changes)",
                  f"update aura_user_access set allowed_source_datasets='{{cert_r4.2,cert_r5.2}}' where user_id='{outsider}';"
                  f"update aura_user_access set allowed_source_datasets='{{cert_r6.2}}' where user_id='{outsider}';"
                  "select count(*) from audit_logs where resource_type='aura_user_access';", setup=svc, expect_output=7)

        group["name"] = "existing"
        for tbl in ("employees", "daily_activity_features", "behavioral_memory", "detection_results", "alerts",
                    "audit_logs", "aura_user_access"):
            expect_error(f"anon denied SELECT on {tbl}", f"select count(*) from {tbl};", "permission denied",
                         setup=as_role("anon"))
        expect_error("anon denied INSERT on employees",
                     "insert into employees(source_dataset, source_user_id) values ('cert_r4.2','ZZZ');", "permission denied",
                     setup=as_role("anon"))
        expect_error("anon denied EXECUTE match_behavioral_memory", rpc("same_employee", e1, select="count(*)"),
                     "permission denied", setup=as_role("anon"))

        def A(uid):
            return as_role("authenticated", uid)

        expect_ok("authenticated user WITHOUT access row sees 0 employees", "select count(*) from employees;",
                  setup=A("aaaaaaaa-0000-0000-0000-00000000ffff"), expect_output=0)
        expect_ok("analyst with cert_r4.2 access sees only cert_r4.2 employees", "select count(*) from employees;",
                  setup=A(analyst), expect_output=3)
        expect_ok("analyst scoped to another dataset sees 0 cert_r4.2 daily features",
                  "select count(*) from daily_activity_features;", setup=A(outsider), expect_output=0)
        expect_error("authenticated cannot INSERT employees",
                     "insert into employees(source_dataset, source_user_id) values ('cert_r4.2','ZZZ');", "permission denied",
                     setup=A(analyst))
        expect_error("authenticated cannot UPDATE daily features", "update daily_activity_features set logon_count = 99;",
                     "permission denied", setup=A(analyst))
        expect_ok("analyst cannot read audit_logs (0 rows via RLS)", "select count(*) from audit_logs;",
                  setup=A(analyst), expect_output=0)
        expect_error("analyst cannot insert feedback under another analyst's id",
                     f"insert into analyst_feedback(alert_id, analyst_id, review_outcome) values "
                     f"('{alert}','someone-else','true_positive');", "row-level security", setup=A(analyst))
        expect_ok("analyst can insert feedback under own id",
                  f"insert into analyst_feedback(alert_id, analyst_id, review_outcome) values "
                  f"('{alert}','{analyst}','needs_more_information');", setup=A(analyst))
        expect_ok("analyst can update alert status",
                  f"update alerts set status='under_review' where id='{alert}'; select status from alerts where id='{alert}';",
                  setup=A(analyst), expect_output="under_review")
        expect_error("analyst cannot set alert risk_score (column not granted)", "update alerts set risk_score = 10;",
                     "permission denied", setup=A(analyst))
        group["name"] = "new"
        expect_error("[1.1] analyst cannot backdate feedback (reviewed_at not granted)",
                     f"insert into analyst_feedback(alert_id, analyst_id, review_outcome, reviewed_at) values "
                     f"('{alert}','{analyst}','true_positive','2010-06-04 00:00+00');", "permission denied", setup=A(analyst))
        expect_ok("[1.5] alert status change by an analyst is audited with the analyst's identity",
                  "select actor||'|'||(details->>'new_status') from audit_logs where resource_type='alerts' "
                  "and action='update' order by id desc limit 1;", expect_output=f"authenticated:{analyst}|under_review")
        expect_error("[1.4] analyst cannot SELECT behavioral_memory directly (RPC only)",
                     "select count(*) from behavioral_memory;", "permission denied", setup=A(analyst))
        expect_error("[1.4] senior analyst cannot SELECT behavioral_memory directly either",
                     "select summary from behavioral_memory;", "permission denied", setup=A(senior))
        expect_ok("[1.4] analyst same_employee retrieval through the RPC works",
                  rpc("same_employee", e1, select="count(*)"), setup=A(analyst), expect_output=2)
        expect_error("[1.4] analyst cross-employee retrieval (historical_patterns) is refused",
                     rpc("historical_patterns", select="count(*)"), "not permitted", setup=A(analyst))
        expect_error("[1.4] analyst reviewed_incidents retrieval is refused",
                     rpc("reviewed_incidents", select="count(*)"), "not permitted", setup=A(analyst))
        expect_error("[1.4] analyst using an unauthorised source dataset id is refused",
                     rpc("same_employee", e3, ds="cert_r5.2", select="count(*)"), "not authorised for source dataset",
                     setup=A(analyst))
        expect_ok("[1.4] senior analyst WITH grant gets historical_patterns",
                  rpc("historical_patterns", select="count(*)"), setup=A(senior), expect_output=3)
        expect_error("[1.4] senior analyst granted cert_r5.2 only cannot query cert_r4.2",
                     rpc("historical_patterns", select="count(*)"), "not authorised for source dataset",
                     setup=A(senior_other))
        expect_ok("[1.4] auditor can read audit logs", "select count(*) > 0 from audit_logs;", setup=A(auditor),
                  expect_output="t")
        expect_ok("[1.4] auditor cannot read employee data", "select count(*) from employees;", setup=A(auditor),
                  expect_output=0)
        expect_error("[1.4] auditor cannot use semantic retrieval", rpc("same_employee", e1, select="count(*)"),
                     "not authorised for source dataset", setup=A(auditor))
        expect_error("[1.5] authenticated cannot INSERT audit rows directly",
                     "insert into audit_logs(actor, action, resource_type) values ('forged','x','y');", "permission denied",
                     setup=A(auditor))
        group["name"] = "existing"
        expect_error("authenticated denied aura_storage_usage()", "select * from aura_storage_usage();", "permission denied",
                     setup=A(analyst))
        expect_ok("service_role can call aura_storage_usage()", "select count(*) > 0 from aura_storage_usage();",
                  setup=svc, expect_output="t")
        expect_error("authenticated denied direct SELECT on aura_user_access", "select count(*) from aura_user_access;",
                     "permission denied", setup=A(analyst))
        if mig_004 is not None:
            run_004_checks(expect_ok, expect_error, q, group, svc, A, as_role, e1, e2, det, e2_det, alert,
                           analyst, outsider, mig_004)
            if mig_005 is not None:
                run_005_checks(expect_ok, expect_error, q, group, svc, A, as_role, e1, e2, analyst, outsider,
                               auditor, mig_005)
                if mig_006 is not None:
                    run_006_checks(expect_ok, expect_error, q, group, svc, A, e1, e2, alert, analyst, outsider,
                                   auditor, mig_006)
                    if mig_007 is not None:
                        run_007_checks(expect_ok, expect_error, q, group, mig_007)
                        if mig_008 is not None:
                            run_008_checks(expect_ok, expect_error, q, group, svc, A, alert, analyst, senior,
                                           outsider, auditor, mig_008)
                            if (ROOT / "backend/database/migrations/proposed/009_human_centered_feedback.sql").exists():
                                from validate_009 import run_009_checks, run_clean_database
                                info_009.update(run_009_checks(dict(
                                    expect_ok=expect_ok, expect_error=expect_error, q=q, group=group, check=check,
                                    cluster=cluster, svc=svc, A=A, as_role=as_role, vec=vec, e1=e1, e2=e2, det=det,
                                    e2_det=e2_det, alert=alert, analyst=analyst, senior=senior, outsider=outsider,
                                    auditor=auditor, senior_other=senior_other)))
                                group["name"] = "009-clean"
                                run_clean_database(cluster, check, SHIM_SQL, shim_vector, MIGRATIONS)
    finally:
        cluster.stop()
    elapsed = time.time() - t0

    n_pass = sum(r["passed"] for r in results)
    by_group = {}
    for r in results:
        g = by_group.setdefault(r["group"], {"passed": 0, "failed": 0})
        g["passed" if r["passed"] else "failed"] += 1
    summary = {
        "environment": "throwaway local PostgreSQL cluster (initdb), removed after run",
        "postgres_version": pg_version,
        "port": args.port,
        "shimmed": ["Supabase roles anon/authenticated/service_role", "auth.uid()/auth.role()",
                    "Supabase default privileges for API roles (tables, sequences, functions)",
                    "pgvector type -> real[] with a SQL cosine operator; extension + HNSW index lines skipped"],
        "not_validated_locally": ["create extension vector", "HNSW index on extensions.vector",
                                  "pgvector <=> operator and vector(384) type", "notify pgrst (no-op locally)",
                                  "PostgREST request handling / real JWT claims"],
        "pgvector_validated": False,
        "migration_009": {**info_009, "file": "backend/database/migrations/proposed/009_human_centered_feedback.sql",
                          "executed_byte_identical": True,
                          "harness_transformations_of_009": "none (009 names no pgvector type)",
                          "harness_transformations_of_001_008": "002/003 only: extensions.vector(384) -> real[], "
                                                                 "create extension vector and HNSW index skipped"},
        "n_tests": len(results), "n_passed": n_pass, "n_failed": len(results) - n_pass,
        "by_group": by_group, "elapsed_sec": round(elapsed, 1), "results": results,
    }
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / "migration_validation_local.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\n{n_pass}/{len(results)} passed in {elapsed:.1f}s ({by_group}) -> reports/migration_validation_local.json")
    if not args.workdir:
        shutil.rmtree(workdir, ignore_errors=True)
    return 0 if n_pass == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
