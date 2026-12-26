-- =====================================================================
-- AURA 005: agent intelligence (Phase 7a)
--
-- Requires 001-004 (deployed). Does not modify them; adds:
--   * agent_results      one immutable row per (risk assessment x agent x
--                        agent version x schema version); the four agents'
--                        deterministic findings and the deterministic
--                        consensus view (result_kind = 'consensus')
--   * agent_narratives   optional, validated LLM narratives, stored apart
--                        from the findings so an offline (template) run
--                        never blocks a later authorised narrative
--   * llm_invocations    append-only invocation metadata (no prompt or
--                        response text)
--   * a composite unique key on risk_assessments used to pin agent results
--     to the exact employee, day and versions of an assessment
--
-- Agent results are decision support. signal_strength is descriptive only;
-- nothing here changes risk_assessments or alerts (SRS BR-02, BR-03, FR-20).
-- Safe to re-run.
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. risk_assessments: key that agent results reference
-- ---------------------------------------------------------------------
do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'ra_id_full_uq') then
    alter table public.risk_assessments
      add constraint ra_id_full_uq
      unique (id, employee_id, activity_date, feature_extraction_version, model_version, scoring_version);
  end if;
end $$;

-- ---------------------------------------------------------------------
-- 2. agent_results (immutable)
-- ---------------------------------------------------------------------
create table if not exists public.agent_results (
  id                          uuid primary key default gen_random_uuid(),
  risk_assessment_id          uuid not null,
  employee_id                 uuid not null references public.employees(id) on delete cascade,
  activity_date               date not null,
  feature_extraction_version  text not null,
  model_version               text not null,
  scoring_version             text not null,
  result_kind                 text not null check (result_kind in ('agent', 'consensus')),
  agent_name                  text not null
    check (agent_name in ('behavior', 'device', 'communication', 'file_access', 'consensus')),
  agent_version               text not null check (agent_version ~ '^[a-z0-9][a-z0-9_.-]{1,63}$'),
  schema_version              text not null check (schema_version ~ '^[a-z0-9][a-z0-9_.-]{1,63}$'),
  status                      text not null check (status in ('ok', 'not_available', 'insufficient_history', 'failed')),
  signal_strength             numeric(5, 4) check (signal_strength is null or signal_strength between 0 and 1),
  finding                     text not null check (char_length(finding) between 1 and 4000),
  evidence                    jsonb not null default '{}'::jsonb,   -- typed facts + local event references
  historical_context          jsonb not null default '{}'::jsonb,
  data_quality_warnings       jsonb not null default '[]'::jsonb,
  missing_information         jsonb not null default '[]'::jsonb,
  details                     jsonb not null default '{}'::jsonb,   -- consensus body / agent extras
  disclaimer                  text not null check (char_length(disclaimer) > 0),
  latency_ms                  numeric(10, 2) check (latency_ms is null or latency_ms >= 0),
  created_at                  timestamptz not null default now(),
  constraint ar_kind_matches_name
    check ((result_kind = 'consensus') = (agent_name = 'consensus')),
  -- unavailable / failed / cold-start never carries a strength (never a zero-risk finding)
  constraint ar_signal_only_when_ok
    check (status = 'ok' or signal_strength is null),
  constraint ar_consensus_has_no_signal
    check (result_kind <> 'consensus' or signal_strength is null),
  -- employee, day and every version must match the linked assessment
  constraint ar_assessment_consistent
    foreign key (risk_assessment_id, employee_id, activity_date, feature_extraction_version, model_version,
                 scoring_version)
    references public.risk_assessments (id, employee_id, activity_date, feature_extraction_version, model_version,
                                        scoring_version)
    on delete cascade,
  -- version-aware idempotency
  constraint ar_unique unique (risk_assessment_id, agent_name, agent_version, schema_version),
  constraint ar_id_employee_uq unique (id, employee_id)
);

create index if not exists idx_ar_employee_date on public.agent_results (employee_id, activity_date desc);

-- ---------------------------------------------------------------------
-- 3. agent_narratives (validated LLM text only; immutable)
-- ---------------------------------------------------------------------
create table if not exists public.agent_narratives (
  id                 uuid primary key default gen_random_uuid(),
  agent_result_id    uuid not null,
  employee_id        uuid not null references public.employees(id) on delete cascade,
  task               text not null check (task in ('agent_narrative', 'case_summary')),
  provider           text not null check (provider in ('groq', 'gemini')),
  model              text not null check (char_length(model) between 1 and 128),
  prompt_version     text not null,
  schema_version     text not null,
  sanitizer_version  text not null,
  policy_scope       text not null,
  payload_sha256     text not null check (payload_sha256 ~ '^[0-9a-f]{64}$'),
  narrative          jsonb not null,
  grounding          jsonb not null,
  created_at         timestamptz not null default now(),
  -- only narratives that passed grounding are ever stored
  constraint an_grounding_passed check ((grounding ->> 'passed') = 'true'),
  constraint an_result_same_employee
    foreign key (agent_result_id, employee_id) references public.agent_results (id, employee_id) on delete cascade,
  constraint an_unique unique (agent_result_id, task, provider, model, prompt_version, schema_version)
);

-- ---------------------------------------------------------------------
-- 4. llm_invocations (append-only metadata; never prompt/response text)
-- ---------------------------------------------------------------------
create table if not exists public.llm_invocations (
  id                 bigint generated always as identity primary key,
  invoked_at         timestamptz not null default now(),
  actor              text not null,                     -- set by trigger from the session
  task               text not null check (task in ('agent_narrative', 'case_summary')),
  provider           text not null check (provider in ('groq', 'gemini', 'template', 'fake')),
  model              text,
  prompt_version     text not null,
  schema_version     text not null,
  sanitizer_version  text not null,
  policy_scope       text not null,
  payload_sha256     text check (payload_sha256 is null or payload_sha256 ~ '^[0-9a-f]{64}$'),
  attempt            smallint not null default 0 check (attempt >= 0),
  status             text not null check (status in (
                       'ok', 'cache_hit', 'policy_blocked', 'sanitizer_blocked', 'budget_exhausted',
                       'rate_limited_local', 'circuit_open', 'deadline_exceeded', 'timeout', 'rate_limited',
                       'transient_error', 'auth_error', 'invalid_request', 'schema_invalid', 'ungrounded',
                       'fallback_template', 'no_provider')),
  error_class        text check (error_class is null or char_length(error_class) <= 64),
  latency_ms         numeric(10, 2) check (latency_ms is null or latency_ms >= 0),
  input_tokens       integer check (input_tokens is null or input_tokens >= 0),
  output_tokens      integer check (output_tokens is null or output_tokens >= 0),
  agent_result_id    uuid                               -- reference only (no FK: rows are append-only)
);

create index if not exists idx_llm_inv_time on public.llm_invocations (invoked_at desc);

-- ---------------------------------------------------------------------
-- 5. Immutability / append-only triggers
-- ---------------------------------------------------------------------
create or replace function public.aura_block_agent_mutation()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  raise exception '% rows are immutable (% not permitted); store a new agent/schema/prompt version instead',
    tg_table_name, tg_op using errcode = '42501';
end;
$$;

drop trigger if exists trg_ar_immutable on public.agent_results;
create trigger trg_ar_immutable before update on public.agent_results
  for each row execute function public.aura_block_agent_mutation();
drop trigger if exists trg_an_immutable on public.agent_narratives;
create trigger trg_an_immutable before update on public.agent_narratives
  for each row execute function public.aura_block_agent_mutation();

drop trigger if exists trg_llm_inv_append_only on public.llm_invocations;
create trigger trg_llm_inv_append_only before update or delete on public.llm_invocations
  for each row execute function public.aura_block_agent_mutation();
drop trigger if exists trg_llm_inv_no_truncate on public.llm_invocations;
create trigger trg_llm_inv_no_truncate before truncate on public.llm_invocations
  for each statement execute function public.aura_block_agent_mutation();
drop trigger if exists trg_ar_no_truncate on public.agent_results;
create trigger trg_ar_no_truncate before truncate on public.agent_results
  for each statement execute function public.aura_block_agent_mutation();
drop trigger if exists trg_an_no_truncate on public.agent_narratives;
create trigger trg_an_no_truncate before truncate on public.agent_narratives
  for each statement execute function public.aura_block_agent_mutation();

-- actor always comes from the session, never from the client
create or replace function public.aura_set_invocation_actor()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  new.actor := public.aura_audit_actor();
  new.invoked_at := now();
  return new;
end;
$$;

drop trigger if exists trg_llm_inv_actor on public.llm_invocations;
create trigger trg_llm_inv_actor before insert on public.llm_invocations
  for each row execute function public.aura_set_invocation_actor();

-- audit inserts of findings and narratives (statement level, as in 001)
drop trigger if exists trg_audit_ar_ins on public.agent_results;
create trigger trg_audit_ar_ins after insert on public.agent_results
  referencing new table as new_rows
  for each statement execute function public.aura_audit_statement();
drop trigger if exists trg_audit_an_ins on public.agent_narratives;
create trigger trg_audit_an_ins after insert on public.agent_narratives
  referencing new table as new_rows
  for each statement execute function public.aura_audit_statement();

-- ---------------------------------------------------------------------
-- 6. RLS, grants, policies (same pattern as 003/004)
-- ---------------------------------------------------------------------
alter table public.agent_results    enable row level security;
alter table public.agent_narratives enable row level security;
alter table public.llm_invocations  enable row level security;

revoke all on public.agent_results, public.agent_narratives, public.llm_invocations
  from public, anon, authenticated, service_role;

grant select on public.agent_results, public.agent_narratives, public.llm_invocations to authenticated;
-- backend: insert + read only; no UPDATE, DELETE or TRUNCATE
grant select, insert on public.agent_results, public.agent_narratives to service_role;
grant select on public.llm_invocations to service_role;
-- column-level: actor / invoked_at / id are never client-supplied
grant insert (task, provider, model, prompt_version, schema_version, sanitizer_version, policy_scope, payload_sha256,
              attempt, status, error_class, latency_ms, input_tokens, output_tokens, agent_result_id)
  on public.llm_invocations to service_role;

revoke execute on function public.aura_block_agent_mutation(), public.aura_set_invocation_actor()
  from public, anon, authenticated, service_role;

drop policy if exists ar_select on public.agent_results;
create policy ar_select on public.agent_results
  for select to authenticated
  using (public.aura_can_access_employee(employee_id));

drop policy if exists an_select on public.agent_narratives;
create policy an_select on public.agent_narratives
  for select to authenticated
  using (public.aura_can_access_employee(employee_id));

-- invocation metadata: auditors and admins only
drop policy if exists llm_inv_select on public.llm_invocations;
create policy llm_inv_select on public.llm_invocations
  for select to authenticated
  using (public.aura_current_role() in ('auditor', 'admin'));

-- ---------------------------------------------------------------------
-- 7. Service-only reports
-- ---------------------------------------------------------------------
create or replace function public.aura_agent_schema_report()
returns jsonb
language sql stable security definer
set search_path = public, pg_catalog, pg_temp
as $$
  select jsonb_build_object(
    'tables', (select jsonb_object_agg(c.relname, c.relrowsecurity) from pg_class c
               join pg_namespace n on n.oid = c.relnamespace
               where n.nspname = 'public' and c.relname in ('agent_results', 'agent_narratives', 'llm_invocations')),
    'constraints', (select jsonb_agg(con.conname order by con.conname) from pg_constraint con
                    where con.conrelid in ('public.agent_results'::regclass, 'public.agent_narratives'::regclass,
                                           'public.llm_invocations'::regclass)
                       or con.conname = 'ra_id_full_uq'),
    'policies', (select jsonb_agg(pol.tablename || '.' || pol.policyname order by pol.policyname)
                 from pg_policies pol where pol.tablename in ('agent_results', 'agent_narratives', 'llm_invocations')),
    'anon_grants', (select count(*) from information_schema.role_table_grants g
                    where g.grantee = 'anon'
                      and g.table_name in ('agent_results', 'agent_narratives', 'llm_invocations')),
    'service_role_privileges', (select jsonb_agg(distinct g.table_name || ':' || g.privilege_type)
                                from information_schema.role_table_grants g
                                where g.grantee = 'service_role'
                                  and g.table_name in ('agent_results', 'agent_narratives', 'llm_invocations')),
    'triggers', (select jsonb_agg(tg.tgname order by tg.tgname) from pg_trigger tg
                 where tg.tgrelid in ('public.agent_results'::regclass, 'public.agent_narratives'::regclass,
                                      'public.llm_invocations'::regclass) and not tg.tgisinternal));
$$;
revoke execute on function public.aura_agent_schema_report() from public, anon, authenticated;
grant execute on function public.aura_agent_schema_report() to service_role;

create or replace function public.aura_storage_usage()
returns table (table_name text, row_estimate bigint, total_bytes bigint)   -- same signature as 003/004
language sql stable security definer
set search_path = public, pg_catalog, pg_temp
as $$
  select c.relname::text, c.reltuples::bigint, pg_total_relation_size(c.oid)
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'public' and c.relkind = 'r'
    and c.relname in ('employees', 'daily_activity_features', 'behavioral_baselines', 'behavioral_memory',
                      'detection_results', 'alerts', 'analyst_feedback', 'audit_logs', 'aura_user_access',
                      'risk_scoring_config', 'risk_assessments', 'agent_results', 'agent_narratives',
                      'llm_invocations')
  order by 3 desc;
$$;
revoke execute on function public.aura_storage_usage() from public, anon, authenticated;
grant execute on function public.aura_storage_usage() to service_role;

notify pgrst, 'reload schema';
