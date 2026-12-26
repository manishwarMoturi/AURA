-- =====================================================================
-- AURA migration 003: access control, RLS, privileges, RPCs (revision 2)
--
-- Model
--  * Backend pipeline: Supabase SECRET key => service_role (bypasses RLS by
--    design). It must never be shipped to a browser. When the backend acts
--    for a user it must enforce that user's AccessContext itself
--    (backend/core/access.py) and may name the user in `x-aura-actor`.
--  * anon: no table privileges, no policies, no function EXECUTE.
--  * authenticated: only users listed in aura_user_access, only for their
--    allowed source datasets. Semantic memory is reachable ONLY through
--    match_behavioral_memory(), which checks permissions explicitly.
--  * No policy anywhere is `using (true)`.
--
-- Revision 2 (pre-deployment correction):
--   * match_behavioral_memory: SECURITY DEFINER with explicit dataset,
--     employee and cross-employee checks; feedback visible only if
--     reviewed before the evaluation cutoff; version filters.  (1.1, 1.3, 1.4)
--   * Direct SELECT on behavioral_memory removed for authenticated.  (1.4)
--   * Explicit per-table / per-sequence / per-function grants instead of
--     schema-wide grants; EXECUTE revoked from PUBLIC/anon.    (1.6)
--   * Audit: service_role has SELECT+INSERT only on audit_logs; access
--     changes are audited.                                     (1.5)
-- =====================================================================

-- ---------------------------------------------------------------------
-- 9. Access-control table
-- ---------------------------------------------------------------------
create table if not exists public.aura_user_access (
  user_id                     uuid primary key,          -- = auth.uid()
  app_role                    text not null
    check (app_role in ('analyst', 'senior_analyst', 'auditor', 'admin')),
  allowed_source_datasets     text[] not null default '{}',
  can_view_reviewed_incidents boolean not null default false,
  created_at                  timestamptz not null default now(),
  constraint aua_cross_requires_senior
    check (not can_view_reviewed_incidents or app_role in ('senior_analyst', 'admin'))
);

drop trigger if exists trg_audit_user_access on public.aura_user_access;
create trigger trg_audit_user_access after insert or update or delete on public.aura_user_access
  for each row execute function public.aura_audit_row('user_id');

-- ---------------------------------------------------------------------
-- Authorisation helpers (SECURITY DEFINER, fixed search_path)
-- ---------------------------------------------------------------------
create or replace function public.aura_is_service()
returns boolean
language sql stable security definer
set search_path = public, pg_temp
as $$
  select coalesce(auth.role(), '') = 'service_role';
$$;

create or replace function public.aura_current_role()
returns text
language sql stable security definer
set search_path = public, pg_temp
as $$
  select app_role from public.aura_user_access where user_id = auth.uid();
$$;

create or replace function public.aura_can_access_dataset(p_dataset text)
returns boolean
language sql stable security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.aura_user_access
    where user_id = auth.uid()
      and p_dataset = any(allowed_source_datasets)
      and app_role in ('analyst', 'senior_analyst', 'admin'));
$$;

create or replace function public.aura_can_access_employee(p_employee_id uuid)
returns boolean
language sql stable security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.employees e
    where e.id = p_employee_id
      and public.aura_can_access_dataset(e.source_dataset));
$$;

create or replace function public.aura_can_view_cross_employee(p_dataset text)
returns boolean
language sql stable security definer
set search_path = public, pg_temp
as $$
  select public.aura_is_service()
      or exists (select 1 from public.aura_user_access
                 where user_id = auth.uid()
                   and can_view_reviewed_incidents
                   and app_role in ('senior_analyst', 'admin')
                   and p_dataset = any(allowed_source_datasets));
$$;

-- ---------------------------------------------------------------------
-- Semantic similarity search (the ONLY path to behavioral_memory for
-- non-service callers).
--   p_before_date            : evaluated day; only memories dated strictly
--                              earlier are eligible.
--   p_feedback_cutoff        : time at which the evaluation happens. Only
--                              feedback with reviewed_at < cutoff is
--                              visible. It is clamped to the start of
--                              p_before_date (UTC) so a historical replay
--                              can never see later reviews.
-- Errors (SQLSTATE 42501) instead of silent empty results for
-- unauthorised datasets / scopes.
-- ---------------------------------------------------------------------
drop function if exists public.match_behavioral_memory(extensions.vector, text, date, text, text, uuid, integer);

create or replace function public.match_behavioral_memory(
  p_query_embedding            extensions.vector(384),
  p_source_dataset             text,
  p_before_date                date,
  p_embedding_model_version    text,
  p_summary_template_version   text,
  p_feature_extraction_version text,
  p_scope                      text default 'same_employee',
  p_employee_id                uuid default null,
  p_match_count                integer default 5,
  p_feedback_cutoff            timestamptz default null
)
returns table (
  memory_id       bigint,
  employee_id     uuid,
  source_user_id  text,
  activity_date   date,
  summary         text,
  evidence_refs   jsonb,
  review_outcome  text,
  reviewed_at     timestamptz,
  similarity      double precision
)
language plpgsql
stable
security definer
set search_path = public, extensions, pg_temp
as $$
#variable_conflict use_column
declare
  v_day_start timestamptz := (p_before_date::timestamp at time zone 'UTC');
  v_cutoff    timestamptz;
begin
  if p_scope not in ('same_employee', 'reviewed_incidents', 'historical_patterns') then
    raise exception 'invalid scope %', p_scope using errcode = '22023';
  end if;
  if not public.aura_is_service() and not public.aura_can_access_dataset(p_source_dataset) then
    raise exception 'not authorised for source dataset %', p_source_dataset using errcode = '42501';
  end if;
  if p_scope = 'same_employee' then
    if p_employee_id is null then
      raise exception 'same_employee scope requires p_employee_id' using errcode = '22023';
    end if;
  elsif not public.aura_can_view_cross_employee(p_source_dataset) then
    raise exception 'cross-employee retrieval (%) not permitted', p_scope using errcode = '42501';
  end if;

  v_cutoff := least(coalesce(p_feedback_cutoff, v_day_start), v_day_start);

  return query
  select m.id,
         m.employee_id,
         e.source_user_id,
         m.activity_date,
         m.summary,
         m.evidence_refs,
         fb.review_outcome,
         fb.reviewed_at,
         (1 - (m.embedding <=> p_query_embedding))::double precision
  from public.behavioral_memory m
  join public.employees e on e.id = m.employee_id
  left join lateral (
    select f.review_outcome, f.reviewed_at
    from public.detection_results d
    join public.alerts a on a.detection_id = d.id and a.employee_id = d.employee_id
    join public.analyst_feedback f on f.alert_id = a.id
    where d.employee_id = m.employee_id
      and d.activity_date = m.activity_date
      and d.feature_extraction_version = m.feature_extraction_version
      and f.reviewed_at < v_cutoff
    order by f.reviewed_at desc
    limit 1
  ) fb on true
  where e.source_dataset = p_source_dataset
    and m.activity_date < p_before_date
    and m.embedding_model_version = p_embedding_model_version
    and m.summary_template_version = p_summary_template_version
    and m.feature_extraction_version = p_feature_extraction_version
    and (p_scope <> 'same_employee' or m.employee_id = p_employee_id)
    and (p_scope <> 'reviewed_incidents' or fb.review_outcome is not null)
  order by m.embedding <=> p_query_embedding
  limit least(greatest(p_match_count, 1), 50);
end;
$$;

-- ---------------------------------------------------------------------
-- Service-only diagnostics
-- ---------------------------------------------------------------------
create or replace function public.aura_storage_usage()
returns table (table_name text, row_estimate bigint, total_bytes bigint)
language sql stable security definer
set search_path = public, pg_catalog, pg_temp
as $$
  select c.relname::text, c.reltuples::bigint, pg_total_relation_size(c.oid)
  from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'public' and c.relkind = 'r'
    and c.relname in ('employees', 'daily_activity_features', 'behavioral_baselines',
                      'behavioral_memory', 'detection_results', 'alerts',
                      'analyst_feedback', 'audit_logs', 'aura_user_access')
  order by 3 desc;
$$;

create or replace function public.aura_schema_report()
returns jsonb
language sql stable security definer
set search_path = public, pg_catalog, pg_temp
as $$
  with t as (
    select c.oid, c.relname, c.relrowsecurity
    from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public' and c.relkind = 'r'
      and c.relname in ('employees', 'daily_activity_features', 'behavioral_baselines',
                        'behavioral_memory', 'detection_results', 'alerts',
                        'analyst_feedback', 'audit_logs', 'aura_user_access'))
  select jsonb_build_object(
    'tables', (select jsonb_object_agg(relname, relrowsecurity) from t),
    'constraints', (select jsonb_object_agg(con.conname, con.contype)
                    from pg_constraint con where con.conrelid in (select oid from t)),
    'indexes', (select jsonb_agg(i.indexname order by i.indexname) from pg_indexes i
                where i.schemaname = 'public' and i.tablename in (select relname from t)),
    'hnsw_index', (select i.indexdef from pg_indexes i where i.indexname = 'idx_bm_embedding_hnsw'),
    'vector_extension', (select e.extversion from pg_extension e where e.extname = 'vector'),
    'embedding_type', (select format_type(a.atttypid, a.atttypmod) from pg_attribute a
                       join t on t.oid = a.attrelid
                       where t.relname = 'behavioral_memory' and a.attname = 'embedding'),
    'functions', (select jsonb_agg(p.proname order by p.proname) from pg_proc p
                  join pg_namespace n on n.oid = p.pronamespace
                  where n.nspname = 'public'
                    and (p.proname like 'aura\_%' or p.proname = 'match_behavioral_memory')),
    'policies', (select jsonb_agg(pol.tablename || '.' || pol.policyname order by pol.tablename, pol.policyname)
                 from pg_policies pol where pol.schemaname = 'public'),
    'anon_table_grants', (select count(*) from information_schema.role_table_grants g
                          where g.table_schema = 'public' and g.grantee = 'anon'
                            and g.table_name in (select relname from t)),
    'triggers', (select jsonb_agg(tg.tgname order by tg.tgname) from pg_trigger tg
                 where tg.tgrelid in (select oid from t) and not tg.tgisinternal)
  );
$$;

-- ---------------------------------------------------------------------
-- RLS on all nine tables
-- ---------------------------------------------------------------------
alter table public.employees               enable row level security;
alter table public.daily_activity_features enable row level security;
alter table public.behavioral_baselines    enable row level security;
alter table public.behavioral_memory       enable row level security;
alter table public.detection_results       enable row level security;
alter table public.alerts                  enable row level security;
alter table public.analyst_feedback        enable row level security;
alter table public.audit_logs              enable row level security;
alter table public.aura_user_access        enable row level security;

-- ---------------------------------------------------------------------
-- Table privileges: start from nothing for every API role, then grant
-- exactly what is needed (Supabase's default privileges would otherwise
-- grant ALL on new public tables to anon/authenticated/service_role).
-- ---------------------------------------------------------------------
revoke all on public.employees, public.daily_activity_features, public.behavioral_baselines,
              public.behavioral_memory, public.detection_results, public.alerts,
              public.analyst_feedback, public.audit_logs, public.aura_user_access
  from public, anon, authenticated, service_role;

-- authenticated (always further restricted by RLS policies below)
grant select on public.employees, public.daily_activity_features, public.behavioral_baselines,
                public.detection_results, public.alerts, public.analyst_feedback, public.audit_logs
  to authenticated;
grant update (status) on public.alerts to authenticated;
grant insert (alert_id, analyst_id, review_outcome, review_notes) on public.analyst_feedback to authenticated;
-- no privileges at all on behavioral_memory (RPC only) or aura_user_access

-- service_role (backend). No TRUNCATE anywhere; audit_logs append-only.
grant select, insert, update on public.employees, public.daily_activity_features,
                                public.behavioral_baselines, public.behavioral_memory,
                                public.detection_results, public.alerts, public.aura_user_access
  to service_role;
grant delete on public.employees, public.aura_user_access to service_role;  -- erasure (cascades) / revoke access
grant select, insert on public.analyst_feedback to service_role;
grant select, insert on public.audit_logs to service_role;

do $$
declare t text; s text;
begin
  foreach t in array array['daily_activity_features', 'behavioral_baselines', 'behavioral_memory', 'audit_logs'] loop
    s := pg_get_serial_sequence('public.' || t, 'id');
    execute format('revoke all on sequence %s from public, anon, authenticated, service_role', s);
    if t <> 'audit_logs' then
      execute format('grant usage, select on sequence %s to service_role', s);
    end if;
  end loop;
end $$;

-- ---------------------------------------------------------------------
-- Function privileges: nothing for PUBLIC / anon; explicit grants only.
-- ---------------------------------------------------------------------
revoke execute on function
  public.aura_set_updated_at(), public.aura_check_alert_timeline(), public.aura_check_feedback_timeline(),
  public.aura_block_audit_mutation(), public.aura_audit_actor(), public.aura_audit_row(),
  public.aura_audit_statement(), public.aura_is_service(), public.aura_current_role(),
  public.aura_can_access_dataset(text), public.aura_can_access_employee(uuid),
  public.aura_can_view_cross_employee(text), public.aura_storage_usage(), public.aura_schema_report(),
  public.match_behavioral_memory(extensions.vector, text, date, text, text, text, text, uuid, integer, timestamptz)
  from public, anon, authenticated, service_role;

-- helpers referenced by RLS policies are evaluated as the querying role
grant execute on function public.aura_current_role(), public.aura_can_access_dataset(text),
                          public.aura_can_access_employee(uuid)
  to authenticated, service_role;
grant execute on function
  public.match_behavioral_memory(extensions.vector, text, date, text, text, text, text, uuid, integer, timestamptz)
  to authenticated, service_role;
grant execute on function public.aura_storage_usage(), public.aura_schema_report() to service_role;

-- ---------------------------------------------------------------------
-- Policies (authenticated only; anon has none => denied)
-- ---------------------------------------------------------------------
drop policy if exists employees_select on public.employees;
create policy employees_select on public.employees
  for select to authenticated
  using (public.aura_can_access_dataset(source_dataset));

drop policy if exists daf_select on public.daily_activity_features;
create policy daf_select on public.daily_activity_features
  for select to authenticated
  using (public.aura_can_access_employee(employee_id));

drop policy if exists bb_select on public.behavioral_baselines;
create policy bb_select on public.behavioral_baselines
  for select to authenticated
  using (public.aura_can_access_employee(employee_id));

-- behavioral_memory: intentionally NO authenticated policy (RPC only).
drop policy if exists bm_select on public.behavioral_memory;

drop policy if exists dr_select on public.detection_results;
create policy dr_select on public.detection_results
  for select to authenticated
  using (public.aura_can_access_employee(employee_id));

drop policy if exists alerts_select on public.alerts;
create policy alerts_select on public.alerts
  for select to authenticated
  using (public.aura_can_access_employee(employee_id));

drop policy if exists alerts_update_status on public.alerts;
create policy alerts_update_status on public.alerts
  for update to authenticated
  using (public.aura_can_access_employee(employee_id)
         and public.aura_current_role() in ('analyst', 'senior_analyst', 'admin'))
  with check (public.aura_can_access_employee(employee_id));

drop policy if exists feedback_select on public.analyst_feedback;
create policy feedback_select on public.analyst_feedback
  for select to authenticated
  using (exists (select 1 from public.alerts a
                 where a.id = alert_id and public.aura_can_access_employee(a.employee_id)));

drop policy if exists feedback_insert_own on public.analyst_feedback;
create policy feedback_insert_own on public.analyst_feedback
  for insert to authenticated
  with check (analyst_id = auth.uid()::text
              and public.aura_current_role() in ('analyst', 'senior_analyst', 'admin')
              and exists (select 1 from public.alerts a
                          where a.id = alert_id and public.aura_can_access_employee(a.employee_id)));

drop policy if exists audit_select_auditors on public.audit_logs;
create policy audit_select_auditors on public.audit_logs
  for select to authenticated
  using (public.aura_current_role() in ('auditor', 'admin'));

-- aura_user_access: no authenticated policies and no privileges.

notify pgrst, 'reload schema';
