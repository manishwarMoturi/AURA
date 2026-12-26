-- =====================================================================
-- AURA 004: adaptive risk scoring (configuration + assessments)
--
-- Requires 001-003 (deployed). Does not modify them; adds:
--   * risk_scoring_config   immutable, versioned scoring configurations
--   * risk_assessments      one row per employee-day x versions
--   * alerts: link to the exact assessment / scoring version that supplied
--     risk_score, with integrity rules and audit
--   * RLS, explicit grants, audit triggers (same patterns as 001-003)
--
-- A risk score prioritises human review. It is not a probability of
-- malicious intent and is not a decision about a person (SRS FR-15, BR-02).
-- Safe to re-run.
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. risk_scoring_config (immutable versions; admin/service may insert)
-- ---------------------------------------------------------------------
create table if not exists public.risk_scoring_config (
  scoring_version        text primary key
    check (scoring_version ~ '^[a-z0-9][a-z0-9_.-]{1,63}$'),
  aggregation_method     text not null
    check (aggregation_method in ('weighted_mean_corroboration', 'noisy_or', 'max_corroboration_bonus')),
  source_weights         jsonb not null,       -- {source: {weight, required, cutoff}}
  required_sources       text[] not null check (cardinality(required_sources) >= 1),
  optional_sources       text[] not null default '{}',
  normalization          jsonb not null,       -- artifact path, version, sha256, tail starts
  ueba_metric_weights    jsonb not null,       -- group weights, k, ordinary groups, cap
  corroboration          jsonb not null,
  coverage               jsonb not null,
  band_thresholds        jsonb not null,       -- daily bands (+ accumulated bands)
  band_basis             text not null check (band_basis in ('daily', 'accumulated', 'max')),
  temporal               jsonb not null,
  half_life_days         numeric(6, 2) not null check (half_life_days > 0),
  config_sha256          text not null check (config_sha256 ~ '^[0-9a-f]{64}$'),
  provenance             jsonb not null default '{}'::jsonb,
  created_by             text not null,         -- set by trg_rsc_creator (session actor)
  created_at             timestamptz not null default now(),
  constraint rsc_bands_ordered check (
    (band_thresholds ->> 'medium')::numeric > 0
    and (band_thresholds ->> 'medium')::numeric < (band_thresholds ->> 'high')::numeric
    and (band_thresholds ->> 'high')::numeric < (band_thresholds ->> 'critical')::numeric
    and (band_thresholds ->> 'critical')::numeric <= 100)
);

-- Immutable: a change is a NEW version (blocks UPDATE/DELETE even for the owner).
create or replace function public.aura_block_config_mutation()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  raise exception 'risk_scoring_config rows are immutable; publish a new scoring_version instead'
    using errcode = '42501';
end;
$$;

drop trigger if exists trg_rsc_immutable on public.risk_scoring_config;
create trigger trg_rsc_immutable before update or delete on public.risk_scoring_config
  for each row execute function public.aura_block_config_mutation();
drop trigger if exists trg_rsc_no_truncate on public.risk_scoring_config;
create trigger trg_rsc_no_truncate before truncate on public.risk_scoring_config
  for each statement execute function public.aura_block_config_mutation();

-- created_by always comes from the session, never from the client
create or replace function public.aura_set_config_creator()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  new.created_by := public.aura_audit_actor();
  new.created_at := now();
  return new;
end;
$$;

drop trigger if exists trg_rsc_creator on public.risk_scoring_config;
create trigger trg_rsc_creator before insert on public.risk_scoring_config
  for each row execute function public.aura_set_config_creator();

-- ---------------------------------------------------------------------
-- 2. detection_results: key used to pin assessments to a detection
-- ---------------------------------------------------------------------
do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'dr_id_emp_date_fx_model_uq') then
    alter table public.detection_results
      add constraint dr_id_emp_date_fx_model_uq
      unique (id, employee_id, activity_date, feature_extraction_version, model_version);
  end if;
end $$;

-- ---------------------------------------------------------------------
-- 3. risk_assessments
-- ---------------------------------------------------------------------
create table if not exists public.risk_assessments (
  id                          uuid primary key default gen_random_uuid(),
  employee_id                 uuid not null references public.employees(id) on delete cascade,
  activity_date               date not null,
  detection_id                uuid,
  feature_extraction_version  text not null,
  model_version               text not null,
  baseline_version            text not null,
  scoring_version             text not null references public.risk_scoring_config(scoring_version),
  daily_score                 numeric(7, 4) check (daily_score is null or daily_score between 0 and 100),
  accumulated_score           numeric(7, 4) check (accumulated_score is null or accumulated_score between 0 and 100),
  risk_band                   text check (risk_band is null or risk_band in ('low', 'medium', 'high', 'critical')),
  assessment_status           text not null check (assessment_status in ('complete', 'incomplete', 'not_assessed')),
  coverage                    numeric(5, 4) not null check (coverage between 0 and 1),
  contributions               jsonb not null,
  corroboration               jsonb not null default '{}'::jsonb,
  temporal                    jsonb not null default '{}'::jsonb,
  supporting_evidence         jsonb not null default '{}'::jsonb,
  data_quality_warnings       jsonb not null default '[]'::jsonb,
  created_at                  timestamptz not null default now(),
  -- not assessed: no score, no band (NFR-17)
  constraint ra_not_assessed_has_no_score
    check (assessment_status <> 'not_assessed' or (daily_score is null and risk_band is null)),
  -- an incomplete assessment is never presented as low
  constraint ra_incomplete_not_low
    check (assessment_status <> 'incomplete' or risk_band is distinct from 'low'),
  constraint ra_scored_has_score
    check (assessment_status = 'not_assessed' or daily_score is not null),
  -- employee, date, extraction and model version must match the linked detection
  constraint ra_detection_consistent
    foreign key (detection_id, employee_id, activity_date, feature_extraction_version, model_version)
    references public.detection_results (id, employee_id, activity_date, feature_extraction_version, model_version)
    on delete set null (detection_id),
  -- version-aware idempotency
  constraint ra_unique
    unique (employee_id, activity_date, feature_extraction_version, model_version, scoring_version),
  constraint ra_id_employee_version_uq unique (id, employee_id, scoring_version)
);

create index if not exists idx_ra_employee_date on public.risk_assessments (employee_id, activity_date desc);
create index if not exists idx_ra_band on public.risk_assessments (risk_band, activity_date desc)
  where risk_band in ('high', 'critical');

-- ---------------------------------------------------------------------
-- 4. alerts: traceable risk score
-- ---------------------------------------------------------------------
alter table public.alerts add column if not exists risk_assessment_id uuid;
alter table public.alerts add column if not exists risk_scoring_version text;

do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'alerts_risk_assessment_same_employee') then
    alter table public.alerts
      add constraint alerts_risk_assessment_same_employee
      foreign key (risk_assessment_id, employee_id, risk_scoring_version)
      references public.risk_assessments (id, employee_id, scoring_version);
  end if;
  if not exists (select 1 from pg_constraint where conname = 'alerts_risk_score_needs_assessment') then
    alter table public.alerts
      add constraint alerts_risk_score_needs_assessment
      check (risk_score is null or (risk_assessment_id is not null and risk_scoring_version is not null));
  end if;
  if not exists (select 1 from pg_constraint where conname = 'alerts_source_known') then
    alter table public.alerts
      add constraint alerts_source_known
      check (alert_source in ('xgboost_threshold', 'risk_engine'));
  end if;
end $$;

-- risk_score must equal the linked assessment's daily score, and a score
-- set by one scoring version is never silently replaced by another.
create or replace function public.aura_check_alert_risk()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare v_score numeric;
begin
  if new.risk_assessment_id is not null then
    select round(daily_score, 2) into v_score from public.risk_assessments where id = new.risk_assessment_id;
    if new.risk_score is distinct from v_score then
      raise exception 'alerts.risk_score (%) must equal the daily score of assessment % (%)',
        new.risk_score, new.risk_assessment_id, v_score using errcode = '23514';
    end if;
  end if;
  if tg_op = 'UPDATE' and old.risk_scoring_version is not null
     and (new.risk_scoring_version is distinct from old.risk_scoring_version
          or new.risk_assessment_id is distinct from old.risk_assessment_id) then
    raise exception 'alert % already carries a score from scoring version %; it is not replaced',
      old.id, old.risk_scoring_version using errcode = '42501';
  end if;
  return new;
end;
$$;

drop trigger if exists trg_alerts_risk_check on public.alerts;
create trigger trg_alerts_risk_check
  before insert or update of risk_score, risk_assessment_id, risk_scoring_version on public.alerts
  for each row execute function public.aura_check_alert_risk();

-- audit risk-score attachment (status changes are already audited by 001)
create or replace function public.aura_audit_alert_risk()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  if tg_op = 'INSERT' and new.risk_score is null then
    return null;
  end if;
  if tg_op = 'UPDATE' and old.risk_score is not distinct from new.risk_score
     and old.risk_assessment_id is not distinct from new.risk_assessment_id then
    return null;
  end if;
  insert into public.audit_logs(actor, action, resource_type, resource_id, details)
  values (public.aura_audit_actor(), 'risk_score_set', 'alerts', new.id::text,
          jsonb_build_object('employee_id', new.employee_id, 'risk_score', new.risk_score,
                             'risk_assessment_id', new.risk_assessment_id,
                             'risk_scoring_version', new.risk_scoring_version,
                             'old_risk_score', case when tg_op = 'UPDATE' then old.risk_score end,
                             'alert_source', new.alert_source));
  return null;
end;
$$;

drop trigger if exists trg_audit_alerts_risk on public.alerts;
create trigger trg_audit_alerts_risk after insert or update on public.alerts
  for each row execute function public.aura_audit_alert_risk();

-- ---------------------------------------------------------------------
-- 5. audit triggers for the new tables
-- ---------------------------------------------------------------------
create or replace function public.aura_audit_config()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  insert into public.audit_logs(actor, action, resource_type, resource_id, details)
  values (public.aura_audit_actor(), 'insert', 'risk_scoring_config', new.scoring_version,
          jsonb_build_object('aggregation_method', new.aggregation_method, 'config_sha256', new.config_sha256,
                             'band_thresholds', new.band_thresholds, 'band_basis', new.band_basis,
                             'half_life_days', new.half_life_days, 'source_weights', new.source_weights));
  return null;
end;
$$;

drop trigger if exists trg_audit_rsc on public.risk_scoring_config;
create trigger trg_audit_rsc after insert on public.risk_scoring_config
  for each row execute function public.aura_audit_config();

drop trigger if exists trg_audit_ra_ins on public.risk_assessments;
create trigger trg_audit_ra_ins after insert on public.risk_assessments
  referencing new table as new_rows
  for each statement execute function public.aura_audit_statement();
drop trigger if exists trg_audit_ra_upd on public.risk_assessments;
create trigger trg_audit_ra_upd after update on public.risk_assessments
  referencing new table as new_rows
  for each statement execute function public.aura_audit_statement();

-- ---------------------------------------------------------------------
-- 6. RLS, grants, policies (same pattern as 003)
-- ---------------------------------------------------------------------
alter table public.risk_scoring_config enable row level security;
alter table public.risk_assessments    enable row level security;

revoke all on public.risk_scoring_config, public.risk_assessments from public, anon, authenticated, service_role;

grant select on public.risk_scoring_config, public.risk_assessments to authenticated;
grant insert (scoring_version, aggregation_method, source_weights, required_sources, optional_sources,
              normalization, ueba_metric_weights, corroboration, coverage, band_thresholds, band_basis,
              temporal, half_life_days, config_sha256, provenance)
  on public.risk_scoring_config to authenticated;              -- RLS: admin only

grant select, insert on public.risk_scoring_config to service_role;
grant select, insert, update on public.risk_assessments to service_role;   -- no DELETE/TRUNCATE

revoke execute on function public.aura_block_config_mutation(), public.aura_set_config_creator(),
  public.aura_check_alert_risk(), public.aura_audit_alert_risk(), public.aura_audit_config()
  from public, anon, authenticated, service_role;

drop policy if exists rsc_select on public.risk_scoring_config;
create policy rsc_select on public.risk_scoring_config
  for select to authenticated
  using (public.aura_current_role() is not null);

drop policy if exists rsc_insert_admin on public.risk_scoring_config;
create policy rsc_insert_admin on public.risk_scoring_config
  for insert to authenticated
  with check (public.aura_current_role() = 'admin');

drop policy if exists ra_select on public.risk_assessments;
create policy ra_select on public.risk_assessments
  for select to authenticated
  using (public.aura_can_access_employee(employee_id));

-- extend the service-only storage / schema reports to the new tables
create or replace function public.aura_risk_schema_report()
returns jsonb
language sql stable security definer
set search_path = public, pg_catalog, pg_temp
as $$
  select jsonb_build_object(
    'tables', (select jsonb_object_agg(c.relname, c.relrowsecurity) from pg_class c
               join pg_namespace n on n.oid = c.relnamespace
               where n.nspname = 'public' and c.relname in ('risk_scoring_config', 'risk_assessments')),
    'constraints', (select jsonb_agg(con.conname order by con.conname) from pg_constraint con
                    where con.conrelid in ('public.risk_scoring_config'::regclass, 'public.risk_assessments'::regclass,
                                           'public.alerts'::regclass)),
    'alerts_columns', (select jsonb_agg(a.attname order by a.attname) from pg_attribute a
                       where a.attrelid = 'public.alerts'::regclass and a.attnum > 0 and not a.attisdropped),
    'policies', (select jsonb_agg(pol.tablename || '.' || pol.policyname order by pol.policyname)
                 from pg_policies pol where pol.tablename in ('risk_scoring_config', 'risk_assessments')),
    'anon_grants', (select count(*) from information_schema.role_table_grants g
                    where g.grantee = 'anon' and g.table_name in ('risk_scoring_config', 'risk_assessments')),
    'service_role_privileges', (select jsonb_agg(distinct g.table_name || ':' || g.privilege_type)
                                from information_schema.role_table_grants g
                                where g.grantee = 'service_role'
                                  and g.table_name in ('risk_scoring_config', 'risk_assessments')),
    'triggers', (select jsonb_agg(tg.tgname order by tg.tgname) from pg_trigger tg
                 where tg.tgrelid in ('public.risk_scoring_config'::regclass, 'public.risk_assessments'::regclass,
                                      'public.alerts'::regclass) and not tg.tgisinternal));
$$;
revoke execute on function public.aura_risk_schema_report() from public, anon, authenticated;
grant execute on function public.aura_risk_schema_report() to service_role;

create or replace function public.aura_storage_usage()
returns table (table_name text, row_estimate bigint, total_bytes bigint)   -- same signature as 003
language sql stable security definer
set search_path = public, pg_catalog, pg_temp
as $$
  select c.relname::text, c.reltuples::bigint, pg_total_relation_size(c.oid)
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'public' and c.relkind = 'r'
    and c.relname in ('employees', 'daily_activity_features', 'behavioral_baselines', 'behavioral_memory',
                      'detection_results', 'alerts', 'analyst_feedback', 'audit_logs', 'aura_user_access',
                      'risk_scoring_config', 'risk_assessments')
  order by 3 desc;
$$;
revoke execute on function public.aura_storage_usage() from public, anon, authenticated;
grant execute on function public.aura_storage_usage() to service_role;

notify pgrst, 'reload schema';
