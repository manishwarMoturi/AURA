-- =====================================================================
-- AURA migration 001: core relational schema            (revision 2)
-- Target: Supabase PostgreSQL 15+. Re-runnable (IF NOT EXISTS / OR REPLACE).
--
-- Revision 2 (pre-deployment correction; never deployed before):
--   * Composite FKs: a detection can only reference the SAME employee's
--     daily record for the SAME date; an alert only a detection of the
--     SAME employee.                                           (Task 1.2)
--   * feature_extraction_version on baselines and detections, and in
--     their unique keys, so incompatible versions never mix or
--     overwrite each other.                                    (Task 1.3)
--   * Replay-safe timeline: alerts cannot predate the activity day,
--     feedback cannot predate its alert.                       (Task 1.1)
--   * Audit log written by DB triggers inside the same transaction as the
--     operation; UPDATE / DELETE / TRUNCATE blocked.           (Task 1.5)
--
-- Design notes
--  * Employee identities are namespaced: UNIQUE (source_dataset,
--    source_user_id).
--  * Only per-user-day aggregates and capped source-event references are
--    stored; raw CERT logs, e-mail bodies, file contents, URLs, names and
--    addresses are not.
--  * Ground-truth labels are never stored here.
--  * Vector memory in 002; RLS, grants, RPCs in 003.
-- =====================================================================

create extension if not exists pgcrypto;

-- ---------------------------------------------------------------------
-- Shared helpers
-- ---------------------------------------------------------------------
create or replace function public.aura_set_updated_at()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

-- ---------------------------------------------------------------------
-- 1. employees
-- ---------------------------------------------------------------------
create table if not exists public.employees (
  id                 uuid primary key default gen_random_uuid(),
  source_dataset     text not null,
  source_user_id     text not null,
  department         text,
  role               text,
  business_unit      text,
  functional_unit    text,
  team               text,
  directory_snapshot text,
  is_active          boolean not null default true,
  created_at         timestamptz not null default now(),
  updated_at         timestamptz not null default now(),
  constraint employees_source_dataset_fmt
    check (source_dataset ~ '^[a-z0-9][a-z0-9_.-]{1,63}$'),
  constraint employees_source_user_id_fmt
    check (length(source_user_id) between 1 and 128),
  constraint employees_source_identity_uq
    unique (source_dataset, source_user_id)
);

drop trigger if exists trg_employees_updated_at on public.employees;
create trigger trg_employees_updated_at
  before update on public.employees
  for each row execute function public.aura_set_updated_at();

-- ---------------------------------------------------------------------
-- 2. daily_activity_features
--    Model features are NULLABLE: NULL = stream not ingested (missing),
--    0 = stream observed and the activity genuinely did not happen.
-- ---------------------------------------------------------------------
create table if not exists public.daily_activity_features (
  id                      bigint generated always as identity primary key,
  employee_id             uuid not null references public.employees(id) on delete cascade,
  activity_date           date not null,

  logon_count             integer check (logon_count >= 0),
  logoff_count            integer check (logoff_count >= 0),
  after_hours_logon       integer check (after_hours_logon >= 0),
  weekend_logon           integer check (weekend_logon >= 0),
  distinct_pcs            integer check (distinct_pcs >= 0),
  usb_connect             integer check (usb_connect >= 0),
  usb_disconnect          integer check (usb_disconnect >= 0),
  usb_connect_after_hours integer check (usb_connect_after_hours >= 0),
  http_visits             integer check (http_visits >= 0),
  http_after_hours        integer check (http_after_hours >= 0),
  http_job_sites          integer check (http_job_sites >= 0),
  http_leak_sites         integer check (http_leak_sites >= 0),
  http_cloud_storage      integer check (http_cloud_storage >= 0),
  day_of_week             smallint not null check (day_of_week between 0 and 6),
  is_weekend              smallint not null check (is_weekend in (0, 1)),

  email_evidence          jsonb,      -- NULL = e-mail stream not ingested
  file_evidence           jsonb,      -- NULL = file stream not ingested

  data_completeness       jsonb not null,
  completeness_status     text not null
    check (completeness_status in ('complete', 'partial', 'missing')),
  activity_present        boolean not null,
  feature_extraction_version text not null,
  supporting_event_refs   jsonb not null default '{}'::jsonb,

  created_at              timestamptz not null default now(),
  updated_at              timestamptz not null default now(),

  constraint daf_weekend_consistent
    check (is_weekend = case when day_of_week >= 5 then 1 else 0 end),
  constraint daf_dow_matches_date
    check (day_of_week = (extract(isodow from activity_date)::int - 1)),
  constraint daf_after_hours_le_logons
    check (after_hours_logon is null or logon_count is null or after_hours_logon <= logon_count),
  constraint daf_usb_after_hours_le_connects
    check (usb_connect_after_hours is null or usb_connect is null or usb_connect_after_hours <= usb_connect),
  constraint daf_http_after_hours_le_visits
    check (http_after_hours is null or http_visits is null or http_after_hours <= http_visits),
  constraint daf_completeness_is_object
    check (jsonb_typeof(data_completeness) = 'object'),
  constraint daf_unique_day
    unique (employee_id, activity_date, feature_extraction_version),
  -- target of the composite FKs below (Task 1.2)
  constraint daf_id_employee_date_uq
    unique (id, employee_id, activity_date)
);

create index if not exists idx_daf_employee_version_date
  on public.daily_activity_features (employee_id, feature_extraction_version, activity_date desc);

drop trigger if exists trg_daf_updated_at on public.daily_activity_features;
create trigger trg_daf_updated_at
  before update on public.daily_activity_features
  for each row execute function public.aura_set_updated_at();

-- ---------------------------------------------------------------------
-- 3. behavioral_baselines (history STRICTLY BEFORE baseline_date, one
--    feature-extraction version only)
-- ---------------------------------------------------------------------
create table if not exists public.behavioral_baselines (
  id                  bigint generated always as identity primary key,
  employee_id         uuid not null references public.employees(id) on delete cascade,
  baseline_date       date not null,
  window_days         smallint not null check (window_days in (7, 14, 30, 90)),
  day_scope           text not null default 'all'
    check (day_scope in ('all', 'weekday', 'weekend')),
  history_start       date not null,
  history_end         date not null,
  n_observations      integer not null check (n_observations >= 0),
  min_required        integer not null check (min_required >= 1),
  status              text not null check (status in ('ok', 'insufficient_history')),
  feature_means       jsonb,
  feature_stds        jsonb,
  feature_medians     jsonb,
  feature_mads        jsonb,
  robust_stats        jsonb,
  feature_extraction_version text not null,
  baseline_version    text not null,
  created_at          timestamptz not null default now(),

  constraint bb_no_future_history check (history_end < baseline_date),
  constraint bb_window_bounds check (history_start >= baseline_date - window_days),
  constraint bb_obs_within_window check (n_observations <= window_days),
  constraint bb_stats_only_when_ok
    check (status = 'ok' or (feature_means is null and feature_stds is null
                             and feature_medians is null and feature_mads is null)),
  constraint bb_unique
    unique (employee_id, baseline_date, window_days, day_scope,
            feature_extraction_version, baseline_version)
);

create index if not exists idx_bb_employee_date
  on public.behavioral_baselines (employee_id, baseline_date desc);

-- ---------------------------------------------------------------------
-- 5. detection_results
-- ---------------------------------------------------------------------
create table if not exists public.detection_results (
  id                       uuid primary key default gen_random_uuid(),
  employee_id              uuid not null references public.employees(id) on delete cascade,
  activity_date            date not null,
  daily_feature_id         bigint,
  xgboost_score            double precision
    check (xgboost_score is null or (xgboost_score >= 0 and xgboost_score <= 1)),
  classification           text not null
    check (classification in ('normal', 'suspicious', 'not_scored')),
  threshold_value          double precision,
  isolation_forest_score   double precision,
  shap_explanations        jsonb,
  behavioral_deviations    jsonb,
  feature_extraction_version text not null,
  model_version            text not null,
  threshold_version        text not null,
  baseline_version         text,
  data_quality_warnings    jsonb not null default '[]'::jsonb,
  created_at               timestamptz not null default now(),

  constraint dr_score_iff_scored
    check ((classification = 'not_scored') = (xgboost_score is null)),
  constraint dr_threshold_iff_scored
    check ((classification = 'not_scored') = (threshold_value is null)),
  -- Task 1.2: the daily record must be THIS employee's record for THIS date
  constraint dr_daily_feature_same_employee_date
    foreign key (daily_feature_id, employee_id, activity_date)
    references public.daily_activity_features (id, employee_id, activity_date)
    on delete set null (daily_feature_id),
  constraint dr_unique
    unique (employee_id, activity_date, feature_extraction_version, model_version, threshold_version),
  constraint dr_id_employee_uq unique (id, employee_id)
);

create index if not exists idx_dr_employee_date
  on public.detection_results (employee_id, activity_date desc);
create index if not exists idx_dr_suspicious
  on public.detection_results (classification) where classification = 'suspicious';

-- ---------------------------------------------------------------------
-- 6. alerts  (human review queue; NOT a decision)
-- ---------------------------------------------------------------------
create table if not exists public.alerts (
  id                   uuid primary key default gen_random_uuid(),
  employee_id          uuid not null references public.employees(id) on delete cascade,
  detection_id         uuid not null,
  status               text not null default 'open'
    check (status in ('open', 'under_review', 'closed_benign',
                      'closed_policy_violation', 'escalated', 'dismissed')),
  alert_source         text not null default 'xgboost_threshold',
  supporting_evidence  jsonb not null default '{}'::jsonb,
  risk_score           numeric(5, 2)            -- NULL until a risk engine exists
    check (risk_score is null or (risk_score >= 0 and risk_score <= 100)),
  created_at           timestamptz not null default now(),
  updated_at           timestamptz not null default now(),
  -- Task 1.2: the detection must belong to the SAME employee
  constraint alerts_detection_same_employee
    foreign key (detection_id, employee_id)
    references public.detection_results (id, employee_id) on delete cascade,
  constraint alerts_one_per_detection unique (detection_id)
);

create index if not exists idx_alerts_status on public.alerts (status, created_at desc);
create index if not exists idx_alerts_employee on public.alerts (employee_id, created_at desc);

drop trigger if exists trg_alerts_updated_at on public.alerts;
create trigger trg_alerts_updated_at
  before update on public.alerts
  for each row execute function public.aura_set_updated_at();

-- ---------------------------------------------------------------------
-- 7. analyst_feedback
--    reviewed_at is the moment the outcome became AVAILABLE. Historical
--    replay may only use feedback with reviewed_at < evaluation cutoff.
-- ---------------------------------------------------------------------
create table if not exists public.analyst_feedback (
  id              uuid primary key default gen_random_uuid(),
  alert_id        uuid not null references public.alerts(id) on delete cascade,
  analyst_id      text not null check (length(analyst_id) between 1 and 128),
  review_outcome  text not null
    check (review_outcome in ('true_positive', 'false_positive',
                              'benign_explained', 'needs_more_information')),
  review_notes    text check (review_notes is null or length(review_notes) <= 4000),
  reviewed_at     timestamptz not null default now()
);

create index if not exists idx_feedback_alert on public.analyst_feedback (alert_id, reviewed_at desc);

-- Timeline integrity (Task 1.1): an alert cannot be created before the
-- activity day it is about, and feedback cannot predate the alert it
-- reviews. This keeps historical replay timestamps consistent.
create or replace function public.aura_check_alert_timeline()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare v_date date;
begin
  select d.activity_date into v_date from public.detection_results d where d.id = new.detection_id;
  if v_date is not null and new.created_at < v_date::timestamptz then
    raise exception 'alert created_at (%) precedes its activity date (%)', new.created_at, v_date
      using errcode = '23514';
  end if;
  return new;
end;
$$;

drop trigger if exists trg_alerts_timeline on public.alerts;
create trigger trg_alerts_timeline
  before insert or update of created_at, detection_id on public.alerts
  for each row execute function public.aura_check_alert_timeline();

create or replace function public.aura_check_feedback_timeline()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare v_created timestamptz;
begin
  select a.created_at into v_created from public.alerts a where a.id = new.alert_id;
  if v_created is not null and new.reviewed_at < v_created then
    raise exception 'feedback reviewed_at (%) precedes alert creation (%)', new.reviewed_at, v_created
      using errcode = '23514';
  end if;
  return new;
end;
$$;

drop trigger if exists trg_feedback_timeline on public.analyst_feedback;
create trigger trg_feedback_timeline
  before insert or update on public.analyst_feedback
  for each row execute function public.aura_check_feedback_timeline();

-- ---------------------------------------------------------------------
-- 8. audit_logs (append-only; written by triggers)
-- ---------------------------------------------------------------------
create table if not exists public.audit_logs (
  id             bigint generated always as identity primary key,
  actor          text not null,
  action         text not null,
  resource_type  text not null,
  resource_id    text,
  details        jsonb not null default '{}'::jsonb,
  created_at     timestamptz not null default now()
);

create index if not exists idx_audit_resource on public.audit_logs (resource_type, resource_id);
create index if not exists idx_audit_created on public.audit_logs (created_at desc);

create or replace function public.aura_block_audit_mutation()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
begin
  raise exception 'audit_logs is append-only (% not permitted)', tg_op
    using errcode = '42501';
end;
$$;

drop trigger if exists trg_audit_append_only on public.audit_logs;
create trigger trg_audit_append_only
  before update or delete on public.audit_logs
  for each row execute function public.aura_block_audit_mutation();

drop trigger if exists trg_audit_no_truncate on public.audit_logs;
create trigger trg_audit_no_truncate
  before truncate on public.audit_logs
  for each statement execute function public.aura_block_audit_mutation();

-- Actor attribution. The JWT role/uid come from Supabase auth. A backend
-- using the secret key may name the end user it acts for with the HTTP
-- header `x-aura-actor`; that header is honoured ONLY for service_role.
create or replace function public.aura_audit_actor()
returns text
language plpgsql
stable
security definer
set search_path = public, pg_temp
as $$
declare
  v_role text := coalesce(nullif(current_setting('request.jwt.claim.role', true), ''),
                          nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'role');
  v_sub  text := coalesce(nullif(current_setting('request.jwt.claim.sub', true), ''),
                          nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub');
  v_hdr  text := nullif(current_setting('request.headers', true), '')::jsonb ->> 'x-aura-actor';
begin
  if v_role = 'service_role' then
    return 'service_role:' || coalesce(left(v_hdr, 120), 'backend');
  elsif v_role is not null then
    return v_role || ':' || coalesce(v_sub, 'unknown');
  end if;
  return 'db:' || session_user;
end;
$$;

-- Row-level audit (low-volume, decision-relevant tables)
create or replace function public.aura_audit_row()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_id text;
  v_details jsonb := '{}'::jsonb;
begin
  if tg_op = 'DELETE' then
    v_id := (to_jsonb(old) ->> coalesce(tg_argv[0], 'id'));
  else
    v_id := (to_jsonb(new) ->> coalesce(tg_argv[0], 'id'));
  end if;

  if tg_table_name = 'detection_results' then
    v_details := jsonb_build_object('employee_id', new.employee_id, 'activity_date', new.activity_date,
                                    'classification', new.classification,
                                    'model_version', new.model_version, 'threshold_version', new.threshold_version);
  elsif tg_table_name = 'alerts' then
    if tg_op = 'UPDATE' then
      if old.status is not distinct from new.status then
        return null;                 -- only status changes are audited
      end if;
      v_details := jsonb_build_object('employee_id', new.employee_id, 'old_status', old.status, 'new_status', new.status);
    else
      v_details := jsonb_build_object('employee_id', new.employee_id, 'detection_id', new.detection_id, 'status', new.status);
    end if;
  elsif tg_table_name = 'analyst_feedback' then
    v_details := jsonb_build_object('alert_id', new.alert_id, 'analyst_id', new.analyst_id,
                                    'review_outcome', new.review_outcome, 'reviewed_at', new.reviewed_at);
  elsif tg_table_name = 'aura_user_access' then
    v_details := jsonb_build_object(
      'old', case when tg_op <> 'INSERT' then jsonb_build_object('app_role', old.app_role,
             'allowed_source_datasets', old.allowed_source_datasets,
             'can_view_reviewed_incidents', old.can_view_reviewed_incidents) end,
      'new', case when tg_op <> 'DELETE' then jsonb_build_object('app_role', new.app_role,
             'allowed_source_datasets', new.allowed_source_datasets,
             'can_view_reviewed_incidents', new.can_view_reviewed_incidents) end);
  end if;

  insert into public.audit_logs(actor, action, resource_type, resource_id, details)
  values (public.aura_audit_actor(), lower(tg_op), tg_table_name, v_id, v_details);
  return null;
end;
$$;

-- Statement-level audit (bulk tables): one entry per statement with counts
create or replace function public.aura_audit_statement()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare v_n bigint;
begin
  select count(*) into v_n from new_rows;
  if v_n > 0 then
    insert into public.audit_logs(actor, action, resource_type, resource_id, details)
    values (public.aura_audit_actor(), lower(tg_op), tg_table_name, null, jsonb_build_object('n_rows', v_n));
  end if;
  return null;
end;
$$;

drop trigger if exists trg_audit_employees_ins on public.employees;
create trigger trg_audit_employees_ins after insert on public.employees
  referencing new table as new_rows for each statement execute function public.aura_audit_statement();
drop trigger if exists trg_audit_employees_upd on public.employees;
create trigger trg_audit_employees_upd after update on public.employees
  referencing new table as new_rows for each statement execute function public.aura_audit_statement();

drop trigger if exists trg_audit_daf_ins on public.daily_activity_features;
create trigger trg_audit_daf_ins after insert on public.daily_activity_features
  referencing new table as new_rows for each statement execute function public.aura_audit_statement();
drop trigger if exists trg_audit_daf_upd on public.daily_activity_features;
create trigger trg_audit_daf_upd after update on public.daily_activity_features
  referencing new table as new_rows for each statement execute function public.aura_audit_statement();

drop trigger if exists trg_audit_bb_ins on public.behavioral_baselines;
create trigger trg_audit_bb_ins after insert on public.behavioral_baselines
  referencing new table as new_rows for each statement execute function public.aura_audit_statement();

drop trigger if exists trg_audit_detection on public.detection_results;
create trigger trg_audit_detection after insert on public.detection_results
  for each row execute function public.aura_audit_row();

drop trigger if exists trg_audit_alerts on public.alerts;
create trigger trg_audit_alerts after insert or update on public.alerts
  for each row execute function public.aura_audit_row();

drop trigger if exists trg_audit_feedback on public.analyst_feedback;
create trigger trg_audit_feedback after insert on public.analyst_feedback
  for each row execute function public.aura_audit_row();
