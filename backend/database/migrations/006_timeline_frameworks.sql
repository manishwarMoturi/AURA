-- =====================================================================
-- AURA 006: investigation timelines, ATT&CK mappings, NIST recommendations
--
-- Requires 001-005 (deployed). Does not modify them; adds:
--   * keys on employees / risk_assessments / alerts used for consistency FKs
--   * investigation_timelines   one row per employee-day x mode x window x versions
--   * attack_mappings           candidate_mapping / context_only / no_mapping per rule
--   * security_recommendations  NIST organisational recommendations per rule x control
--   * immutability, audit, RLS, explicit grants (same patterns as 003-005)
--
-- Stored content is bounded and sanitised: timeline items hold typed counts,
-- flags and local source-event references (stream:event_id); no URLs, domains,
-- email addresses, file names or message content (check constraints below).
-- A timeline, mapping or recommendation is decision support; it is not a
-- finding about a person and nothing here triggers any action.
-- Safe to re-run.
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. keys on existing tables (referenced by the new consistency FKs)
-- ---------------------------------------------------------------------
do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'employees_id_dataset_uq') then
    alter table public.employees add constraint employees_id_dataset_uq unique (id, source_dataset);
  end if;
  if not exists (select 1 from pg_constraint where conname = 'ra_id_emp_date_uq') then
    alter table public.risk_assessments add constraint ra_id_emp_date_uq unique (id, employee_id, activity_date);
  end if;
  if not exists (select 1 from pg_constraint where conname = 'alerts_id_employee_uq') then
    alter table public.alerts add constraint alerts_id_employee_uq unique (id, employee_id);
  end if;
end $$;

-- ---------------------------------------------------------------------
-- 2. investigation_timelines (immutable)
-- ---------------------------------------------------------------------
create table if not exists public.investigation_timelines (
  id                      uuid primary key default gen_random_uuid(),
  employee_id             uuid not null,
  source_dataset          text not null,
  activity_date           date not null,
  risk_assessment_id      uuid,
  alert_id                uuid,
  mode                    text not null check (mode in ('detection_time', 'retrospective')),
  window_start            date not null,
  window_end              date not null,
  cutoff                  timestamp without time zone not null,   -- source timestamps carry no time zone
  normalization_version   text not null check (normalization_version ~ '^[a-z0-9][a-z0-9_.-]{1,63}$'),
  index_version           text not null check (index_version ~ '^[a-z0-9][a-z0-9_.-]{1,63}$'),
  builder_version         text not null check (builder_version ~ '^[a-z0-9][a-z0-9_.-]{1,63}$'),
  sequence_rules_version  text not null check (sequence_rules_version ~ '^[a-z0-9][a-z0-9_.-]{1,63}$'),
  url_category_version    text not null check (url_category_version ~ '^[a-z0-9][a-z0-9_.-]{1,63}$'),
  timeline_key            text not null check (timeline_key ~ '^[0-9a-f]{64}$'),
  items                   jsonb not null default '[]'::jsonb,
  patterns                jsonb not null default '[]'::jsonb,
  stats                   jsonb not null default '{}'::jsonb,
  warnings                jsonb not null default '[]'::jsonb,
  n_items                 integer not null check (n_items between 0 and 5000),
  disclaimer              text not null check (char_length(disclaimer) > 0),
  latency_ms              numeric(10, 2) check (latency_ms is null or latency_ms >= 0),
  created_at              timestamptz not null default now(),
  -- dataset isolation: the timeline's dataset is the employee's dataset
  constraint it_employee_dataset
    foreign key (employee_id, source_dataset) references public.employees (id, source_dataset) on delete cascade,
  -- assessment / alert must belong to the same employee (and the assessment to the same day)
  constraint it_assessment_consistent
    foreign key (risk_assessment_id, employee_id, activity_date)
    references public.risk_assessments (id, employee_id, activity_date) on delete cascade,
  constraint it_alert_same_employee
    foreign key (alert_id, employee_id) references public.alerts (id, employee_id) on delete cascade,
  constraint it_window_contains_day check (window_start <= activity_date and activity_date <= window_end),
  constraint it_window_span check (window_end - window_start + 1 <= 30),
  constraint it_cutoff_is_window_end check (cutoff = (window_end + 1)::timestamp),
  -- detection-time view never looks past the assessed day
  constraint it_detection_time_no_future check (mode <> 'detection_time' or window_end = activity_date),
  constraint it_items_shape check (jsonb_typeof(items) = 'array' and jsonb_typeof(patterns) = 'array'
                                   and jsonb_array_length(items) = n_items),
  constraint it_items_size check (pg_column_size(items) + pg_column_size(patterns) <= 4000000),
  -- no raw URLs or email addresses in stored evidence
  constraint it_no_urls_or_addresses check (
    (items::text || patterns::text) !~* '(https?://|www\.|[a-z0-9._%+-]+@[a-z0-9-]+\.[a-z0-9.-]+)'),
  constraint it_unique unique (employee_id, activity_date, mode, window_start, window_end, cutoff,
                               normalization_version, builder_version, sequence_rules_version),
  constraint it_key_unique unique (timeline_key),
  constraint it_id_employee_uq unique (id, employee_id)
);

create index if not exists idx_it_employee_date on public.investigation_timelines (employee_id, activity_date desc);
create index if not exists idx_it_assessment on public.investigation_timelines (risk_assessment_id)
  where risk_assessment_id is not null;

-- ---------------------------------------------------------------------
-- 3. attack_mappings (immutable)
-- ---------------------------------------------------------------------
create table if not exists public.attack_mappings (
  id                       uuid primary key default gen_random_uuid(),
  timeline_id              uuid not null,
  employee_id              uuid not null,
  technique_id             text not null check (technique_id ~ '^T[0-9]{4}(\.[0-9]{3})?$'),
  technique_name           text not null check (char_length(technique_name) between 1 and 200),
  tactics                  text[] not null default '{}',
  attack_version           text not null check (attack_version ~ '^[0-9]{1,3}\.[0-9]{1,3}$'),
  framework_source_sha256  text not null check (framework_source_sha256 ~ '^[0-9a-f]{64}$'),
  mapping_rule_id          text not null check (mapping_rule_id ~ '^M-[A-Z]{2,12}-[0-9]{2}$'),
  mapping_rule_version     text not null check (mapping_rule_version ~ '^[0-9a-z][0-9a-z_.-]{0,31}$'),
  mapping_table_version    text not null check (mapping_table_version ~ '^[a-z0-9][a-z0-9_.-]{1,63}$'),
  status                   text not null check (status in ('candidate_mapping', 'context_only', 'no_mapping')),
  evidence_strength        text not null check (evidence_strength in ('none', 'weak', 'limited', 'moderate')),
  supporting_patterns      text[] not null default '{}',
  event_refs               jsonb not null default '[]'::jsonb,
  observed_behavior        jsonb not null default '[]'::jsonb,
  required_unobserved      jsonb not null default '[]'::jsonb,
  limitations              jsonb not null default '[]'::jsonb,
  reference_url            text not null
    check (reference_url ~ '^https://attack\.mitre\.org/techniques/T[0-9]{4}(/[0-9]{3})?/?$'),
  phase                    text not null check (phase in ('lookback', 'before', 'assessed_day', 'after')),
  post_assessment_context  boolean not null default false,
  disclaimer               text not null check (char_length(disclaimer) > 0),
  created_at               timestamptz not null default now(),
  -- qualitative strength follows status; there is no strength for a rejected mapping
  constraint am_strength_status check ((status = 'no_mapping') = (evidence_strength = 'none')),
  -- a candidate or context mapping always cites at least one observed sequence pattern
  constraint am_mapping_needs_pattern check (status = 'no_mapping' or cardinality(supporting_patterns) >= 1),
  constraint am_patterns_known check (supporting_patterns <@ array['P1', 'P2', 'P3', 'P4', 'P5']),
  -- a mapping supported only by post-assessment evidence is always shown as 'after' context
  constraint am_post_assessment_phase check (not post_assessment_context or phase = 'after'),
  constraint am_no_urls_or_addresses check (
    (event_refs::text || observed_behavior::text) !~* '(https?://|www\.|[a-z0-9._%+-]+@[a-z0-9-]+\.[a-z0-9.-]+)'),
  constraint am_timeline_same_employee
    foreign key (timeline_id, employee_id) references public.investigation_timelines (id, employee_id) on delete cascade,
  constraint am_unique unique (timeline_id, technique_id, mapping_rule_id, mapping_rule_version, mapping_table_version)
);

create index if not exists idx_am_employee on public.attack_mappings (employee_id, status);

-- ---------------------------------------------------------------------
-- 4. security_recommendations (immutable)
-- ---------------------------------------------------------------------
create table if not exists public.security_recommendations (
  id                     uuid primary key default gen_random_uuid(),
  timeline_id            uuid not null,
  employee_id            uuid not null,
  recommendation_id      text not null check (recommendation_id ~ '^REC-[A-Z][A-Z-]{2,40}$'),
  rule_version           text not null check (rule_version ~ '^[a-z0-9][a-z0-9_.-]{1,63}$'),
  kb_version             text not null check (kb_version ~ '^[a-z0-9][a-z0-9_.-]{1,63}$'),
  framework              text not null
    check (framework in ('NIST SP 800-53 Rev. 5', 'NIST CSF 2.0', 'NIST SP 800-61 Rev. 3')),
  framework_version      text not null check (char_length(framework_version) between 1 and 64),
  control_id             text not null
    check (control_id ~ '^([A-Z]{2}-[0-9]{1,2}(\([0-9]{1,2}\))?|(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-[0-9]{2})$'),
  official_text          text not null check (char_length(official_text) between 1 and 400),
  trigger                jsonb not null,
  explanation            text not null check (char_length(explanation) between 1 and 2000),
  organizational_action  text not null check (char_length(organizational_action) between 1 and 2000),
  source_url             text not null check (source_url ~ '^https://doi\.org/10\.6028/NIST\.'),
  limitations            jsonb not null default '[]'::jsonb,
  disclaimer             text not null check (char_length(disclaimer) > 0),
  created_at             timestamptz not null default now(),
  constraint sr_trigger_typed check (trigger ->> 'type' in ('evidence', 'data_gap')),
  -- no employment, disciplinary, surveillance or access-revocation actions
  constraint sr_no_employment_actions check (
    (organizational_action || ' ' || explanation) !~*
    '(terminat|dismiss|disciplin|\mfire[ds]?\M|punish|suspend|sanction|revok|surveil|covert|confiscat|interrogat)'),
  constraint sr_timeline_same_employee
    foreign key (timeline_id, employee_id) references public.investigation_timelines (id, employee_id) on delete cascade,
  constraint sr_unique unique (timeline_id, recommendation_id, framework, control_id, rule_version, kb_version)
);

create index if not exists idx_sr_employee on public.security_recommendations (employee_id);

-- ---------------------------------------------------------------------
-- 5. immutability (UPDATE / TRUNCATE blocked; erasure cascades from employees)
-- ---------------------------------------------------------------------
create or replace function public.aura_block_timeline_mutation()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  raise exception '% rows are immutable; publish a new version instead', tg_table_name using errcode = '42501';
end;
$$;

drop trigger if exists trg_it_immutable on public.investigation_timelines;
create trigger trg_it_immutable before update on public.investigation_timelines
  for each row execute function public.aura_block_timeline_mutation();
drop trigger if exists trg_am_immutable on public.attack_mappings;
create trigger trg_am_immutable before update on public.attack_mappings
  for each row execute function public.aura_block_timeline_mutation();
drop trigger if exists trg_sr_immutable on public.security_recommendations;
create trigger trg_sr_immutable before update on public.security_recommendations
  for each row execute function public.aura_block_timeline_mutation();
drop trigger if exists trg_it_no_truncate on public.investigation_timelines;
create trigger trg_it_no_truncate before truncate on public.investigation_timelines
  for each statement execute function public.aura_block_timeline_mutation();
drop trigger if exists trg_am_no_truncate on public.attack_mappings;
create trigger trg_am_no_truncate before truncate on public.attack_mappings
  for each statement execute function public.aura_block_timeline_mutation();
drop trigger if exists trg_sr_no_truncate on public.security_recommendations;
create trigger trg_sr_no_truncate before truncate on public.security_recommendations
  for each statement execute function public.aura_block_timeline_mutation();

-- ---------------------------------------------------------------------
-- 6. audit (statement-level, same function as 001-005)
-- ---------------------------------------------------------------------
drop trigger if exists trg_audit_it_ins on public.investigation_timelines;
create trigger trg_audit_it_ins after insert on public.investigation_timelines
  referencing new table as new_rows
  for each statement execute function public.aura_audit_statement();
drop trigger if exists trg_audit_am_ins on public.attack_mappings;
create trigger trg_audit_am_ins after insert on public.attack_mappings
  referencing new table as new_rows
  for each statement execute function public.aura_audit_statement();
drop trigger if exists trg_audit_sr_ins on public.security_recommendations;
create trigger trg_audit_sr_ins after insert on public.security_recommendations
  referencing new table as new_rows
  for each statement execute function public.aura_audit_statement();

-- ---------------------------------------------------------------------
-- 7. RLS, grants, policies
-- ---------------------------------------------------------------------
alter table public.investigation_timelines  enable row level security;
alter table public.attack_mappings          enable row level security;
alter table public.security_recommendations enable row level security;

revoke all on public.investigation_timelines, public.attack_mappings, public.security_recommendations
  from public, anon, authenticated, service_role;

grant select on public.investigation_timelines, public.attack_mappings, public.security_recommendations
  to authenticated;
-- backend: insert + read only; no UPDATE, DELETE or TRUNCATE
grant select, insert on public.investigation_timelines, public.attack_mappings, public.security_recommendations
  to service_role;

revoke execute on function public.aura_block_timeline_mutation() from public, anon, authenticated, service_role;

drop policy if exists it_select on public.investigation_timelines;
create policy it_select on public.investigation_timelines
  for select to authenticated
  using (public.aura_can_access_employee(employee_id));

drop policy if exists am_select on public.attack_mappings;
create policy am_select on public.attack_mappings
  for select to authenticated
  using (public.aura_can_access_employee(employee_id));

drop policy if exists sr_select on public.security_recommendations;
create policy sr_select on public.security_recommendations
  for select to authenticated
  using (public.aura_can_access_employee(employee_id));

-- ---------------------------------------------------------------------
-- 8. service-only reports
-- ---------------------------------------------------------------------
create or replace function public.aura_timeline_schema_report()
returns jsonb
language sql stable security definer
set search_path = public, pg_catalog, pg_temp
as $$
  select jsonb_build_object(
    'tables', (select jsonb_object_agg(c.relname, c.relrowsecurity) from pg_class c
               join pg_namespace n on n.oid = c.relnamespace
               where n.nspname = 'public'
                 and c.relname in ('investigation_timelines', 'attack_mappings', 'security_recommendations')),
    'constraints', (select jsonb_agg(con.conname order by con.conname) from pg_constraint con
                    where con.conrelid in ('public.investigation_timelines'::regclass, 'public.attack_mappings'::regclass,
                                           'public.security_recommendations'::regclass)),
    'policies', (select jsonb_agg(pol.tablename || '.' || pol.policyname order by pol.policyname)
                 from pg_policies pol
                 where pol.tablename in ('investigation_timelines', 'attack_mappings', 'security_recommendations')),
    'anon_grants', (select count(*) from information_schema.role_table_grants g
                    where g.grantee = 'anon'
                      and g.table_name in ('investigation_timelines', 'attack_mappings', 'security_recommendations')),
    'service_role_privileges', (select jsonb_agg(distinct g.table_name || ':' || g.privilege_type)
                                from information_schema.role_table_grants g
                                where g.grantee = 'service_role'
                                  and g.table_name in ('investigation_timelines', 'attack_mappings',
                                                       'security_recommendations')),
    'triggers', (select jsonb_agg(tg.tgname order by tg.tgname) from pg_trigger tg
                 where tg.tgrelid in ('public.investigation_timelines'::regclass, 'public.attack_mappings'::regclass,
                                      'public.security_recommendations'::regclass) and not tg.tgisinternal));
$$;
revoke execute on function public.aura_timeline_schema_report() from public, anon, authenticated;
grant execute on function public.aura_timeline_schema_report() to service_role;

create or replace function public.aura_storage_usage()
returns table (table_name text, row_estimate bigint, total_bytes bigint)   -- same signature as 003-005
language sql stable security definer
set search_path = public, pg_catalog, pg_temp
as $$
  select c.relname::text, c.reltuples::bigint, pg_total_relation_size(c.oid)
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'public' and c.relkind = 'r'
    and c.relname in ('employees', 'daily_activity_features', 'behavioral_baselines', 'behavioral_memory',
                      'detection_results', 'alerts', 'analyst_feedback', 'audit_logs', 'aura_user_access',
                      'risk_scoring_config', 'risk_assessments', 'agent_results', 'agent_narratives',
                      'llm_invocations', 'investigation_timelines', 'attack_mappings', 'security_recommendations')
  order by 3 desc;
$$;
revoke execute on function public.aura_storage_usage() from public, anon, authenticated;
grant execute on function public.aura_storage_usage() to service_role;

notify pgrst, 'reload schema';
