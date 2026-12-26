-- =====================================================================
-- AURA 009 (PROPOSED, NOT DEPLOYED): human-centered review and governed feedback learning
-- Revision 3 (final review corrections, 2026-12-17). Revision 2 -> 3:
--   * CHECK constraints contain no subqueries (aura_config_valid(): keys, types, ranges, sources, bands, temporal)
--   * configuration publication frozen for every role (trigger + table-level revokes); risk_v1.0 preserved
--   * employee-day eligibility (aura_employee_day_label_at) used by retrieval and the legacy 003 retrieval
--     function; conflicts, outstanding reviews, partial reviews and NMI are excluded; reopening suspends a label
--   * evidence: per-row content digests, detection/assessment versions always bound, sufficiency rule for
--     consequential decisions, stale-decision recovery (aura_void_stale_decision)
--   * effective privileges: table-level revokes; new analyst_feedback rows must reference a decision
--   * single transaction; no pgvector type names in this file (runs byte-identical without pgvector)
--
-- Requires 001-008 and does not modify their files. Adds:
--   alert_decisions, decision_reviews, decision_disagreements, decision_resolutions, decision_events,
--   alert_status_events, urgent_review_requests, security_action_templates, security_actions,
--   security_action_events, risk_config_candidates, candidate_reviews; analyst_feedback.decision_id;
--   RPCs (SECURITY DEFINER, fixed search_path, EXECUTE granted to `authenticated` only).
--
-- Security model
--   * Identity: auth.uid() from the verified JWT; application role from aura_user_access. A JWT role claim
--     other than `authenticated`, a NULL uid or a NULL/unknown application role is refused (42501).
--     Nothing grants a bypass. Every gating boolean is NULL-safe (coalesce(..., false)).
--   * Inside a SECURITY DEFINER function current_user is the owner, so the 008 trigger treats RPC updates as
--     maintenance. Each RPC checks transitions itself with aura_transition_allowed() (= the 008 table).
--   * Direct writes are closed: authenticated loses UPDATE(status) on alerts, INSERT on analyst_feedback and
--     INSERT on risk_scoring_config (table-level revokes, so no column grant survives); service_role loses INSERT
--     on analyst_feedback and risk_scoring_config; new tables grant authenticated SELECT only (RLS, dataset-scoped).
--   * Lock order in every RPC: (1) advisory lock on the idempotency key, (2) the alert row, (3) decision
--     rows in ascending id order, (4) disagreement row, (5) action row. No RPC locks in another order.
--   * Evidence: references are typed ({type, id}) and must exist and belong to the alert's employee,
--     detection, assessment or alert-linked investigation. The decision stores a canonical evidence
--     snapshot (artifact versions; detection-time and retrospective evidence in separate lists). Review and
--     resolution recompute the snapshot; any change is refused as stale (AU412).
--   * Content hash: SHA-256 of a canonical jsonb document (jsonb text output is normalised), not of a
--     delimiter-joined string.
--   * Two-person rule: escalation and confirmed policy violation take effect only when a different
--     senior_analyst/admin with dataset access confirms the exact content hash and an unchanged evidence
--     snapshot. Disagreements go to a third independent reviewer; a consequential resolution must match the
--     proposer's or the reviewer's position, so two independent people support it.
--   * History: one effective decision per alert; a new one must name the current one it supersedes; each
--     decision records effective_from / effective_until so eligibility can be evaluated as of any past date.
--   * Learning eligibility: aura_decision_label_at() is the single database statement of the policy
--     (Python mirror: backend/services/feedback/eligibility.py; equivalence is tested).
--   * Candidates: content and evaluation hashes are computed by the database; reviews are bound to them;
--     a rejection is a veto. Simulated-feedback candidates can never be eligible. There is NO activation
--     path in 009: every INSERT into risk_scoring_config is refused, for every role, until a separately
--     approved future migration removes trg_rsc_frozen.
--
-- Nothing here changes a risk score, band, model, threshold or risk_v1.0, and nothing executes an action.
-- SQLSTATEs: 42501 not authorised; 23514 invalid input/transition; AU409 state conflict; AU412 stale;
-- AU428 missing precondition. Safe to re-run. Rollback: proposed/009_rollback.sql.
-- =====================================================================

begin;

-- ---------------------------------------------------------------------
-- 0. pure helpers
-- ---------------------------------------------------------------------
create or replace function public.aura_transition_allowed(p_old text, p_new text, p_app text)
returns boolean
language sql immutable
set search_path = public, pg_temp
as $$
  select coalesce(
       p_old is not null and p_new is not null and p_app is not null
       and p_app in ('analyst', 'senior_analyst', 'admin')
       and p_old <> p_new
       and (   (p_old = 'open'         and p_new in ('under_review', 'dismissed'))
            or (p_old = 'under_review' and p_new in ('open', 'escalated', 'closed_benign',
                                                     'closed_policy_violation', 'dismissed'))
            or (p_old = 'escalated'    and p_new in ('under_review', 'closed_benign', 'closed_policy_violation'))
            or (p_old in ('closed_benign', 'closed_policy_violation', 'dismissed')
                and p_new = 'under_review' and p_app in ('senior_analyst', 'admin'))),
    false);
$$;

create or replace function public.aura_reason_code_valid(p_outcome text, p_code text)
returns boolean
language sql immutable
set search_path = public, pg_temp
as $$
  select coalesce(case p_outcome
    when 'true_positive' then p_code in ('policy_violation_confirmed', 'data_handling_breach',
                                         'unauthorized_device_use', 'corroborated_multi_source', 'other')
    when 'false_positive' then p_code in ('expected_job_duty', 'scheduled_maintenance', 'known_business_process',
                                          'data_quality_issue', 'model_feature_artifact', 'duplicate_alert', 'other')
    when 'benign_explained' then p_code in ('approved_exception', 'travel_or_shift_change',
                                            'legitimate_project_work', 'onboarding_or_role_change', 'other')
    when 'needs_more_information' then p_code in ('insufficient_evidence', 'missing_data_stream',
                                                  'awaiting_context', 'requires_senior_review', 'other')
  end, false);
$$;

-- outcome x target -> 'routine' | 'two_person' | NULL (not allowed); target NULL = record only
create or replace function public.aura_decision_kind(p_outcome text, p_target text)
returns text
language sql immutable
set search_path = public, pg_temp
as $$
  select case
    when p_outcome = 'true_positive' and p_target in ('escalated', 'closed_policy_violation') then 'two_person'
    when p_outcome = 'needs_more_information' and p_target = 'escalated' then 'two_person'
    when p_outcome = 'needs_more_information' and p_target is null then 'routine'
    when p_outcome in ('false_positive', 'benign_explained')
         and (p_target is null or p_target in ('closed_benign', 'dismissed')) then 'routine'
    else null
  end;
$$;

create or replace function public.aura_text_ok(p text, p_min int, p_max int)
returns boolean
language sql immutable
set search_path = public, pg_temp
as $$
  select coalesce(char_length(btrim(p)) between p_min and p_max, false);
$$;

create or replace function public.aura_sha256_jsonb(p jsonb)
returns text
language sql immutable
set search_path = public, pg_temp
as $$
  select encode(sha256(convert_to(p::text, 'UTF8')), 'hex');
$$;

-- content digest of an evidence row (timestamps excluded so a no-op re-ingest does not look like a change)
create or replace function public.aura_row_digest(p jsonb)
returns text
language sql immutable
set search_path = public, pg_temp
as $$
  select public.aura_sha256_jsonb(p - 'created_at' - 'updated_at');
$$;

-- consequential decisions need >= 2 references, >= 1 detection-time reference and >= 1 core record
-- (risk assessment, detection or daily features) among the detection-time references
create or replace function public.aura_evidence_sufficient(p_snap jsonb)
returns boolean
language sql immutable
set search_path = public, pg_temp
as $$
  select coalesce(
    jsonb_array_length(p_snap -> 'detection_time_evidence') + jsonb_array_length(p_snap -> 'retrospective_evidence') >= 2
    and jsonb_array_length(p_snap -> 'detection_time_evidence') >= 1
    and exists (select 1 from jsonb_array_elements(p_snap -> 'detection_time_evidence') x
                where x ->> 'type' in ('risk_assessment', 'detection', 'daily_features')), false);
$$;

-- typed evidence references -> sorted, de-duplicated array of {type, id}; NULL if malformed
create or replace function public.aura_normalize_refs(p jsonb)
returns jsonb
language sql immutable
set search_path = public, pg_temp
as $$
  select case
    when p is null then '[]'::jsonb
    when jsonb_typeof(p) <> 'array' or jsonb_array_length(p) > 50 then null
    when exists (select 1 from jsonb_array_elements(p) x
                 where jsonb_typeof(x) <> 'object'
                    or (select count(*) from jsonb_object_keys(x)) <> 2
                    or not coalesce(x ->> 'type' in ('risk_assessment', 'detection', 'daily_features', 'agent_result',
                                                     'timeline', 'attack_mapping', 'security_recommendation'), false)
                    or not coalesce(x ->> 'id' ~ '^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9]{1,18})$',
                                    false)) then null
    else coalesce((select jsonb_agg(r order by r ->> 'type', r ->> 'id')
                   from (select distinct jsonb_build_object('type', x ->> 'type', 'id', x ->> 'id') r
                         from jsonb_array_elements(p) x) s), '[]'::jsonb)
  end;
$$;

create or replace function public.aura_jwt_role()
returns text
language plpgsql stable
set search_path = public, pg_temp
as $$
declare
  v_role   text := nullif(current_setting('request.jwt.claim.role', true), '');
  v_claims text := nullif(current_setting('request.jwt.claims', true), '');
begin
  if v_role is null and v_claims is not null then
    begin
      v_role := nullif(v_claims::jsonb ->> 'role', '');
    exception when others then
      v_role := null;
    end;
  end if;
  return v_role;
end;
$$;

create or replace function public.aura_rpc_caller(p_roles text[])
returns table (uid uuid, app_role text)
language plpgsql stable security definer
set search_path = public, pg_temp
as $$
declare
  v_uid uuid := auth.uid();
  v_app text;
begin
  if public.aura_jwt_role() is distinct from 'authenticated' then
    raise exception 'refused: an authenticated user session is required' using errcode = '42501';
  end if;
  if v_uid is null then
    raise exception 'refused: no verified user id' using errcode = '42501';
  end if;
  select a.app_role into v_app from public.aura_user_access a where a.user_id = v_uid;
  if v_app is null then
    raise exception 'refused: no AURA application role for this user' using errcode = '42501';
  end if;
  if not coalesce(v_app = any(p_roles), false) then
    raise exception 'refused for application role %', v_app using errcode = '42501';
  end if;
  return query select v_uid, v_app;
end;
$$;

create or replace function public.aura_uid_can_access_employee(p_uid uuid, p_employee_id uuid)
returns boolean
language sql stable security definer
set search_path = public, pg_temp
as $$
  select coalesce(exists (
    select 1 from public.employees e
    join public.aura_user_access a on a.user_id = p_uid
    where e.id = p_employee_id
      and e.source_dataset = any(a.allowed_source_datasets)
      and a.app_role in ('analyst', 'senior_analyst', 'admin')), false);
$$;

-- ---------------------------------------------------------------------
-- 1. alert_decisions
-- ---------------------------------------------------------------------
create table if not exists public.alert_decisions (
  id                     uuid primary key default gen_random_uuid(),
  alert_id               uuid not null,
  employee_id            uuid not null,
  source_dataset         text not null,
  risk_assessment_id     uuid,
  scoring_version        text,
  outcome                text not null check (outcome in ('true_positive', 'false_positive',
                                                          'benign_explained', 'needs_more_information')),
  reason_code            text not null,
  rationale              text not null,
  target_status          text check (target_status is null or target_status in
                           ('closed_benign', 'closed_policy_violation', 'escalated', 'dismissed')),
  decision_kind          text not null check (decision_kind in ('routine', 'two_person')),
  alert_status_at_submit text not null,
  evidence_refs          jsonb not null default '[]'::jsonb,
  evidence_snapshot      jsonb not null,
  evidence_sha256        text not null check (evidence_sha256 ~ '^[0-9a-f]{64}$'),
  supersedes_id          uuid references public.alert_decisions(id),
  retires_decision_id    uuid references public.alert_decisions(id),
  proposed_by            uuid not null,
  proposer_role          text not null check (proposer_role in ('analyst', 'senior_analyst', 'admin')),
  idempotency_key        text check (idempotency_key is null or idempotency_key ~ '^[A-Za-z0-9_.:-]{8,80}$'),
  request_sha256         text check (request_sha256 is null or request_sha256 ~ '^[0-9a-f]{64}$'),
  content_hash           text not null check (content_hash ~ '^[0-9a-f]{64}$'),
  state                  text not null check (state in ('effective', 'pending_confirmation', 'confirmed', 'rejected',
                                                        'disputed', 'resolved', 'superseded', 'withdrawn',
                                                        'suspended', 'stale')),
  state_changed_at       timestamptz not null default now(),
  effective_from         timestamptz,
  effective_until        timestamptz,
  superseded_by          uuid,
  created_at             timestamptz not null default now(),
  constraint ad_reason_valid check (public.aura_reason_code_valid(outcome, reason_code)),
  constraint ad_rationale_len check (public.aura_text_ok(rationale, 20, 4000)),
  constraint ad_kind_matches check (decision_kind is not distinct from public.aura_decision_kind(outcome, target_status)),
  constraint ad_refs_normalized check (evidence_refs = public.aura_normalize_refs(evidence_refs)),
  constraint ad_routine_state check (decision_kind = 'two_person' or state in ('effective', 'superseded', 'suspended')),
  constraint ad_effective_period check (effective_until is null or (effective_from is not null and effective_until >= effective_from)),
  constraint ad_effective_states check ((state in ('effective', 'confirmed', 'resolved')) <= (effective_from is not null
                                         and effective_until is null)),
  constraint ad_never_effective check ((state in ('pending_confirmation', 'rejected', 'disputed', 'withdrawn', 'stale'))
                                       <= (effective_from is null)),
  constraint ad_suspended_period check (state <> 'suspended' or (effective_from is not null and effective_until is not null)),
  constraint ad_alert_same_employee foreign key (alert_id, employee_id)
    references public.alerts (id, employee_id) on delete cascade,
  constraint ad_employee_dataset foreign key (employee_id, source_dataset)
    references public.employees (id, source_dataset) on delete cascade,
  constraint ad_assessment_same_employee foreign key (risk_assessment_id, employee_id, scoring_version)
    references public.risk_assessments (id, employee_id, scoring_version),
  constraint ad_id_employee_uq unique (id, employee_id)
);

create unique index if not exists ad_one_outstanding_per_alert
  on public.alert_decisions (alert_id) where state in ('pending_confirmation', 'disputed');
create unique index if not exists ad_one_effective_per_alert
  on public.alert_decisions (alert_id) where state in ('effective', 'confirmed', 'resolved');
create unique index if not exists ad_one_successor
  on public.alert_decisions (retires_decision_id)
  where retires_decision_id is not null and state in ('pending_confirmation', 'disputed', 'effective', 'confirmed', 'resolved');
create unique index if not exists ad_idempotency
  on public.alert_decisions (proposed_by, idempotency_key) where idempotency_key is not null;
create index if not exists idx_ad_alert on public.alert_decisions (alert_id, created_at desc);
create index if not exists idx_ad_state on public.alert_decisions (state, created_at desc);
create index if not exists idx_ad_proposer on public.alert_decisions (proposed_by, created_at desc);

-- canonical content (what a reviewer confirms) and its hash; never client-supplied
create or replace function public.aura_decision_content(d public.alert_decisions)
returns jsonb
language sql immutable
set search_path = public, pg_temp
as $$
  select jsonb_build_object(
    'alert_id', d.alert_id, 'employee_id', d.employee_id, 'risk_assessment_id', d.risk_assessment_id,
    'outcome', d.outcome, 'reason_code', d.reason_code, 'rationale', d.rationale,
    'target_status', d.target_status, 'decision_kind', d.decision_kind,
    'alert_status_at_submit', d.alert_status_at_submit, 'evidence_refs', d.evidence_refs,
    'evidence_sha256', d.evidence_sha256, 'supersedes_id', d.supersedes_id,
    'retires_decision_id', d.retires_decision_id, 'proposed_by', d.proposed_by);
$$;

create or replace function public.aura_decision_before_insert()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  new.created_at := now();
  new.state_changed_at := now();
  new.superseded_by := null;
  new.effective_until := null;
  new.effective_from := case when new.state in ('effective', 'confirmed', 'resolved') then now() end;
  new.evidence_sha256 := public.aura_sha256_jsonb(new.evidence_snapshot);
  new.content_hash := public.aura_sha256_jsonb(public.aura_decision_content(new));
  return new;
end;
$$;

drop trigger if exists trg_ad_before_insert on public.alert_decisions;
create trigger trg_ad_before_insert before insert on public.alert_decisions
  for each row execute function public.aura_decision_before_insert();

create or replace function public.aura_decision_guard()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  k text[] := array['state', 'state_changed_at', 'superseded_by', 'effective_from', 'effective_until'];
begin
  if (to_jsonb(new) - k) is distinct from (to_jsonb(old) - k) then
    raise exception 'alert_decisions content is immutable; submit a correcting decision instead'
      using errcode = '42501';
  end if;
  if not coalesce(
       (old.state = 'pending_confirmation' and new.state in ('confirmed', 'rejected', 'disputed', 'superseded',
                                                             'withdrawn', 'stale'))
    or (old.state = 'disputed' and new.state in ('resolved', 'stale'))
    or (old.state in ('effective', 'confirmed', 'resolved') and new.state in ('superseded', 'suspended')), false) then
    raise exception 'decision state % -> % is not allowed', old.state, new.state using errcode = '23514';
  end if;
  if new.state = 'superseded' and new.superseded_by is null then
    raise exception 'a superseded decision must name its successor' using errcode = '23514';
  end if;
  new.state_changed_at := now();
  -- effective periods are set here, never by the caller
  new.effective_from := case when new.state in ('confirmed', 'resolved') then now() else old.effective_from end;
  new.effective_until := case when new.state in ('superseded', 'suspended') and old.effective_from is not null then now()
                              else old.effective_until end;
  return new;
end;
$$;

drop trigger if exists trg_ad_guard on public.alert_decisions;
create trigger trg_ad_guard before update on public.alert_decisions
  for each row execute function public.aura_decision_guard();

-- ---------------------------------------------------------------------
-- 2-4. reviews, disagreements, resolutions
-- ---------------------------------------------------------------------
create table if not exists public.decision_reviews (
  id                 uuid primary key default gen_random_uuid(),
  decision_id        uuid not null,
  employee_id        uuid not null,
  decision_hash      text not null check (decision_hash ~ '^[0-9a-f]{64}$'),
  evidence_sha256    text not null check (evidence_sha256 ~ '^[0-9a-f]{64}$'),
  reviewer_id        uuid not null,
  reviewer_role      text not null check (reviewer_role in ('senior_analyst', 'admin')),
  verdict            text not null check (verdict in ('confirm', 'reject', 'disagree')),
  reason_code        text not null,
  rationale          text not null check (public.aura_text_ok(rationale, 20, 4000)),
  created_at         timestamptz not null default now(),
  constraint drv_reason_valid check (
    (verdict = 'confirm' and reason_code in ('evidence_supports_decision', 'other'))
    or (verdict = 'reject' and reason_code in ('evidence_insufficient', 'rationale_incomplete', 'procedural_issue', 'other'))
    or (verdict = 'disagree' and char_length(reason_code) between 2 and 64)),
  constraint drv_one_per_decision unique (decision_id),
  constraint drv_decision_same_employee foreign key (decision_id, employee_id)
    references public.alert_decisions (id, employee_id) on delete cascade,
  constraint drv_id_employee_uq unique (id, employee_id)
);

create table if not exists public.decision_disagreements (
  id                 uuid primary key default gen_random_uuid(),
  decision_id        uuid not null,
  review_id          uuid not null,
  employee_id        uuid not null,
  alert_id           uuid not null,
  proposer_id        uuid not null,
  reviewer_id        uuid not null,
  proposed_outcome   text not null,
  proposed_target    text,
  reviewer_outcome   text not null,
  reviewer_target    text,
  reviewer_reason    text not null,
  reason             text not null check (public.aura_text_ok(reason, 20, 4000)),
  evidence_sha256    text not null check (evidence_sha256 ~ '^[0-9a-f]{64}$'),
  status             text not null default 'open' check (status in ('open', 'resolved', 'voided')),
  resolution_id      uuid,
  created_at         timestamptz not null default now(),
  constraint dd_reviewer_position_valid check (public.aura_decision_kind(reviewer_outcome, reviewer_target) is not null),
  constraint dd_reviewer_reason_valid check (public.aura_reason_code_valid(reviewer_outcome, reviewer_reason)),
  constraint dd_positions_differ check (proposed_outcome is distinct from reviewer_outcome
                                        or proposed_target is distinct from reviewer_target),
  constraint dd_distinct_people check (proposer_id <> reviewer_id),
  constraint dd_one_per_decision unique (decision_id),
  constraint dd_decision_same_employee foreign key (decision_id, employee_id)
    references public.alert_decisions (id, employee_id) on delete cascade,
  constraint dd_review_same_employee foreign key (review_id, employee_id)
    references public.decision_reviews (id, employee_id) on delete cascade,
  constraint dd_id_employee_uq unique (id, employee_id)
);
create index if not exists idx_dd_status on public.decision_disagreements (status, created_at);

create table if not exists public.decision_resolutions (
  id                uuid primary key default gen_random_uuid(),
  disagreement_id   uuid not null,
  employee_id       uuid not null,
  resolver_id       uuid not null,
  resolver_role     text not null check (resolver_role in ('senior_analyst', 'admin')),
  final_outcome     text not null,
  final_target      text,
  reason_code       text not null,
  rationale         text not null check (public.aura_text_ok(rationale, 20, 4000)),
  evidence_sha256   text not null check (evidence_sha256 ~ '^[0-9a-f]{64}$'),
  created_at        timestamptz not null default now(),
  constraint drs_reason_valid check (public.aura_reason_code_valid(final_outcome, reason_code)),
  constraint drs_position_valid check (public.aura_decision_kind(final_outcome, final_target) is not null),
  constraint drs_one_per_disagreement unique (disagreement_id),
  constraint drs_disagreement_same_employee foreign key (disagreement_id, employee_id)
    references public.decision_disagreements (id, employee_id) on delete cascade
);

create or replace function public.aura_disagreement_guard()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare k text[] := array['status', 'resolution_id'];
begin
  if (to_jsonb(new) - k) is distinct from (to_jsonb(old) - k) then
    raise exception 'decision_disagreements content is immutable' using errcode = '42501';
  end if;
  if not coalesce(old.status = 'open' and ((new.status = 'resolved' and new.resolution_id is not null)
                                          or (new.status = 'voided' and new.resolution_id is null)), false) then
    raise exception 'disagreement status % -> % is not allowed', old.status, new.status using errcode = '23514';
  end if;
  return new;
end;
$$;

drop trigger if exists trg_dd_guard on public.decision_disagreements;
create trigger trg_dd_guard before update on public.decision_disagreements
  for each row execute function public.aura_disagreement_guard();

-- ---------------------------------------------------------------------
-- 5. append-only event logs (every rationale is preserved)
-- ---------------------------------------------------------------------
create table if not exists public.decision_events (
  id           bigserial primary key,
  decision_id  uuid not null,
  employee_id  uuid not null,
  alert_id     uuid not null,
  event        text not null check (event in ('submitted', 'edited', 'confirmed', 'rejected', 'disputed',
                                              'resolved', 'withdrawn', 'superseded', 'suspended', 'stale')),
  actor_id     uuid not null,
  actor_role   text not null,
  rationale    text,
  details      jsonb not null default '{}'::jsonb,
  created_at   timestamptz not null default now(),
  constraint de_decision_same_employee foreign key (decision_id, employee_id)
    references public.alert_decisions (id, employee_id) on delete cascade
);
create index if not exists idx_de_decision on public.decision_events (decision_id, id);

create table if not exists public.alert_status_events (
  id           bigserial primary key,
  alert_id     uuid not null,
  employee_id  uuid not null,
  from_status  text not null,
  to_status    text not null,
  actor_id     uuid not null,
  actor_role   text not null,
  via          text not null check (via in ('decision', 'confirmation', 'resolution', 'status_change')),
  decision_id  uuid,
  rationale    text,
  created_at   timestamptz not null default now(),
  constraint ase_alert_same_employee foreign key (alert_id, employee_id)
    references public.alerts (id, employee_id) on delete cascade,
  constraint ase_rationale_for_reopen check (
    not (via = 'status_change' and from_status in ('closed_benign', 'closed_policy_violation', 'dismissed', 'escalated'))
    or public.aura_text_ok(rationale, 20, 4000))
);
create index if not exists idx_ase_alert on public.alert_status_events (alert_id, id);

create table if not exists public.urgent_review_requests (
  id            uuid primary key default gen_random_uuid(),
  alert_id      uuid not null,
  employee_id   uuid not null,
  decision_id   uuid,
  requested_by  uuid not null,
  rationale     text not null check (public.aura_text_ok(rationale, 20, 2000)),
  created_at    timestamptz not null default now(),
  constraint urr_alert_same_employee foreign key (alert_id, employee_id)
    references public.alerts (id, employee_id) on delete cascade,
  constraint urr_decision_same_employee foreign key (decision_id, employee_id)
    references public.alert_decisions (id, employee_id) on delete cascade
);
create index if not exists idx_urr_alert on public.urgent_review_requests (alert_id, created_at desc);

-- ---------------------------------------------------------------------
-- 6. advisory action register (templates; AURA executes nothing)
-- ---------------------------------------------------------------------
do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'sr_id_employee_uq') then
    alter table public.security_recommendations add constraint sr_id_employee_uq unique (id, employee_id);
  end if;
end $$;

create table if not exists public.security_action_templates (
  template_id              text primary key check (template_id ~ '^TPL-[A-Z][A-Z-]{2,40}$'),
  category                 text not null check (category in ('policy_review', 'logging_improvement',
                             'dlp_coverage_review', 'evidence_preservation', 'incident_triage',
                             'awareness_training', 'correlation_review', 'feature_mapping_validation')),
  title                    text not null check (char_length(title) between 5 and 120),
  description              text not null check (char_length(description) between 20 and 1000),
  recommendation_ids       text[] not null default '{}',
  requires_recommendation  boolean not null,
  template_version         text not null default 'action_templates_v1'
);

insert into public.security_action_templates(template_id, category, title, description, recommendation_ids,
                                             requires_recommendation) values
  ('TPL-MEDIA-POLICY-REVIEW', 'policy_review', 'Review removable-media authorisation',
   'Check the organisation''s own authorisation records for removable-media use on the computers involved and confirm whether the use was permitted under the media-use policy.',
   '{REC-MEDIA-POLICY}', true),
  ('TPL-DEVICE-LOGGING', 'logging_improvement', 'Extend device-control logging',
   'Raise a change request so that device connect, disconnect and copy records include a device identifier and copy destination.',
   '{REC-DEVICE-LOGGING}', true),
  ('TPL-AUDIT-COVERAGE', 'logging_improvement', 'Review logon and device audit coverage',
   'Review logging coverage and retention for logon and device events so that sessions and connections can be paired reliably.',
   '{REC-AUDIT-COVERAGE}', true),
  ('TPL-TIMESTAMPS', 'logging_improvement', 'Record time zones in log sources',
   'Raise a change request to record a time zone or UTC offset with every log record and to keep system clocks synchronised.',
   '{REC-TIMESTAMPS}', true),
  ('TPL-DLP-REVIEW', 'dlp_coverage_review', 'Review data-loss-prevention coverage',
   'Review whether approved data-loss-prevention controls cover web uploads and email attachments for this kind of activity, within the monitoring policy.',
   '{REC-DLP-COVERAGE}', true),
  ('TPL-TRIAGE', 'incident_triage', 'Triage under the incident response plan',
   'Triage and validate the alert under the incident response plan and insider threat program procedures before any conclusion is drawn.',
   '{REC-TRIAGE}', true),
  ('TPL-PRESERVE', 'evidence_preservation', 'Preserve referenced records',
   'Preserve the referenced source log records under the retention rules and record the investigation version identifiers, window and cutoff.',
   '{REC-PRESERVE}', true),
  ('TPL-CORRELATE', 'correlation_review', 'Seek corroboration from other authorised sources',
   'Review device, file, web and email records together and seek corroboration from other authorised sources before treating a temporal association as meaningful.',
   '{REC-CORRELATE}', true),
  ('TPL-FEATURE-MAPPING', 'feature_mapping_validation', 'Validate URL-category and feature mapping',
   'Validate the URL-category and feature-mapping rules against the organisation''s own categorisation source before relying on web categories.',
   '{REC-FEATURE-MAPPING}', true),
  ('TPL-AWARENESS', 'awareness_training', 'Schedule general awareness material',
   'Schedule organisation-wide data-handling awareness material; this is a general measure, not directed at any individual.',
   '{}', false)
on conflict (template_id) do nothing;

create table if not exists public.security_actions (
  id                      uuid primary key default gen_random_uuid(),
  alert_id                uuid not null,
  employee_id             uuid not null,
  template_id             text not null references public.security_action_templates(template_id),
  template_version        text not null,
  recommendation_row_id   uuid,
  recommendation_id       text,
  framework               text,
  control_id              text,
  timeline_id             uuid,
  timeline_mode           text check (timeline_mode is null or timeline_mode in ('detection_time', 'retrospective')),
  notes                   text check (notes is null or char_length(notes) <= 1000),
  proposed_by             uuid not null,
  status                  text not null default 'proposed'
                            check (status in ('proposed', 'approved', 'rejected', 'completed', 'cancelled')),
  decided_by              uuid,
  decision_rationale      text,
  decided_at              timestamptz,
  completion_reported_by  uuid,
  completion_note         text,
  completed_at            timestamptz,
  cancelled_by            uuid,
  cancellation_rationale  text,
  cancelled_at            timestamptz,
  verification_status     text not null default 'reported_not_verified'
                            check (verification_status = 'reported_not_verified'),
  idempotency_key         text check (idempotency_key is null or idempotency_key ~ '^[A-Za-z0-9_.:-]{8,80}$'),
  request_sha256          text,
  created_at              timestamptz not null default now(),
  updated_at              timestamptz not null default now(),
  -- defence in depth only: the primary control is the template allow-list
  constraint sa_notes_no_enforcement check (notes is null or (
    notes !~* '(terminat|dismiss|disciplin|\mfire[ds]?\M|punish|suspend|sanction|revok|surveil|covert|confiscat|interrogat)'
    and notes !~* '(disabl|deactivat|lock\s*out|disconnect|block)\w*\s+(the\s+|their\s+|his\s+|her\s+)?(employee|user|account|device|access)')),
  constraint sa_approver_independent check (decided_by is null or decided_by <> proposed_by),
  constraint sa_decided_fields check ((status in ('approved', 'rejected')) <= (decided_by is not null
                                       and public.aura_text_ok(decision_rationale, 20, 2000))),
  constraint sa_completed_fields check ((status = 'completed') <= (completion_reported_by is not null
                                        and public.aura_text_ok(completion_note, 10, 2000))),
  constraint sa_cancelled_fields check ((status = 'cancelled') <= (cancelled_by is not null
                                        and public.aura_text_ok(cancellation_rationale, 20, 2000))),
  constraint sa_alert_same_employee foreign key (alert_id, employee_id)
    references public.alerts (id, employee_id) on delete cascade,
  constraint sa_recommendation_same_employee foreign key (recommendation_row_id, employee_id)
    references public.security_recommendations (id, employee_id) on delete set null (recommendation_row_id),
  constraint sa_id_employee_uq unique (id, employee_id)
);
create unique index if not exists sa_idempotency
  on public.security_actions (proposed_by, idempotency_key) where idempotency_key is not null;
create index if not exists idx_sa_status on public.security_actions (status, created_at desc);
create index if not exists idx_sa_alert on public.security_actions (alert_id);

create or replace function public.aura_action_guard()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  k text[] := array['status', 'decided_by', 'decision_rationale', 'decided_at', 'completion_reported_by',
                    'completion_note', 'completed_at', 'cancelled_by', 'cancellation_rationale', 'cancelled_at',
                    'updated_at'];
begin
  if (to_jsonb(new) - k) is distinct from (to_jsonb(old) - k) then
    raise exception 'security_actions content is immutable' using errcode = '42501';
  end if;
  if not coalesce(
       (old.status = 'proposed' and new.status in ('approved', 'rejected', 'cancelled'))
    or (old.status = 'approved' and new.status in ('completed', 'cancelled')), false) then
    raise exception 'action status % -> % is not allowed', old.status, new.status using errcode = '23514';
  end if;
  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists trg_sa_guard on public.security_actions;
create trigger trg_sa_guard before update on public.security_actions
  for each row execute function public.aura_action_guard();

create table if not exists public.security_action_events (
  id           bigserial primary key,
  action_id    uuid not null,
  employee_id  uuid not null,
  from_status  text,
  to_status    text not null,
  actor_id     uuid not null,
  rationale    text,
  created_at   timestamptz not null default now(),
  constraint sae_action_same_employee foreign key (action_id, employee_id)
    references public.security_actions (id, employee_id) on delete cascade
);
create index if not exists idx_sae_action on public.security_action_events (action_id, id);

-- ---------------------------------------------------------------------
-- 7. offline-learning governance (candidates are reviewed, never activated)
-- ---------------------------------------------------------------------
-- canonical publishable content of a scoring configuration (the 004 columns that define behaviour)
create or replace function public.aura_config_canonical(p jsonb)
returns jsonb
language sql immutable
set search_path = public, pg_temp
as $$
  select case when p ? 'half_life_days'
              then jsonb_set(p, '{half_life_days}', to_jsonb((p ->> 'half_life_days')::double precision))
              else p end;
$$;

create or replace function public.aura_config_row_content(r public.risk_scoring_config)
returns jsonb
language sql immutable
set search_path = public, pg_temp
as $$
  select public.aura_config_canonical(jsonb_build_object(
    'aggregation_method', r.aggregation_method, 'source_weights', r.source_weights,
    'required_sources', to_jsonb(r.required_sources), 'optional_sources', to_jsonb(r.optional_sources),
    'normalization', r.normalization, 'ueba_metric_weights', r.ueba_metric_weights,
    'corroboration', r.corroboration, 'coverage', r.coverage, 'band_thresholds', r.band_thresholds,
    'band_basis', r.band_basis, 'temporal', r.temporal, 'half_life_days', r.half_life_days));
$$;

-- full structural validation of a candidate configuration (used by a CHECK; no subqueries in the CHECK itself)
create or replace function public.aura_config_valid(p jsonb)
returns boolean
language plpgsql immutable
set search_path = public, pg_temp
as $$
declare
  k        text;
  v        jsonb;
  v_keys   text[];
  v_req    text[];
  v_opt    text[];
  b        jsonb;
  ba       jsonb;
  t        jsonb;
begin
  if p is null or jsonb_typeof(p) <> 'object' then return false; end if;
  select array_agg(x order by x) into v_keys from jsonb_object_keys(p) x;
  if v_keys is distinct from array['aggregation_method', 'band_basis', 'band_thresholds', 'corroboration', 'coverage',
       'half_life_days', 'normalization', 'optional_sources', 'required_sources', 'source_weights', 'temporal',
       'ueba_metric_weights'] then return false; end if;
  if not coalesce(p ->> 'aggregation_method' in ('weighted_mean_corroboration', 'noisy_or', 'max_corroboration_bonus'), false)
     or not coalesce(p ->> 'band_basis' in ('daily', 'accumulated', 'max'), false) then return false; end if;
  -- sources: known names; weight/cutoff in [0,1]; required flag boolean
  if jsonb_typeof(p -> 'source_weights') <> 'object' then return false; end if;
  select array_agg(x order by x) into v_keys from jsonb_object_keys(p -> 'source_weights') x;
  if v_keys is null then return false; end if;
  for k, v in select * from jsonb_each(p -> 'source_weights') loop
    if k not in ('xgboost', 'ueba', 'isolation_forest', 'semantic_reviewed') or jsonb_typeof(v) <> 'object'
       or jsonb_typeof(v -> 'weight') <> 'number' or jsonb_typeof(v -> 'cutoff') <> 'number'
       or jsonb_typeof(v -> 'required') <> 'boolean'
       or (v ->> 'weight')::numeric not between 0 and 1 or (v ->> 'cutoff')::numeric not between 0 and 1 then
      return false;
    end if;
  end loop;
  if jsonb_typeof(p -> 'required_sources') <> 'array' or jsonb_typeof(p -> 'optional_sources') <> 'array'
     or exists (select 1 from jsonb_array_elements(p -> 'required_sources') x where jsonb_typeof(x) <> 'string')
     or exists (select 1 from jsonb_array_elements(p -> 'optional_sources') x where jsonb_typeof(x) <> 'string') then
    return false;
  end if;
  select coalesce(array_agg(x order by x), '{}') into v_req from jsonb_array_elements_text(p -> 'required_sources') x;
  select coalesce(array_agg(x order by x), '{}') into v_opt from jsonb_array_elements_text(p -> 'optional_sources') x;
  if cardinality(v_req) < 1 or v_req && v_opt
     or (select array_agg(x order by x) from unnest(v_req || v_opt) x) is distinct from v_keys
     or v_req is distinct from (select coalesce(array_agg(k2 order by k2), '{}') from jsonb_each(p -> 'source_weights') e(k2, v2)
                                where (v2 ->> 'required')::boolean) then
    return false;
  end if;
  -- bands: 0 < medium < high < critical <= 100; accumulated 0 < medium < high <= 100
  b := p -> 'band_thresholds';
  ba := b -> 'accumulated';
  if jsonb_typeof(b) <> 'object' or jsonb_typeof(b -> 'medium') <> 'number' or jsonb_typeof(b -> 'high') <> 'number'
     or jsonb_typeof(b -> 'critical') <> 'number' or jsonb_typeof(ba) <> 'object'
     or jsonb_typeof(ba -> 'medium') <> 'number' or jsonb_typeof(ba -> 'high') <> 'number'
     or (select count(*) from jsonb_object_keys(b)) <> 4 then
    return false;
  end if;
  if not ((b ->> 'medium')::numeric > 0 and (b ->> 'medium')::numeric < (b ->> 'high')::numeric
          and (b ->> 'high')::numeric < (b ->> 'critical')::numeric and (b ->> 'critical')::numeric <= 100
          and (ba ->> 'medium')::numeric > 0 and (ba ->> 'medium')::numeric < (ba ->> 'high')::numeric
          and (ba ->> 'high')::numeric <= 100) then
    return false;
  end if;
  -- temporal: half-life in (0, 365] and identical in both places; optional parameters in range
  t := p -> 'temporal';
  if jsonb_typeof(p -> 'half_life_days') <> 'number' or jsonb_typeof(t) <> 'object'
     or jsonb_typeof(t -> 'half_life_days') <> 'number'
     or (p ->> 'half_life_days')::numeric <= 0 or (p ->> 'half_life_days')::numeric > 365
     or (t ->> 'half_life_days')::numeric <> (p ->> 'half_life_days')::numeric
     or (t ? 'gain' and (jsonb_typeof(t -> 'gain') <> 'number' or (t ->> 'gain')::numeric not between 0 and 1))
     or (t ? 'evidence_floor' and (jsonb_typeof(t -> 'evidence_floor') <> 'number'
                                   or (t ->> 'evidence_floor')::numeric not between 0 and 100))
     or (t ? 'max_gap_days' and (jsonb_typeof(t -> 'max_gap_days') <> 'number'
                                 or (t ->> 'max_gap_days')::numeric not between 1 and 365)) then
    return false;
  end if;
  -- normalization artifact pinned by version + sha256; UEBA weights in [0,1]; coverage in (0,1]
  if jsonb_typeof(p -> 'normalization') <> 'object' or jsonb_typeof(p -> 'normalization' -> 'version') <> 'string'
     or not coalesce(p -> 'normalization' ->> 'sha256' ~ '^[0-9a-f]{64}$', false)
     or jsonb_typeof(p -> 'ueba_metric_weights') <> 'object'
     or jsonb_typeof(p -> 'ueba_metric_weights' -> 'group_weights') <> 'object'
     or exists (select 1 from jsonb_each(p -> 'ueba_metric_weights' -> 'group_weights') g(gk, gv)
                where jsonb_typeof(gv) <> 'number' or (gv #>> '{}')::numeric not between 0 and 1)
     or jsonb_typeof(p -> 'ueba_metric_weights' -> 'k') <> 'number' or (p -> 'ueba_metric_weights' ->> 'k')::numeric <= 0
     or jsonb_typeof(p -> 'corroboration') <> 'object'
     or jsonb_typeof(p -> 'coverage') <> 'object'
     or jsonb_typeof(p -> 'coverage' -> 'min_required_coverage') <> 'number'
     or (p -> 'coverage' ->> 'min_required_coverage')::numeric <= 0
     or (p -> 'coverage' ->> 'min_required_coverage')::numeric > 1 then
    return false;
  end if;
  return true;
exception when others then
  return false;
end;
$$;

create table if not exists public.risk_config_candidates (
  candidate_version        text primary key check (candidate_version ~ '^cand_[a-z0-9][a-z0-9_.-]{1,58}$'),
  parent_version           text not null references public.risk_scoring_config(scoring_version),
  config                   jsonb not null,
  config_sha256            text not null,
  python_config_sha256     text not null check (python_config_sha256 ~ '^[0-9a-f]{64}$'),
  changes                  jsonb not null check (jsonb_typeof(changes) = 'array'),
  justification            jsonb not null,
  feedback_source          text not null check (feedback_source in ('simulated_offline', 'operational')),
  eligible_feedback_count  integer not null check (eligible_feedback_count >= 0),
  feedback_cutoff          timestamptz not null,
  partition_version        text not null check (char_length(partition_version) between 1 and 128),
  evaluation               jsonb not null,
  evaluation_sha256        text not null,
  evaluation_criteria      jsonb not null,
  evaluation_passed        boolean not null,
  recommendation           text not null check (recommendation in ('do_not_promote', 'research_only', 'eligible_for_review')),
  provenance               jsonb not null,
  limitations              jsonb not null check (jsonb_typeof(limitations) = 'array' and jsonb_array_length(limitations) > 0),
  created_by               text not null,
  created_at               timestamptz not null default now(),
  constraint rcc_config_valid check (public.aura_config_valid(config)),
  constraint rcc_evaluation_keys check (evaluation ?& array['baseline', 'candidate', 'partition', 'criteria_results', 'seeds']),
  constraint rcc_provenance_keys check (provenance ?& array['script', 'script_sha256', 'seed', 'dataset_manifest_sha256']),
  constraint rcc_simulated_never_eligible check (feedback_source = 'operational' or recommendation <> 'eligible_for_review'),
  constraint rcc_eligible_needs_pass check (recommendation <> 'eligible_for_review' or evaluation_passed),
  constraint rcc_config_hash_unique unique (config_sha256)
);

create table if not exists public.candidate_reviews (
  id                 uuid primary key default gen_random_uuid(),
  candidate_version  text not null references public.risk_config_candidates(candidate_version),
  config_sha256      text not null,
  evaluation_sha256  text not null,
  reviewer_id        uuid not null,
  decision           text not null check (decision in ('approve_for_release_consideration', 'reject')),
  rationale          text not null check (public.aura_text_ok(rationale, 20, 4000)),
  created_at         timestamptz not null default now(),
  constraint cr_one_per_reviewer unique (candidate_version, reviewer_id)
);

create or replace function public.aura_candidate_before_insert()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  if exists (select 1 from public.risk_scoring_config c where c.scoring_version = new.candidate_version) then
    raise exception 'candidate version % collides with a scoring version', new.candidate_version using errcode = '23514';
  end if;
  new.config := public.aura_config_canonical(new.config);
  new.config_sha256 := public.aura_sha256_jsonb(new.config);           -- computed, never supplied
  new.evaluation_sha256 := public.aura_sha256_jsonb(new.evaluation);
  -- the offline pipeline computes the same hash independently (Python jsonb canonicalisation); they must agree
  if new.python_config_sha256 is distinct from new.config_sha256 then
    raise exception 'configuration hash mismatch: the pipeline hash does not match the database hash' using errcode = '23514';
  end if;
  if exists (select 1 from public.risk_scoring_config c
             where public.aura_sha256_jsonb(public.aura_config_row_content(c)) = new.config_sha256) then
    raise exception 'candidate content is identical to a published configuration' using errcode = '23514';
  end if;
  new.created_by := public.aura_audit_actor();
  new.created_at := now();
  return new;
end;
$$;

drop trigger if exists trg_rcc_before_insert on public.risk_config_candidates;
create trigger trg_rcc_before_insert before insert on public.risk_config_candidates
  for each row execute function public.aura_candidate_before_insert();

create or replace function public.aura_candidate_review_before_insert()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare c public.risk_config_candidates;
begin
  select * into c from public.risk_config_candidates where candidate_version = new.candidate_version;
  -- the review is bound to the exact immutable content and evaluation
  new.config_sha256 := c.config_sha256;
  new.evaluation_sha256 := c.evaluation_sha256;
  new.created_at := now();
  return new;
end;
$$;

drop trigger if exists trg_cr_before_insert on public.candidate_reviews;
create trigger trg_cr_before_insert before insert on public.candidate_reviews
  for each row execute function public.aura_candidate_review_before_insert();

-- review status: any rejection is a veto; approval needs >= 1 approval and no rejection
create or replace function public.aura_candidate_review_status(p_version text)
returns text
language sql stable security definer
set search_path = public, pg_temp
as $$
  select case
    when exists (select 1 from public.candidate_reviews r where r.candidate_version = p_version and r.decision = 'reject')
      then 'rejected'
    when exists (select 1 from public.candidate_reviews r where r.candidate_version = p_version
                 and r.decision = 'approve_for_release_consideration') then 'approved_for_release_consideration'
    else 'unreviewed' end;
$$;

-- Phase 9b freezes publication: no role (authenticated, service_role, owner) may add a scoring configuration.
-- This covers candidates, renamed candidates and modified copies alike; risk_v1.0 stays the only release path.
-- Lifting the freeze requires a separately approved migration that drops trg_rsc_frozen.
create or replace function public.aura_block_config_publication()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  raise exception 'scoring configuration publication is frozen in Phase 9b (risk_v1.0 preserved); '
                  'a separately approved migration is required' using errcode = '42501';
end;
$$;

drop trigger if exists trg_rsc_candidate_release on public.risk_scoring_config;
drop trigger if exists trg_rsc_frozen on public.risk_scoring_config;
create trigger trg_rsc_frozen before insert on public.risk_scoring_config
  for each row execute function public.aura_block_config_publication();

-- ---------------------------------------------------------------------
-- 8. immutability / truncate protection
-- ---------------------------------------------------------------------
create or replace function public.aura_block_governance_mutation()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  raise exception '% rows are immutable (% not permitted)', tg_table_name, tg_op using errcode = '42501';
end;
$$;

do $$
declare t text;
begin
  -- no employee data -> UPDATE and DELETE blocked
  foreach t in array array['risk_config_candidates', 'candidate_reviews', 'security_action_templates'] loop
    execute format('drop trigger if exists trg_%s_immutable on public.%I', t, t);
    execute format('create trigger trg_%s_immutable before update or delete on public.%I '
                   'for each row execute function public.aura_block_governance_mutation()', t, t);
  end loop;
  -- employee-linked, append-only: UPDATE blocked; DELETE only via the employee erasure cascade (no grant)
  foreach t in array array['decision_reviews', 'decision_resolutions', 'decision_events', 'alert_status_events',
                           'urgent_review_requests', 'security_action_events'] loop
    execute format('drop trigger if exists trg_%s_immutable on public.%I', t, t);
    execute format('create trigger trg_%s_immutable before update on public.%I '
                   'for each row execute function public.aura_block_governance_mutation()', t, t);
  end loop;
  foreach t in array array['risk_config_candidates', 'candidate_reviews', 'security_action_templates',
                           'decision_reviews', 'decision_resolutions', 'decision_events', 'alert_status_events',
                           'urgent_review_requests', 'security_action_events', 'alert_decisions',
                           'decision_disagreements', 'security_actions'] loop
    execute format('drop trigger if exists trg_%s_no_truncate on public.%I', t, t);
    execute format('create trigger trg_%s_no_truncate before truncate on public.%I '
                   'for each statement execute function public.aura_block_governance_mutation()', t, t);
  end loop;
end $$;

-- ---------------------------------------------------------------------
-- 9. analyst_feedback link (feedback rows are written only when a decision takes effect)
-- ---------------------------------------------------------------------
alter table public.analyst_feedback add column if not exists decision_id uuid;
do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'af_decision_fk') then
    alter table public.analyst_feedback
      add constraint af_decision_fk foreign key (decision_id) references public.alert_decisions(id) on delete cascade;
  end if;
end $$;
create index if not exists idx_af_decision on public.analyst_feedback (decision_id);
-- new feedback rows must come from a decision taking effect; pre-009 rows are kept (NOT VALID) and are never
-- learning labels (eligibility reads alert_decisions, not analyst_feedback)
do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'af_decision_required') then
    alter table public.analyst_feedback add constraint af_decision_required check (decision_id is not null) not valid;
  end if;
end $$;

-- ---------------------------------------------------------------------
-- 10. authoritative eligibility (labels as of a point in time)
--   eligible decision at time T: it had become effective before T and had not been superseded by T.
--   pending / rejected / disputed / withdrawn decisions never were effective (effective_from NULL).
--   outcome, reason and rationale come from the resolution when the decision was resolved.
--   label: true_positive -> 1; false_positive / benign_explained -> 0; needs_more_information -> NULL.
-- ---------------------------------------------------------------------
create or replace function public.aura_decision_label_at(p_alert_id uuid, p_at timestamptz)
returns table (decision_id uuid, outcome text, reason_code text, rationale text, label smallint,
               effective_from timestamptz, final_source text)
language sql stable security definer
set search_path = public, pg_temp
as $$
  select d.id,
         coalesce(rs.final_outcome, d.outcome),
         coalesce(rs.reason_code, d.reason_code),
         coalesce(rs.rationale, d.rationale),
         case coalesce(rs.final_outcome, d.outcome)
           when 'true_positive' then 1::smallint
           when 'false_positive' then 0::smallint
           when 'benign_explained' then 0::smallint
           else null end,
         d.effective_from,
         case when rs.id is not null then 'resolution' when d.decision_kind = 'two_person' then 'confirmation'
              else 'routine' end
  from public.alert_decisions d
  left join public.decision_disagreements dd on dd.decision_id = d.id
  left join public.decision_resolutions rs on rs.id = dd.resolution_id
  where d.alert_id = p_alert_id
    and p_at is not null
    and d.effective_from is not null and d.effective_from < p_at
    and (d.effective_until is null or d.effective_until > p_at)
  order by d.effective_from desc, d.id
  limit 1;
$$;

-- was a two-person decision outstanding (pending or disputed) at time T?
create or replace function public.aura_decision_outstanding_at(d public.alert_decisions, p_at timestamptz)
returns boolean
language sql immutable
set search_path = public, pg_temp
as $$
  select coalesce(d.decision_kind = 'two_person' and d.created_at < p_at
    and coalesce(coalesce(d.effective_from,
                          case when d.state in ('pending_confirmation', 'disputed') then null else d.state_changed_at end)
                 > p_at, true), false);
$$;

-- THE learning-eligibility policy (one sample per employee-day, across alerts and detection versions).
-- status: eligible | no_alert | outstanding_review | no_effective_decision | partially_reviewed |
--         needs_more_information | conflict.  label is non-NULL only when status = 'eligible'.
create or replace function public.aura_employee_day_label_at(p_employee_id uuid, p_activity_date date, p_at timestamptz)
returns table (status text, label smallint, outcome text, reason_code text, rationale text, decision_ids uuid[],
               alert_ids uuid[], n_alerts integer, n_decided integer, effective_from timestamptz, final_source text)
language sql stable security definer
set search_path = public, pg_temp
as $$
  with al as (
    select distinct a.id
    from public.alerts a
    join public.detection_results dr on dr.id = a.detection_id and dr.employee_id = a.employee_id
    where a.employee_id = p_employee_id and dr.activity_date = p_activity_date
      and p_at is not null and a.created_at < p_at),
  lb as (
    select al.id as alert_id, l.*
    from al cross join lateral public.aura_decision_label_at(al.id, p_at) l),
  agg as (
    select (select count(*) from al)::int as n_alerts,
           (select count(*) from lb)::int as n_decided,
           (select count(*) from lb where lb.label is null)::int as n_nmi,
           (select count(distinct lb.label) from lb where lb.label is not null)::int as n_distinct,
           exists (select 1 from public.alert_decisions d join al on al.id = d.alert_id
                   where public.aura_decision_outstanding_at(d, p_at)) as outstanding,
           (select array_agg(lb.decision_id order by lb.effective_from desc, lb.decision_id) from lb) as decision_ids,
           (select array_agg(al.id order by al.id) from al) as alert_ids),
  latest as (select * from lb order by lb.effective_from desc, lb.decision_id limit 1),
  st as (
    select agg.*, case
             when agg.n_alerts = 0 then 'no_alert'
             when agg.outstanding then 'outstanding_review'
             when agg.n_decided = 0 then 'no_effective_decision'
             when agg.n_decided < agg.n_alerts then 'partially_reviewed'
             when agg.n_nmi > 0 then 'needs_more_information'
             when agg.n_distinct > 1 then 'conflict'
             else 'eligible' end as status
    from agg)
  select st.status,
         case when st.status = 'eligible' then latest.label end,
         case when st.status = 'eligible' then latest.outcome end,
         case when st.status = 'eligible' then latest.reason_code end,
         case when st.status = 'eligible' then latest.rationale end,
         coalesce(st.decision_ids, '{}'), coalesce(st.alert_ids, '{}'), st.n_alerts, st.n_decided,
         case when st.status = 'eligible' then latest.effective_from end,
         case when st.status = 'eligible' then latest.final_source end
  from st left join latest on true;
$$;

-- ---------------------------------------------------------------------
-- 11. internal helpers used by the RPCs
-- ---------------------------------------------------------------------
create or replace function public.aura_alert_assessment(p_alert public.alerts)
returns uuid
language sql stable security definer
set search_path = public, pg_temp
as $$
  select coalesce(p_alert.risk_assessment_id,
                  (select ra.id from public.risk_assessments ra
                    where ra.detection_id = p_alert.detection_id and ra.employee_id = p_alert.employee_id
                    order by ra.created_at desc, ra.id limit 1));
$$;

-- evidence snapshot: validates every reference against the alert context and records artifact versions.
-- Raises 23514 for an unknown, foreign or unrelated reference.
create or replace function public.aura_evidence_snapshot(p_alert public.alerts, p_ra uuid, p_refs jsonb)
returns jsonb
language plpgsql stable security definer
set search_path = public, pg_temp
as $$
declare
  r        jsonb;
  v_type   text;
  v_id     text;
  v_entry  jsonb;
  v_phase  text;
  det_time jsonb := '[]'::jsonb;
  retro    jsonb := '[]'::jsonb;
  v_ra     public.risk_assessments;
  v_det    public.detection_results;
begin
  select * into v_ra from public.risk_assessments where id = p_ra;
  select * into v_det from public.detection_results where id = p_alert.detection_id;
  for r in select * from jsonb_array_elements(coalesce(p_refs, '[]'::jsonb)) loop
    v_type := r ->> 'type';
    v_id := r ->> 'id';
    v_entry := null;
    v_phase := 'detection_time';
    if v_type = 'risk_assessment' then
      select jsonb_build_object('type', v_type, 'id', x.id, 'scoring_version', x.scoring_version,
                                'model_version', x.model_version, 'feature_extraction_version',
                                x.feature_extraction_version, 'daily_score', x.daily_score,
                                'accumulated_score', x.accumulated_score, 'risk_band', x.risk_band,
                                'digest', public.aura_row_digest(to_jsonb(x)))
        into v_entry from public.risk_assessments x
       where x.id::text = v_id and x.employee_id = p_alert.employee_id and x.detection_id = p_alert.detection_id;
    elsif v_type = 'detection' then
      select jsonb_build_object('type', v_type, 'id', x.id, 'model_version', x.model_version,
                                'threshold_version', x.threshold_version, 'xgboost_score', x.xgboost_score,
                                'classification', x.classification, 'digest', public.aura_row_digest(to_jsonb(x)))
        into v_entry from public.detection_results x
       where x.id::text = v_id and x.employee_id = p_alert.employee_id and x.id = p_alert.detection_id;
    elsif v_type = 'daily_features' then
      select jsonb_build_object('type', v_type, 'id', f.id::text, 'feature_extraction_version',
                                f.feature_extraction_version, 'activity_date', f.activity_date,
                                'digest', public.aura_row_digest(to_jsonb(f)))
        into v_entry from public.daily_activity_features f
        join public.detection_results x on x.daily_feature_id = f.id and x.id = p_alert.detection_id
       where f.id::text = v_id and f.employee_id = p_alert.employee_id;
    elsif v_type = 'agent_result' then
      select jsonb_build_object('type', v_type, 'id', x.id, 'agent_name', x.agent_name,
                                'agent_version', x.agent_version, 'schema_version', x.schema_version,
                                'status', x.status, 'risk_assessment_id', x.risk_assessment_id,
                                'digest', public.aura_row_digest(to_jsonb(x)))
        into v_entry from public.agent_results x
       where x.id::text = v_id and x.employee_id = p_alert.employee_id and x.risk_assessment_id = p_ra;
    elsif v_type = 'timeline' then
      select jsonb_build_object('type', v_type, 'id', t.id, 'mode', t.mode, 'cutoff', t.cutoff,
                                'builder_version', t.builder_version, 'sequence_rules_version',
                                t.sequence_rules_version, 'index_version', t.index_version, 'timeline_key', t.timeline_key,
                                'digest', public.aura_row_digest(to_jsonb(t))),
             t.mode
        into v_entry, v_phase from public.investigation_timelines t
       where t.id::text = v_id and t.employee_id = p_alert.employee_id
         and (t.alert_id = p_alert.id or (p_ra is not null and t.risk_assessment_id = p_ra));
    elsif v_type = 'attack_mapping' then
      select jsonb_build_object('type', v_type, 'id', m.id, 'technique_id', m.technique_id,
                                'attack_version', m.attack_version, 'mapping_rule_version', m.mapping_rule_version,
                                'mapping_table_version', m.mapping_table_version, 'status', m.status,
                                'phase', m.phase, 'timeline_mode', t.mode, 'digest', public.aura_row_digest(to_jsonb(m))),
             case when t.mode = 'retrospective' or coalesce(m.post_assessment_context, false) then 'retrospective'
                  else 'detection_time' end
        into v_entry, v_phase from public.attack_mappings m
        join public.investigation_timelines t on t.id = m.timeline_id and t.employee_id = m.employee_id
       where m.id::text = v_id and m.employee_id = p_alert.employee_id
         and (t.alert_id = p_alert.id or (p_ra is not null and t.risk_assessment_id = p_ra));
    elsif v_type = 'security_recommendation' then
      select jsonb_build_object('type', v_type, 'id', s.id, 'recommendation_id', s.recommendation_id,
                                'rule_version', s.rule_version, 'kb_version', s.kb_version,
                                'control_id', s.control_id, 'timeline_mode', t.mode,
                                'digest', public.aura_row_digest(to_jsonb(s))),
             t.mode
        into v_entry, v_phase from public.security_recommendations s
        join public.investigation_timelines t on t.id = s.timeline_id and t.employee_id = s.employee_id
       where s.id::text = v_id and s.employee_id = p_alert.employee_id
         and (t.alert_id = p_alert.id or (p_ra is not null and t.risk_assessment_id = p_ra));
    end if;
    if v_entry is null then
      raise exception 'evidence reference %:% does not exist or does not belong to this alert''s context', v_type, v_id
        using errcode = '23514';
    end if;
    if v_phase = 'retrospective' then
      retro := retro || jsonb_build_array(v_entry);
    else
      det_time := det_time || jsonb_build_array(v_entry);
    end if;
  end loop;
  return jsonb_build_object(
    'alert', jsonb_build_object('id', p_alert.id, 'detection_id', p_alert.detection_id,
                                'risk_score', p_alert.risk_score, 'risk_assessment_id', p_alert.risk_assessment_id,
                                'risk_scoring_version', p_alert.risk_scoring_version),
    'assessment', case when v_ra.id is null then null else jsonb_build_object(
                    'id', v_ra.id, 'scoring_version', v_ra.scoring_version, 'model_version', v_ra.model_version,
                    'feature_extraction_version', v_ra.feature_extraction_version, 'daily_score', v_ra.daily_score,
                    'accumulated_score', v_ra.accumulated_score, 'risk_band', v_ra.risk_band,
                    'assessment_status', v_ra.assessment_status, 'digest', public.aura_row_digest(to_jsonb(v_ra))) end,
    -- the alert's detection is always bound (version + content digest), referenced or not
    'detection', case when v_det.id is null then null else jsonb_build_object(
                   'id', v_det.id, 'model_version', v_det.model_version, 'threshold_version', v_det.threshold_version,
                   'feature_extraction_version', v_det.feature_extraction_version, 'activity_date', v_det.activity_date,
                   'digest', public.aura_row_digest(to_jsonb(v_det))) end,
    'detection_time_evidence', det_time,
    'retrospective_evidence', retro);
end;
$$;

-- status change from inside an RPC; logs the event with its rationale
create or replace function public.aura_apply_status(p_alert_id uuid, p_from text, p_to text, p_app text,
                                                    p_actor uuid, p_via text, p_decision uuid, p_rationale text)
returns timestamptz
language plpgsql security definer
set search_path = public, pg_temp
as $$
declare v_ts timestamptz; v_emp uuid;
begin
  if p_to is null or p_to = p_from then
    select updated_at into v_ts from public.alerts where id = p_alert_id;
    return v_ts;
  end if;
  if not public.aura_transition_allowed(p_from, p_to, p_app) then
    raise exception 'alert status transition % -> % is not allowed for role %', p_from, p_to, p_app
      using errcode = '23514';
  end if;
  update public.alerts set status = p_to where id = p_alert_id and status = p_from
  returning updated_at, employee_id into v_ts, v_emp;
  if v_ts is null then
    raise exception 'alert % changed concurrently', p_alert_id using errcode = 'AU412';
  end if;
  insert into public.alert_status_events(alert_id, employee_id, from_status, to_status, actor_id, actor_role, via,
                                         decision_id, rationale)
  values (p_alert_id, v_emp, p_from, p_to, p_actor, p_app, p_via, p_decision, p_rationale);
  return v_ts;
end;
$$;

create or replace function public.aura_audit_event(p_action text, p_type text, p_id text, p_details jsonb)
returns void
language sql security definer
set search_path = public, pg_temp
as $$
  insert into public.audit_logs(actor, action, resource_type, resource_id, details)
  values (public.aura_audit_actor(), p_action, p_type, p_id, coalesce(p_details, '{}'::jsonb));
$$;

create or replace function public.aura_decision_event(d public.alert_decisions, p_event text, p_actor uuid,
                                                      p_role text, p_rationale text, p_details jsonb)
returns void
language sql security definer
set search_path = public, pg_temp
as $$
  insert into public.decision_events(decision_id, employee_id, alert_id, event, actor_id, actor_role, rationale, details)
  values (d.id, d.employee_id, d.alert_id, p_event, p_actor, p_role, p_rationale, coalesce(p_details, '{}'::jsonb));
$$;

-- retire the current effective decision (if any) in favour of p_new; refuses if the head moved
create or replace function public.aura_retire_head(p_alert_id uuid, p_expected uuid, p_new uuid, p_actor uuid,
                                                   p_role text)
returns void
language plpgsql security definer
set search_path = public, pg_temp
as $$
declare h public.alert_decisions;
begin
  select * into h from public.alert_decisions
   where alert_id = p_alert_id and state in ('effective', 'confirmed', 'resolved') for update;
  if h.id is distinct from p_expected then
    raise exception 'the current decision for this alert changed; review again' using errcode = 'AU412';
  end if;
  if h.id is not null then
    update public.alert_decisions set state = 'superseded', superseded_by = p_new where id = h.id;
    select * into h from public.alert_decisions where id = h.id;
    perform public.aura_decision_event(h, 'superseded', p_actor, p_role, null, jsonb_build_object('superseded_by', p_new));
  end if;
end;
$$;

-- ---------------------------------------------------------------------
-- 12. RPCs
-- ---------------------------------------------------------------------

-- 12.1 submit a structured decision
create or replace function public.aura_submit_decision(
  p_alert_id            uuid,
  p_expected_updated_at timestamptz,
  p_outcome             text,
  p_reason_code         text,
  p_rationale           text,
  p_target_status       text default null,
  p_evidence_refs       jsonb default '[]'::jsonb,
  p_supersedes          uuid default null,
  p_idempotency_key     text default null)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  me        record;
  a         public.alerts;
  v_kind    text;
  v_ra      uuid;
  v_refs    jsonb := public.aura_normalize_refs(p_evidence_refs);
  v_snap    jsonb;
  v_from    text;
  v_ts      timestamptz;
  v_dataset text;
  v_head    public.alert_decisions;
  v_pend    public.alert_decisions;
  v_dec     public.alert_decisions;
  v_state   text;
  v_new_id  uuid := gen_random_uuid();
  v_retires uuid;
  v_req     text;
begin
  select * into me from public.aura_rpc_caller(array['analyst', 'senior_analyst', 'admin']);
  if v_refs is null then
    raise exception 'evidence_refs must be an array of up to 50 {type, id} objects of known types' using errcode = '23514';
  end if;
  v_req := public.aura_sha256_jsonb(jsonb_build_object(
    'alert_id', p_alert_id, 'outcome', p_outcome, 'reason_code', p_reason_code, 'rationale', btrim(coalesce(p_rationale, '')),
    'target_status', p_target_status, 'evidence_refs', v_refs, 'supersedes', p_supersedes));

  -- (1) idempotency: serialise identical keys; replay only after a FRESH authorisation check
  if p_idempotency_key is not null then
    if p_idempotency_key !~ '^[A-Za-z0-9_.:-]{8,80}$' then
      raise exception 'malformed idempotency key' using errcode = '23514';
    end if;
    perform pg_advisory_xact_lock(hashtextextended('aura_decision:' || me.uid::text || ':' || p_idempotency_key, 0));
    select * into v_dec from public.alert_decisions where proposed_by = me.uid and idempotency_key = p_idempotency_key;
    if found then
      if not public.aura_uid_can_access_employee(me.uid, v_dec.employee_id) then
        raise exception 'not authorised' using errcode = '42501';
      end if;
      if v_dec.request_sha256 is distinct from v_req then
        raise exception 'idempotency key reused with different content' using errcode = 'AU409';
      end if;
      return jsonb_build_object('decision_id', v_dec.id, 'state', v_dec.state, 'content_hash', v_dec.content_hash,
                                'decision_kind', v_dec.decision_kind, 'replayed', true,
                                'alert_status', (select status from public.alerts where id = v_dec.alert_id),
                                'alert_updated_at', (select updated_at from public.alerts where id = v_dec.alert_id));
    end if;
  end if;

  if p_expected_updated_at is null then
    raise exception 'expected alert updated_at (ETag) is required' using errcode = 'AU428';
  end if;
  if not public.aura_reason_code_valid(p_outcome, p_reason_code) then
    raise exception 'reason code % is not valid for outcome %', p_reason_code, p_outcome using errcode = '23514';
  end if;
  if not public.aura_text_ok(p_rationale, 20, 4000) then
    raise exception 'a written rationale of 20-4000 characters is required' using errcode = '23514';
  end if;
  v_kind := public.aura_decision_kind(p_outcome, p_target_status);
  if v_kind is null then
    raise exception 'outcome % cannot lead to status %', p_outcome, coalesce(p_target_status, '(none)')
      using errcode = '23514';
  end if;

  -- (2) alert row
  select * into a from public.alerts where id = p_alert_id for update;
  if not found or not public.aura_uid_can_access_employee(me.uid, a.employee_id) then
    raise exception 'alert not found or not authorised' using errcode = '42501';
  end if;
  if a.updated_at is distinct from p_expected_updated_at then
    raise exception 'alert changed since it was read' using errcode = 'AU412';
  end if;
  if not coalesce(a.status in ('open', 'under_review', 'escalated'), false) then
    raise exception 'alert is %; a senior analyst must reopen it before a new decision', a.status using errcode = 'AU409';
  end if;

  -- (3) decision rows (head and outstanding), ascending id
  perform 1 from public.alert_decisions where alert_id = a.id
     and state in ('effective', 'confirmed', 'resolved', 'pending_confirmation', 'disputed') order by id for update;
  select * into v_head from public.alert_decisions where alert_id = a.id and state in ('effective', 'confirmed', 'resolved');
  select * into v_pend from public.alert_decisions where alert_id = a.id and state in ('pending_confirmation', 'disputed');
  if v_pend.id is not null then
    if v_pend.state = 'disputed' then
      raise exception 'an unresolved disagreement exists for this alert' using errcode = 'AU409';
    end if;
    -- only an edit of the pending decision, by its proposer
    if p_supersedes is distinct from v_pend.id then
      raise exception 'a decision is already pending confirmation for this alert' using errcode = 'AU409';
    end if;
    if v_pend.proposed_by <> me.uid then
      raise exception 'only the proposer may edit a pending decision' using errcode = '42501';
    end if;
    v_retires := v_pend.retires_decision_id;
    if v_retires is distinct from v_head.id then
      raise exception 'the current decision for this alert changed; review again' using errcode = 'AU412';
    end if;
  else
    -- a new decision must name the current effective decision it replaces (no ambiguous chains)
    if p_supersedes is distinct from v_head.id then
      raise exception 'supersedes must name the current decision of this alert (%)', coalesce(v_head.id::text, 'none')
        using errcode = 'AU409';
    end if;
    v_retires := v_head.id;
  end if;

  select e.source_dataset into v_dataset from public.employees e where e.id = a.employee_id;
  v_ra := public.aura_alert_assessment(a);
  v_from := a.status;
  if v_from = 'open' and coalesce(p_target_status, '') <> 'dismissed' then
    v_ts := public.aura_apply_status(a.id, 'open', 'under_review', me.app_role, me.uid, 'decision', null, null);
    v_from := 'under_review';
    select * into a from public.alerts where id = p_alert_id;
  end if;
  v_snap := public.aura_evidence_snapshot(a, v_ra, v_refs);
  if v_kind = 'two_person' and not public.aura_evidence_sufficient(v_snap) then
    raise exception 'a consequential decision needs at least two evidence references, including detection-time '
                    'risk-assessment, detection or daily-feature evidence' using errcode = '23514';
  end if;

  if v_kind = 'routine' then
    if p_target_status is not null and not public.aura_transition_allowed(v_from, p_target_status, me.app_role) then
      raise exception 'alert status transition % -> % is not allowed', v_from, p_target_status using errcode = '23514';
    end if;
    v_state := 'effective';
  else
    if not public.aura_transition_allowed(v_from, p_target_status, 'senior_analyst') then
      raise exception 'alert status transition % -> % is not allowed', v_from, p_target_status using errcode = '23514';
    end if;
    v_state := 'pending_confirmation';
  end if;

  if v_pend.id is not null then
    update public.alert_decisions set state = 'superseded', superseded_by = v_new_id where id = v_pend.id;
    select * into v_pend from public.alert_decisions where id = v_pend.id;
    perform public.aura_decision_event(v_pend, 'superseded', me.uid, me.app_role, null,
                                       jsonb_build_object('superseded_by', v_new_id, 'reason', 'edited'));
  end if;
  if v_state = 'effective' then
    perform public.aura_retire_head(a.id, v_retires, v_new_id, me.uid, me.app_role);
  end if;

  insert into public.alert_decisions(id, alert_id, employee_id, source_dataset, risk_assessment_id, scoring_version,
      outcome, reason_code, rationale, target_status, decision_kind, alert_status_at_submit, evidence_refs,
      evidence_snapshot, evidence_sha256, supersedes_id, retires_decision_id, proposed_by, proposer_role,
      idempotency_key, request_sha256, content_hash, state)
  values (v_new_id, a.id, a.employee_id, v_dataset, v_ra,
      (select scoring_version from public.risk_assessments where id = v_ra),
      p_outcome, p_reason_code, btrim(p_rationale), p_target_status, v_kind, v_from, v_refs,
      v_snap, repeat('0', 64), p_supersedes, v_retires, me.uid, me.app_role, p_idempotency_key, v_req,
      repeat('0', 64), v_state)
  returning * into v_dec;
  perform public.aura_decision_event(v_dec, case when v_pend.id is not null then 'edited' else 'submitted' end,
                                     me.uid, me.app_role, v_dec.rationale,
                                     jsonb_build_object('state', v_state, 'content_hash', v_dec.content_hash));

  if v_state = 'effective' then
    v_ts := public.aura_apply_status(a.id, v_from, p_target_status, me.app_role, me.uid, 'decision', v_dec.id,
                                     v_dec.rationale);
    insert into public.analyst_feedback(alert_id, analyst_id, review_outcome, review_notes, decision_id)
    values (a.id, me.uid::text, p_outcome, left(v_dec.rationale, 4000), v_dec.id);
  else
    select updated_at into v_ts from public.alerts where id = a.id;
  end if;

  perform public.aura_audit_event('decision_submitted', 'alert_decisions', v_dec.id::text,
    jsonb_build_object('alert_id', a.id, 'employee_id', a.employee_id, 'outcome', p_outcome,
                       'reason_code', p_reason_code, 'target_status', p_target_status, 'kind', v_kind,
                       'state', v_state, 'supersedes', p_supersedes, 'content_hash', v_dec.content_hash,
                       'evidence_sha256', v_dec.evidence_sha256));

  return jsonb_build_object('decision_id', v_dec.id, 'state', v_state, 'content_hash', v_dec.content_hash,
                            'evidence_sha256', v_dec.evidence_sha256, 'decision_kind', v_kind, 'replayed', false,
                            'alert_status', (select status from public.alerts where id = a.id),
                            'alert_updated_at', v_ts);
end;
$$;

-- 12.2 independent second-person review
create or replace function public.aura_review_decision(
  p_decision_id          uuid,
  p_decision_hash        text,
  p_verdict              text,
  p_reason_code          text,
  p_rationale            text,
  p_alternative_outcome  text default null,
  p_alternative_target   text default null)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  me       record;
  v_alert  uuid;
  d        public.alert_decisions;
  a        public.alerts;
  v_snap   jsonb;
  v_rev    public.decision_reviews;
  v_dis    uuid;
  v_ts     timestamptz;
begin
  select * into me from public.aura_rpc_caller(array['senior_analyst', 'admin']);
  if not coalesce(p_verdict in ('confirm', 'reject', 'disagree'), false) then
    raise exception 'verdict must be confirm, reject or disagree' using errcode = '23514';
  end if;
  if not public.aura_text_ok(p_rationale, 20, 4000) then
    raise exception 'a written rationale of 20-4000 characters is required' using errcode = '23514';
  end if;

  select alert_id into v_alert from public.alert_decisions where id = p_decision_id;
  if v_alert is null then
    raise exception 'decision not found or not authorised' using errcode = '42501';
  end if;
  -- lock order: alert, then decisions (ascending id)
  select * into a from public.alerts where id = v_alert for update;
  perform 1 from public.alert_decisions where alert_id = v_alert
     and (id = p_decision_id or state in ('effective', 'confirmed', 'resolved')) order by id for update;
  select * into d from public.alert_decisions where id = p_decision_id;
  if not public.aura_uid_can_access_employee(me.uid, d.employee_id) then
    raise exception 'decision not found or not authorised' using errcode = '42501';
  end if;
  if d.proposed_by = me.uid then
    raise exception 'a reviewer cannot review their own decision' using errcode = '42501';
  end if;
  if d.state is distinct from 'pending_confirmation' then
    raise exception 'decision is % (not pending confirmation)', d.state using errcode = 'AU409';
  end if;
  if p_decision_hash is distinct from d.content_hash then
    raise exception 'decision content changed; review the current version' using errcode = 'AU412';
  end if;
  v_snap := public.aura_evidence_snapshot(a, d.risk_assessment_id, d.evidence_refs);
  if public.aura_sha256_jsonb(v_snap) is distinct from d.evidence_sha256
     or a.status is distinct from d.alert_status_at_submit then
    raise exception 'evidence or alert status changed since the decision was proposed; a fresh review is required'
      using errcode = 'AU412';
  end if;

  if p_verdict = 'disagree' then
    if public.aura_decision_kind(p_alternative_outcome, p_alternative_target) is null then
      raise exception 'a disagreement must state a valid alternative outcome and status' using errcode = '23514';
    end if;
    if p_alternative_outcome = d.outcome and p_alternative_target is not distinct from d.target_status then
      raise exception 'the alternative position equals the proposal; use confirm' using errcode = '23514';
    end if;
    if not public.aura_reason_code_valid(p_alternative_outcome, p_reason_code) then
      raise exception 'reason code % is not valid for outcome %', p_reason_code, p_alternative_outcome using errcode = '23514';
    end if;
  elsif p_alternative_outcome is not null or p_alternative_target is not null then
    raise exception 'alternative positions are only recorded with verdict disagree' using errcode = '23514';
  end if;

  insert into public.decision_reviews(decision_id, employee_id, decision_hash, evidence_sha256, reviewer_id,
                                      reviewer_role, verdict, reason_code, rationale)
  values (d.id, d.employee_id, d.content_hash, d.evidence_sha256, me.uid, me.app_role, p_verdict, p_reason_code,
          btrim(p_rationale))
  returning * into v_rev;

  if p_verdict = 'confirm' then
    perform public.aura_retire_head(a.id, d.retires_decision_id, d.id, me.uid, me.app_role);
    update public.alert_decisions set state = 'confirmed' where id = d.id;
    v_ts := public.aura_apply_status(a.id, a.status, d.target_status, 'senior_analyst', me.uid, 'confirmation', d.id,
                                     v_rev.rationale);
    insert into public.analyst_feedback(alert_id, analyst_id, review_outcome, review_notes, decision_id)
    values (a.id, d.proposed_by::text, d.outcome, left(d.rationale, 4000), d.id);
  elsif p_verdict = 'reject' then
    update public.alert_decisions set state = 'rejected' where id = d.id;
    select updated_at into v_ts from public.alerts where id = a.id;
  else
    update public.alert_decisions set state = 'disputed' where id = d.id;
    insert into public.decision_disagreements(decision_id, review_id, employee_id, alert_id, proposer_id, reviewer_id,
        proposed_outcome, proposed_target, reviewer_outcome, reviewer_target, reviewer_reason, reason, evidence_sha256)
    values (d.id, v_rev.id, d.employee_id, d.alert_id, d.proposed_by, me.uid, d.outcome, d.target_status,
            p_alternative_outcome, p_alternative_target, p_reason_code, btrim(p_rationale), d.evidence_sha256)
    returning id into v_dis;
    select updated_at into v_ts from public.alerts where id = a.id;
  end if;
  select * into d from public.alert_decisions where id = d.id;
  perform public.aura_decision_event(d, case p_verdict when 'confirm' then 'confirmed' when 'reject' then 'rejected'
                                     else 'disputed' end, me.uid, me.app_role, v_rev.rationale,
                                     jsonb_build_object('review_id', v_rev.id, 'disagreement_id', v_dis));
  perform public.aura_audit_event('decision_reviewed', 'alert_decisions', d.id::text,
    jsonb_build_object('alert_id', d.alert_id, 'employee_id', d.employee_id, 'verdict', p_verdict,
                       'review_id', v_rev.id, 'disagreement_id', v_dis, 'decision_hash', d.content_hash));

  return jsonb_build_object('decision_id', d.id, 'review_id', v_rev.id, 'verdict', p_verdict,
                            'decision_state', d.state, 'disagreement_id', v_dis,
                            'alert_status', (select status from public.alerts where id = a.id),
                            'alert_updated_at', v_ts);
end;
$$;

-- 12.3 resolution by an independent third reviewer
create or replace function public.aura_resolve_disagreement(
  p_disagreement_id uuid,
  p_final_outcome   text,
  p_final_target    text,
  p_reason_code     text,
  p_rationale       text)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  me      record;
  v_alert uuid;
  dd      public.decision_disagreements;
  d       public.alert_decisions;
  a       public.alerts;
  v_kind  text;
  v_snap  jsonb;
  v_res   uuid;
  v_ts    timestamptz;
begin
  select * into me from public.aura_rpc_caller(array['senior_analyst', 'admin']);
  select alert_id into v_alert from public.decision_disagreements where id = p_disagreement_id;
  if v_alert is null then
    raise exception 'disagreement not found or not authorised' using errcode = '42501';
  end if;
  -- lock order: alert, decisions (ascending id), disagreement
  select * into a from public.alerts where id = v_alert for update;
  perform 1 from public.alert_decisions where alert_id = v_alert
     and (id = (select decision_id from public.decision_disagreements where id = p_disagreement_id)
          or state in ('effective', 'confirmed', 'resolved')) order by id for update;
  select * into dd from public.decision_disagreements where id = p_disagreement_id for update;
  if not public.aura_uid_can_access_employee(me.uid, dd.employee_id) then
    raise exception 'disagreement not found or not authorised' using errcode = '42501';
  end if;
  if me.uid = dd.proposer_id or me.uid = dd.reviewer_id then
    raise exception 'the resolver must be independent of the proposer and the reviewer' using errcode = '42501';
  end if;
  if dd.status is distinct from 'open' then
    raise exception 'disagreement is already %', dd.status using errcode = 'AU409';
  end if;
  v_kind := public.aura_decision_kind(p_final_outcome, p_final_target);
  if v_kind is null then
    raise exception 'outcome % cannot lead to status %', p_final_outcome, coalesce(p_final_target, '(none)')
      using errcode = '23514';
  end if;
  if not public.aura_reason_code_valid(p_final_outcome, p_reason_code) then
    raise exception 'reason code % is not valid for outcome %', p_reason_code, p_final_outcome using errcode = '23514';
  end if;
  if not public.aura_text_ok(p_rationale, 20, 4000) then
    raise exception 'a written rationale of 20-4000 characters is required' using errcode = '23514';
  end if;
  if v_kind = 'two_person'
     and not coalesce((p_final_outcome = dd.proposed_outcome and p_final_target is not distinct from dd.proposed_target)
                   or (p_final_outcome = dd.reviewer_outcome and p_final_target is not distinct from dd.reviewer_target),
                      false) then
    raise exception 'a consequential resolution must match the proposer''s or the reviewer''s position'
      using errcode = '23514';
  end if;
  select * into d from public.alert_decisions where id = dd.decision_id;
  v_snap := public.aura_evidence_snapshot(a, d.risk_assessment_id, d.evidence_refs);
  if public.aura_sha256_jsonb(v_snap) is distinct from d.evidence_sha256
     or a.status is distinct from d.alert_status_at_submit then
    raise exception 'evidence or alert status changed since the decision was proposed; a fresh review is required'
      using errcode = 'AU412';
  end if;

  insert into public.decision_resolutions(disagreement_id, employee_id, resolver_id, resolver_role, final_outcome,
                                          final_target, reason_code, rationale, evidence_sha256)
  values (dd.id, dd.employee_id, me.uid, me.app_role, p_final_outcome, p_final_target, p_reason_code,
          btrim(p_rationale), d.evidence_sha256)
  returning id into v_res;
  update public.decision_disagreements set status = 'resolved', resolution_id = v_res where id = dd.id;
  perform public.aura_retire_head(a.id, d.retires_decision_id, d.id, me.uid, me.app_role);
  update public.alert_decisions set state = 'resolved' where id = d.id;
  v_ts := public.aura_apply_status(a.id, a.status, p_final_target, 'senior_analyst', me.uid, 'resolution', d.id,
                                   btrim(p_rationale));
  insert into public.analyst_feedback(alert_id, analyst_id, review_outcome, review_notes, decision_id)
  values (a.id, me.uid::text, p_final_outcome, left(btrim(p_rationale), 4000), d.id);
  select * into d from public.alert_decisions where id = d.id;
  perform public.aura_decision_event(d, 'resolved', me.uid, me.app_role, btrim(p_rationale),
    jsonb_build_object('resolution_id', v_res, 'final_outcome', p_final_outcome, 'final_target', p_final_target));
  perform public.aura_audit_event('disagreement_resolved', 'decision_disagreements', dd.id::text,
    jsonb_build_object('decision_id', d.id, 'alert_id', a.id, 'employee_id', a.employee_id,
                       'final_outcome', p_final_outcome, 'final_target', p_final_target, 'resolution_id', v_res));
  return jsonb_build_object('disagreement_id', dd.id, 'resolution_id', v_res, 'decision_id', d.id,
                            'alert_status', (select status from public.alerts where id = a.id), 'alert_updated_at', v_ts);
end;
$$;

-- 12.4 proposer withdraws a pending decision (rationale preserved in decision_events)
create or replace function public.aura_withdraw_decision(p_decision_id uuid, p_rationale text)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare me record; v_alert uuid; d public.alert_decisions;
begin
  select * into me from public.aura_rpc_caller(array['analyst', 'senior_analyst', 'admin']);
  if not public.aura_text_ok(p_rationale, 20, 4000) then
    raise exception 'a written rationale of 20-4000 characters is required' using errcode = '23514';
  end if;
  select alert_id into v_alert from public.alert_decisions where id = p_decision_id;
  if v_alert is null then
    raise exception 'decision not found or not authorised' using errcode = '42501';
  end if;
  perform 1 from public.alerts where id = v_alert for update;
  select * into d from public.alert_decisions where id = p_decision_id for update;
  if not public.aura_uid_can_access_employee(me.uid, d.employee_id) then
    raise exception 'decision not found or not authorised' using errcode = '42501';
  end if;
  if d.proposed_by <> me.uid then
    raise exception 'only the proposer may withdraw a decision' using errcode = '42501';
  end if;
  if d.state is distinct from 'pending_confirmation' then
    raise exception 'decision is % (not pending confirmation)', d.state using errcode = 'AU409';
  end if;
  update public.alert_decisions set state = 'withdrawn' where id = d.id;
  select * into d from public.alert_decisions where id = d.id;
  perform public.aura_decision_event(d, 'withdrawn', me.uid, me.app_role, btrim(p_rationale), '{}'::jsonb);
  perform public.aura_audit_event('decision_withdrawn', 'alert_decisions', d.id::text,
    jsonb_build_object('alert_id', d.alert_id, 'employee_id', d.employee_id));
  return jsonb_build_object('decision_id', d.id, 'state', 'withdrawn');
end;
$$;

-- 12.4b recovery: void a pending/disputed decision whose evidence or alert status has changed, so a fresh
-- decision can be made. Only allowed when the recomputed snapshot really differs (or a reference vanished).
create or replace function public.aura_void_stale_decision(p_decision_id uuid, p_rationale text)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  me      record;
  v_alert uuid;
  a       public.alerts;
  d       public.alert_decisions;
  v_stale boolean := false;
  v_dis   uuid;
begin
  select * into me from public.aura_rpc_caller(array['analyst', 'senior_analyst', 'admin']);
  if not public.aura_text_ok(p_rationale, 20, 4000) then
    raise exception 'a written rationale of 20-4000 characters is required' using errcode = '23514';
  end if;
  select alert_id into v_alert from public.alert_decisions where id = p_decision_id;
  if v_alert is null then
    raise exception 'decision not found or not authorised' using errcode = '42501';
  end if;
  -- lock order: alert, decision, disagreement
  select * into a from public.alerts where id = v_alert for update;
  select * into d from public.alert_decisions where id = p_decision_id for update;
  if not public.aura_uid_can_access_employee(me.uid, d.employee_id) then
    raise exception 'decision not found or not authorised' using errcode = '42501';
  end if;
  if d.state not in ('pending_confirmation', 'disputed') then
    raise exception 'decision is % (only pending or disputed decisions can be voided as stale)', d.state
      using errcode = 'AU409';
  end if;
  if not (d.proposed_by = me.uid or coalesce(me.app_role in ('senior_analyst', 'admin'), false)) then
    raise exception 'only the proposer or a senior analyst may void a stale decision' using errcode = '42501';
  end if;
  begin
    v_stale := public.aura_sha256_jsonb(public.aura_evidence_snapshot(a, d.risk_assessment_id, d.evidence_refs))
               is distinct from d.evidence_sha256;
  exception when sqlstate '23514' then
    v_stale := true;                       -- a referenced record no longer exists / no longer belongs
  end;
  v_stale := v_stale or a.status is distinct from d.alert_status_at_submit;
  if not v_stale then
    raise exception 'decision is not stale; review or withdraw it instead' using errcode = 'AU409';
  end if;
  select id into v_dis from public.decision_disagreements where decision_id = d.id and status = 'open' for update;
  update public.alert_decisions set state = 'stale' where id = d.id;
  if v_dis is not null then
    update public.decision_disagreements set status = 'voided' where id = v_dis;
  end if;
  select * into d from public.alert_decisions where id = d.id;
  perform public.aura_decision_event(d, 'stale', me.uid, me.app_role, btrim(p_rationale),
                                     jsonb_build_object('disagreement_id', v_dis));
  perform public.aura_audit_event('decision_voided_stale', 'alert_decisions', d.id::text,
    jsonb_build_object('alert_id', d.alert_id, 'employee_id', d.employee_id, 'disagreement_id', v_dis));
  return jsonb_build_object('decision_id', d.id, 'state', 'stale', 'voided_disagreement_id', v_dis);
end;
$$;

-- 12.5 urgent senior review request (investigation continues; no status change)
create or replace function public.aura_request_urgent_review(p_alert_id uuid, p_rationale text)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare me record; a public.alerts; v_id uuid; v_dec uuid;
begin
  select * into me from public.aura_rpc_caller(array['analyst', 'senior_analyst', 'admin']);
  select * into a from public.alerts where id = p_alert_id;
  if not found or not public.aura_uid_can_access_employee(me.uid, a.employee_id) then
    raise exception 'alert not found or not authorised' using errcode = '42501';
  end if;
  if not public.aura_text_ok(p_rationale, 20, 2000) then
    raise exception 'a written rationale of 20-2000 characters is required' using errcode = '23514';
  end if;
  select id into v_dec from public.alert_decisions
   where alert_id = a.id and state in ('pending_confirmation', 'disputed') limit 1;
  insert into public.urgent_review_requests(alert_id, employee_id, decision_id, requested_by, rationale)
  values (a.id, a.employee_id, v_dec, me.uid, btrim(p_rationale)) returning id into v_id;
  perform public.aura_audit_event('urgent_review_requested', 'alerts', a.id::text,
    jsonb_build_object('request_id', v_id, 'decision_id', v_dec, 'employee_id', a.employee_id));
  return jsonb_build_object('request_id', v_id, 'alert_id', a.id, 'decision_id', v_dec);
end;
$$;

-- 12.6 non-consequential status changes (replaces the direct UPDATE path)
create or replace function public.aura_change_alert_status(
  p_alert_id            uuid,
  p_expected_updated_at timestamptz,
  p_new_status          text,
  p_rationale           text default null)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare me record; a public.alerts; v_ts timestamptz; h public.alert_decisions;
begin
  select * into me from public.aura_rpc_caller(array['analyst', 'senior_analyst', 'admin']);
  if p_expected_updated_at is null then
    raise exception 'expected alert updated_at (ETag) is required' using errcode = 'AU428';
  end if;
  if not coalesce(p_new_status in ('open', 'under_review'), false) then
    raise exception 'status % requires a structured decision', coalesce(p_new_status, '(null)') using errcode = 'AU409';
  end if;
  select * into a from public.alerts where id = p_alert_id for update;
  if not found or not public.aura_uid_can_access_employee(me.uid, a.employee_id) then
    raise exception 'alert not found or not authorised' using errcode = '42501';
  end if;
  if a.updated_at is distinct from p_expected_updated_at then
    raise exception 'alert changed since it was read' using errcode = 'AU412';
  end if;
  if p_new_status = 'open' and exists (select 1 from public.alert_decisions d where d.alert_id = a.id
                                       and d.state in ('pending_confirmation', 'disputed')) then
    raise exception 'a decision is outstanding; the alert stays under review' using errcode = 'AU409';
  end if;
  if a.status in ('closed_benign', 'closed_policy_violation', 'dismissed', 'escalated') then
    if not coalesce(me.app_role in ('senior_analyst', 'admin'), false) then
      raise exception 'reopening or de-escalating requires a senior analyst' using errcode = '42501';
    end if;
    if not public.aura_text_ok(p_rationale, 20, 4000) then
      raise exception 'a written rationale of 20-4000 characters is required' using errcode = '23514';
    end if;
  end if;
  v_ts := public.aura_apply_status(a.id, a.status, p_new_status, me.app_role, me.uid, 'status_change', null,
                                   nullif(btrim(coalesce(p_rationale, '')), ''));
  -- any manual status change (reopen, de-escalate, back to open) suspends the current decision: it stops being a
  -- learning label from now on; its earlier effective period is preserved for historical evaluation
  select * into h from public.alert_decisions
   where alert_id = a.id and state in ('effective', 'confirmed', 'resolved') for update;
  if h.id is not null then
    update public.alert_decisions set state = 'suspended' where id = h.id;
    select * into h from public.alert_decisions where id = h.id;
    perform public.aura_decision_event(h, 'suspended', me.uid, me.app_role, nullif(btrim(coalesce(p_rationale, '')), ''),
                                       jsonb_build_object('from', a.status, 'to', p_new_status));
  end if;
  perform public.aura_audit_event('alert_status_changed', 'alerts', a.id::text,
    jsonb_build_object('employee_id', a.employee_id, 'from', a.status, 'to', p_new_status, 'suspended_decision', h.id));
  return jsonb_build_object('alert_id', a.id, 'alert_status', p_new_status, 'alert_updated_at', v_ts,
                            'suspended_decision_id', h.id);
end;
$$;

-- 12.7 propose an advisory action from the template allow-list
create or replace function public.aura_propose_action(
  p_alert_id           uuid,
  p_template_id        text,
  p_recommendation_row uuid default null,
  p_notes              text default null,
  p_idempotency_key    text default null)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  me     record;
  a      public.alerts;
  tpl    public.security_action_templates;
  r      public.security_recommendations;
  t      public.investigation_timelines;
  v      public.security_actions;
  v_ra   uuid;
  v_req  text;
begin
  select * into me from public.aura_rpc_caller(array['analyst', 'senior_analyst', 'admin']);
  v_req := public.aura_sha256_jsonb(jsonb_build_object('alert_id', p_alert_id, 'template_id', p_template_id,
             'recommendation_row', p_recommendation_row, 'notes', nullif(btrim(coalesce(p_notes, '')), '')));
  if p_idempotency_key is not null then
    if p_idempotency_key !~ '^[A-Za-z0-9_.:-]{8,80}$' then
      raise exception 'malformed idempotency key' using errcode = '23514';
    end if;
    perform pg_advisory_xact_lock(hashtextextended('aura_action:' || me.uid::text || ':' || p_idempotency_key, 0));
    select * into v from public.security_actions where proposed_by = me.uid and idempotency_key = p_idempotency_key;
    if found then
      if not public.aura_uid_can_access_employee(me.uid, v.employee_id) then
        raise exception 'not authorised' using errcode = '42501';
      end if;
      if v.request_sha256 is distinct from v_req then
        raise exception 'idempotency key reused with different content' using errcode = 'AU409';
      end if;
      return jsonb_build_object('action_id', v.id, 'status', v.status, 'replayed', true);
    end if;
  end if;
  select * into a from public.alerts where id = p_alert_id;
  if not found or not public.aura_uid_can_access_employee(me.uid, a.employee_id) then
    raise exception 'alert not found or not authorised' using errcode = '42501';
  end if;
  select * into tpl from public.security_action_templates where template_id = p_template_id;
  if not found then
    raise exception 'unknown action template %', p_template_id using errcode = '23514';
  end if;
  if tpl.requires_recommendation and p_recommendation_row is null then
    raise exception 'template % must be linked to a NIST recommendation', p_template_id using errcode = '23514';
  end if;
  if p_recommendation_row is not null then
    v_ra := public.aura_alert_assessment(a);
    select * into r from public.security_recommendations where id = p_recommendation_row;
    select * into t from public.investigation_timelines where id = r.timeline_id;
    if r.id is null or r.employee_id <> a.employee_id
       or not coalesce(t.alert_id = a.id or (v_ra is not null and t.risk_assessment_id = v_ra), false) then
      raise exception 'recommendation is not part of an investigation of this alert' using errcode = '23514';
    end if;
    if not coalesce(r.recommendation_id = any(tpl.recommendation_ids), false) then
      raise exception 'template % does not apply to recommendation %', p_template_id, r.recommendation_id
        using errcode = '23514';
    end if;
  end if;
  insert into public.security_actions(alert_id, employee_id, template_id, template_version, recommendation_row_id,
      recommendation_id, framework, control_id, timeline_id, timeline_mode, notes, proposed_by, idempotency_key,
      request_sha256)
  values (a.id, a.employee_id, tpl.template_id, tpl.template_version, r.id, r.recommendation_id, r.framework,
          r.control_id, t.id, t.mode, nullif(btrim(coalesce(p_notes, '')), ''), me.uid, p_idempotency_key, v_req)
  returning * into v;
  insert into public.security_action_events(action_id, employee_id, from_status, to_status, actor_id, rationale)
  values (v.id, v.employee_id, null, 'proposed', me.uid, v.notes);
  perform public.aura_audit_event('action_proposed', 'security_actions', v.id::text,
    jsonb_build_object('alert_id', a.id, 'employee_id', a.employee_id, 'template_id', tpl.template_id,
                       'recommendation_id', r.recommendation_id));
  return jsonb_build_object('action_id', v.id, 'status', v.status, 'replayed', false);
end;
$$;

-- 12.8 approve / reject / cancel / report completion (never executes anything)
create or replace function public.aura_decide_action(
  p_action_id       uuid,
  p_expected_status text,
  p_new_status      text,
  p_rationale       text)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare me record; v public.security_actions; v_senior boolean;
begin
  select * into me from public.aura_rpc_caller(array['analyst', 'senior_analyst', 'admin']);
  select * into v from public.security_actions where id = p_action_id for update;
  if not found or not public.aura_uid_can_access_employee(me.uid, v.employee_id) then
    raise exception 'action not found or not authorised' using errcode = '42501';
  end if;
  if v.status is distinct from p_expected_status then
    raise exception 'action is % (expected %)', v.status, coalesce(p_expected_status, '(null)') using errcode = 'AU412';
  end if;
  v_senior := coalesce(me.app_role in ('senior_analyst', 'admin'), false);
  if p_new_status in ('approved', 'rejected') then
    if not v_senior then
      raise exception 'only a senior analyst or admin may approve or reject actions' using errcode = '42501';
    end if;
    if v.proposed_by = me.uid then
      raise exception 'the approver must be independent of the proposer' using errcode = '42501';
    end if;
    if not public.aura_text_ok(p_rationale, 20, 2000) then
      raise exception 'a written rationale of 20-2000 characters is required' using errcode = '23514';
    end if;
    update public.security_actions set status = p_new_status, decided_by = me.uid,
           decision_rationale = btrim(p_rationale), decided_at = now() where id = v.id;
  elsif p_new_status = 'completed' then
    if not (v.proposed_by = me.uid or v_senior) then
      raise exception 'only the proposer or a senior analyst may report completion' using errcode = '42501';
    end if;
    if not public.aura_text_ok(p_rationale, 10, 2000) then
      raise exception 'a completion note of 10-2000 characters is required' using errcode = '23514';
    end if;
    update public.security_actions set status = 'completed', completion_reported_by = me.uid,
           completion_note = btrim(p_rationale), completed_at = now() where id = v.id;
  elsif p_new_status = 'cancelled' then
    if not (v_senior or (v.proposed_by = me.uid and v.status = 'proposed')) then
      raise exception 'only the proposer (while proposed) or a senior analyst may cancel' using errcode = '42501';
    end if;
    if not public.aura_text_ok(p_rationale, 20, 2000) then
      raise exception 'a cancellation rationale of 20-2000 characters is required' using errcode = '23514';
    end if;
    update public.security_actions set status = 'cancelled', cancelled_by = me.uid,
           cancellation_rationale = btrim(p_rationale), cancelled_at = now() where id = v.id;
  else
    raise exception 'unknown action status %', coalesce(p_new_status, '(null)') using errcode = '23514';
  end if;
  insert into public.security_action_events(action_id, employee_id, from_status, to_status, actor_id, rationale)
  values (v.id, v.employee_id, v.status, p_new_status, me.uid, btrim(p_rationale));
  perform public.aura_audit_event('action_' || p_new_status, 'security_actions', v.id::text,
    jsonb_build_object('employee_id', v.employee_id, 'from', v.status, 'to', p_new_status));
  return jsonb_build_object('action_id', v.id, 'status', p_new_status, 'verification_status', 'reported_not_verified');
end;
$$;

-- 12.9 administrator review of an offline candidate (never activates anything)
create or replace function public.aura_review_candidate(p_candidate_version text, p_expected_config_sha256 text,
                                                        p_decision text, p_rationale text)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare me record; c public.risk_config_candidates; v_id uuid;
begin
  select * into me from public.aura_rpc_caller(array['admin']);
  select * into c from public.risk_config_candidates where candidate_version = p_candidate_version;
  if not found then
    raise exception 'candidate not found' using errcode = '23514';
  end if;
  if p_expected_config_sha256 is distinct from c.config_sha256 then
    raise exception 'candidate content differs from the reviewed hash' using errcode = 'AU412';
  end if;
  if not coalesce(p_decision in ('approve_for_release_consideration', 'reject'), false) then
    raise exception 'decision must be approve_for_release_consideration or reject' using errcode = '23514';
  end if;
  if not public.aura_text_ok(p_rationale, 20, 4000) then
    raise exception 'a written rationale of 20-4000 characters is required' using errcode = '23514';
  end if;
  if p_decision = 'approve_for_release_consideration'
     and not coalesce(c.recommendation = 'eligible_for_review' and c.evaluation_passed
                      and c.feedback_source = 'operational', false) then
    raise exception 'candidate % is not eligible for approval (%, %)', c.candidate_version, c.recommendation,
      c.feedback_source using errcode = '23514';
  end if;
  if exists (select 1 from public.candidate_reviews r where r.candidate_version = c.candidate_version
             and r.reviewer_id = me.uid) then
    raise exception 'you have already reviewed this candidate' using errcode = 'AU409';
  end if;
  insert into public.candidate_reviews(candidate_version, config_sha256, evaluation_sha256, reviewer_id, decision, rationale)
  values (c.candidate_version, c.config_sha256, c.evaluation_sha256, me.uid, p_decision, btrim(p_rationale))
  returning id into v_id;
  perform public.aura_audit_event('candidate_reviewed', 'risk_config_candidates', c.candidate_version,
    jsonb_build_object('decision', p_decision, 'review_id', v_id, 'config_sha256', c.config_sha256, 'activates', false));
  return jsonb_build_object('review_id', v_id, 'candidate_version', c.candidate_version, 'decision', p_decision,
                            'review_status', public.aura_candidate_review_status(c.candidate_version),
                            'activated', false);
end;
$$;

-- 12.10 similar previously reviewed incidents. The query is an existing behavioral_memory row (the employee-day
-- under investigation), so clients never submit arbitrary vectors and every version filter comes from that row.
-- Labels come from aura_employee_day_label_at() as of the cutoff (default and maximum: start of the query day,
-- unless later context is explicitly requested, in which case later labels are flagged is_later_context).
create or replace function public.match_reviewed_incidents(
  p_query_memory_id        bigint,
  p_scope                  text default 'same_employee',
  p_match_count            integer default 5,
  p_feedback_cutoff        timestamptz default null,
  p_include_later_context  boolean default false)
returns table (
  memory_id         bigint,
  employee_id       uuid,
  source_user_id    text,
  activity_date     date,
  summary           text,
  review_outcome    text,
  label             smallint,
  reason_code       text,
  rationale_excerpt text,
  decision_ids      uuid[],
  final_source      text,
  effective_from    timestamptz,
  is_later_context  boolean,
  similarity        double precision)
language plpgsql
stable
security definer
set search_path = public, extensions, pg_temp
as $$
#variable_conflict use_column
declare
  me          record;
  q           public.behavioral_memory;
  v_dataset   text;
  v_day_start timestamptz;
  v_cutoff    timestamptz;
  v_at        timestamptz;
  v_cross     boolean;
begin
  select * into me from public.aura_rpc_caller(array['analyst', 'senior_analyst', 'admin']);
  if not coalesce(p_scope in ('same_employee', 'cross_employee'), false) then
    raise exception 'invalid scope %', p_scope using errcode = '22023';
  end if;
  select * into q from public.behavioral_memory bm where bm.id = p_query_memory_id;
  if q.id is null or not public.aura_uid_can_access_employee(me.uid, q.employee_id) then
    raise exception 'query memory not found or not authorised' using errcode = '42501';
  end if;
  select e.source_dataset into v_dataset from public.employees e where e.id = q.employee_id;
  v_cross := p_scope = 'cross_employee';
  if v_cross and not public.aura_can_view_cross_employee(v_dataset) then
    raise exception 'cross-employee retrieval not permitted' using errcode = '42501';
  end if;
  v_day_start := (q.activity_date::timestamp at time zone 'UTC');
  v_cutoff := least(coalesce(p_feedback_cutoff, v_day_start), v_day_start);
  v_at := case when coalesce(p_include_later_context, false) then clock_timestamp() else v_cutoff end;

  return query
  select m.id, m.employee_id,
         case when v_cross then e.source_user_id else null end,
         m.activity_date, m.summary,
         lb.outcome, lb.label, lb.reason_code, left(lb.rationale, 500), lb.decision_ids, lb.final_source,
         lb.effective_from, lb.effective_from >= v_cutoff,
         (1 - (m.embedding <=> q.embedding))::double precision
  from public.behavioral_memory m
  join public.employees e on e.id = m.employee_id
  cross join lateral public.aura_employee_day_label_at(m.employee_id, m.activity_date, v_at) lb
  where lb.status = 'eligible'
    and e.source_dataset = v_dataset
    and m.id <> q.id
    and m.activity_date < q.activity_date
    and m.embedding_model_version = q.embedding_model_version
    and m.summary_template_version = q.summary_template_version
    and m.feature_extraction_version = q.feature_extraction_version
    and (v_cross or m.employee_id = q.employee_id)
  order by m.embedding <=> q.embedding
  limit least(greatest(coalesce(p_match_count, 5), 1), 50);
end;
$$;

-- 12.11 close the legacy eligibility bypass in 003's match_behavioral_memory(): its reviewed-incident lookup read
-- analyst_feedback directly, so superseded, NMI, conflicting and pre-009 rows all counted. Signature, grants and
-- result columns are unchanged; the review now comes from aura_employee_day_label_at() at the same cutoff.
-- The signature is read from the catalog, so this file names no pgvector type.
do $mbm$
declare v_args text; v_res text;
begin
  select pg_get_function_arguments(p.oid), pg_get_function_result(p.oid) into v_args, v_res
  from pg_proc p join pg_namespace n on n.oid = p.pronamespace
  where n.nspname = 'public' and p.proname = 'match_behavioral_memory';
  if v_args is null then
    raise exception '003 match_behavioral_memory() not found';
  end if;
  execute 'create or replace function public.match_behavioral_memory(' || v_args || ') returns ' || v_res || $ddl$
language plpgsql
stable
security definer
set search_path = public, extensions, pg_temp
as $body$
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
    select lb.outcome as review_outcome, lb.effective_from as reviewed_at
    from public.aura_employee_day_label_at(m.employee_id, m.activity_date, v_cutoff) lb
    where lb.status = 'eligible'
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
$body$
$ddl$;
end $mbm$;

-- ---------------------------------------------------------------------
-- 13. audit triggers
-- ---------------------------------------------------------------------
do $$
declare t text;
begin
  foreach t in array array['alert_decisions', 'decision_reviews', 'decision_disagreements', 'decision_resolutions',
                           'decision_events', 'alert_status_events', 'urgent_review_requests', 'security_actions',
                           'security_action_events', 'risk_config_candidates', 'candidate_reviews'] loop
    execute format('drop trigger if exists trg_audit_%s_ins on public.%I', t, t);
    execute format('create trigger trg_audit_%s_ins after insert on public.%I referencing new table as new_rows '
                   'for each statement execute function public.aura_audit_statement()', t, t);
  end loop;
  foreach t in array array['alert_decisions', 'decision_disagreements', 'security_actions'] loop
    execute format('drop trigger if exists trg_audit_%s_upd on public.%I', t, t);
    execute format('create trigger trg_audit_%s_upd after update on public.%I referencing new table as new_rows '
                   'for each statement execute function public.aura_audit_statement()', t, t);
  end loop;
end $$;

-- ---------------------------------------------------------------------
-- 13b. service-role maintenance cannot bypass human decisions (Revision 4)
--   008 lets a verified service_role session change alerts.status (maintenance / repair). After 009 that path must
--   not (a) close, dismiss or escalate an alert without a structured human decision, or (b) change the status of an
--   alert whose decision is in force or outstanding: reopening that way would leave the decision's learning label in
--   force without the suspension the review RPCs record. SECURITY INVOKER on purpose: inside the 009 RPCs (SECURITY
--   DEFINER) current_user is the function owner and this guard does not apply; a direct UPDATE made with the backend
--   secret key runs as service_role. The table owner / superuser is not restricted (documented limitation).
-- ---------------------------------------------------------------------
create or replace function public.aura_guard_status_maintenance()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
begin
  if current_user = 'service_role' and new.status is distinct from old.status then
    if new.status in ('closed_benign', 'closed_policy_violation', 'escalated', 'dismissed') then
      raise exception 'status % is set only by a structured human decision (review RPCs)', new.status
        using errcode = '42501';
    end if;
    if exists (select 1 from public.alert_decisions d where d.alert_id = old.id
               and d.state in ('effective', 'confirmed', 'resolved', 'pending_confirmation', 'disputed')) then
      raise exception 'this alert has a decision in force or outstanding; change its status through the review RPCs'
        using errcode = '42501';
    end if;
  end if;
  return new;
end;
$$;

drop trigger if exists trg_alerts_status_maintenance on public.alerts;
create trigger trg_alerts_status_maintenance before update of status on public.alerts
  for each row execute function public.aura_guard_status_maintenance();

-- ---------------------------------------------------------------------
-- 14. RLS, grants, policies, function privileges
-- ---------------------------------------------------------------------
do $$
declare t text;
begin
  foreach t in array array['alert_decisions', 'decision_reviews', 'decision_disagreements', 'decision_resolutions',
                           'decision_events', 'alert_status_events', 'urgent_review_requests',
                           'security_action_templates', 'security_actions', 'security_action_events',
                           'risk_config_candidates', 'candidate_reviews'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on public.%I from public, anon, authenticated, service_role', t);
    execute format('grant select on public.%I to authenticated, service_role', t);
  end loop;
end $$;
revoke all on sequence public.decision_events_id_seq, public.alert_status_events_id_seq,
  public.security_action_events_id_seq from public, anon, authenticated, service_role;
grant insert on public.risk_config_candidates to service_role;   -- offline pipeline; review only, never activates

-- close the direct write paths. A table-level REVOKE also removes every column-level grant of that privilege,
-- so no UPDATE(status) / INSERT(column list) grant can survive (verified with has_any_column_privilege).
revoke update on public.alerts from authenticated;
revoke insert on public.analyst_feedback from authenticated, service_role;
revoke insert, update, delete, truncate on public.risk_scoring_config from authenticated, service_role;

do $$
declare t text;
begin
  foreach t in array array['alert_decisions', 'decision_reviews', 'decision_disagreements', 'decision_resolutions',
                           'decision_events', 'alert_status_events', 'urgent_review_requests', 'security_actions',
                           'security_action_events'] loop
    execute format('drop policy if exists %I on public.%I', t || '_select', t);
    execute format('create policy %I on public.%I for select to authenticated '
                   'using (public.aura_can_access_employee(employee_id))', t || '_select', t);
  end loop;
  foreach t in array array['security_action_templates', 'risk_config_candidates', 'candidate_reviews'] loop
    execute format('drop policy if exists %I on public.%I', t || '_select', t);
    execute format('create policy %I on public.%I for select to authenticated '
                   'using (public.aura_current_role() is not null)', t || '_select', t);
  end loop;
end $$;

-- every function created by 009: no API role may execute it ...
do $$
declare f regprocedure;
begin
  for f in select p.oid::regprocedure from pg_proc p join pg_namespace n on n.oid = p.pronamespace
           where n.nspname = 'public' and p.proname in (
             'aura_transition_allowed', 'aura_reason_code_valid', 'aura_decision_kind', 'aura_text_ok',
             'aura_sha256_jsonb', 'aura_normalize_refs', 'aura_jwt_role', 'aura_rpc_caller',
             'aura_uid_can_access_employee', 'aura_decision_content', 'aura_decision_before_insert',
             'aura_decision_guard', 'aura_disagreement_guard', 'aura_action_guard', 'aura_config_canonical',
             'aura_config_row_content', 'aura_config_valid', 'aura_candidate_before_insert',
             'aura_candidate_review_before_insert', 'aura_candidate_review_status', 'aura_block_config_publication',
             'aura_block_governance_mutation', 'aura_row_digest', 'aura_evidence_sufficient',
             'aura_decision_outstanding_at', 'aura_employee_day_label_at', 'aura_void_stale_decision',
             'aura_decision_label_at', 'aura_alert_assessment', 'aura_evidence_snapshot', 'aura_apply_status',
             'aura_audit_event', 'aura_decision_event', 'aura_retire_head', 'aura_submit_decision',
             'aura_review_decision', 'aura_resolve_disagreement', 'aura_withdraw_decision',
             'aura_request_urgent_review', 'aura_change_alert_status', 'aura_propose_action', 'aura_decide_action',
             'aura_review_candidate', 'match_reviewed_incidents', 'aura_feedback_schema_report',
             'aura_guard_status_maintenance')
  loop
    execute format('revoke execute on function %s from public, anon, authenticated, service_role', f);
  end loop;
end $$;

-- ... except the eleven RPCs, for authenticated users only
grant execute on function
  public.aura_submit_decision(uuid, timestamptz, text, text, text, text, jsonb, uuid, text),
  public.aura_review_decision(uuid, text, text, text, text, text, text),
  public.aura_resolve_disagreement(uuid, text, text, text, text),
  public.aura_withdraw_decision(uuid, text),
  public.aura_void_stale_decision(uuid, text),
  public.aura_request_urgent_review(uuid, text),
  public.aura_change_alert_status(uuid, timestamptz, text, text),
  public.aura_propose_action(uuid, text, uuid, text, text),
  public.aura_decide_action(uuid, text, text, text),
  public.aura_review_candidate(text, text, text, text),
  public.match_reviewed_incidents(bigint, text, integer, timestamptz, boolean)
  to authenticated;

-- service-only, read-only schema report for live verification
create or replace function public.aura_feedback_schema_report()
returns jsonb
language sql stable security definer
set search_path = public, pg_catalog, pg_temp
as $$
  select jsonb_build_object(
    'tables', (select jsonb_object_agg(c.relname, c.relrowsecurity) from pg_class c
               join pg_namespace n on n.oid = c.relnamespace
               where n.nspname = 'public' and c.relname in ('alert_decisions', 'decision_reviews',
                 'decision_disagreements', 'decision_resolutions', 'decision_events', 'alert_status_events',
                 'urgent_review_requests', 'security_action_templates', 'security_actions', 'security_action_events',
                 'risk_config_candidates', 'candidate_reviews')),
    'functions', (select jsonb_object_agg(p.oid::regprocedure::text, jsonb_build_object(
               'security_definer', p.prosecdef, 'config', p.proconfig,
               'authenticated_execute', has_function_privilege('authenticated', p.oid, 'EXECUTE'),
               'anon_execute', has_function_privilege('anon', p.oid, 'EXECUTE'),
               'service_execute', has_function_privilege('service_role', p.oid, 'EXECUTE'),
               'body_md5', md5(p.prosrc)))
             from pg_proc p join pg_namespace n on n.oid = p.pronamespace
             where n.nspname = 'public' and (p.proname like 'aura\_%'
                                              or p.proname in ('match_reviewed_incidents', 'match_behavioral_memory'))
               and p.proname not in ('aura_feedback_schema_report')),
    'effective_privileges', jsonb_build_object(
      'authenticated_alerts_update_any_column', has_any_column_privilege('authenticated', 'public.alerts', 'UPDATE'),
      'authenticated_feedback_insert_any_column', has_any_column_privilege('authenticated', 'public.analyst_feedback', 'INSERT'),
      'service_feedback_insert_any_column', has_any_column_privilege('service_role', 'public.analyst_feedback', 'INSERT'),
      'authenticated_config_insert_any_column', has_any_column_privilege('authenticated', 'public.risk_scoring_config', 'INSERT'),
      'service_config_insert_any_column', has_any_column_privilege('service_role', 'public.risk_scoring_config', 'INSERT')),
    'config_publication_frozen', exists (select 1 from pg_trigger where tgname = 'trg_rsc_frozen' and not tgisinternal),
    'status_maintenance_guard', exists (select 1 from pg_trigger where tgname = 'trg_alerts_status_maintenance'
                                        and not tgisinternal),
    'policies', (select jsonb_agg(pol.tablename || '.' || pol.policyname order by pol.tablename, pol.policyname)
                 from pg_policies pol where pol.schemaname = 'public'),
    'n_templates', (select count(*) from public.security_action_templates),
    'anon_grants', (select count(*) from information_schema.role_table_grants g
                    where g.grantee = 'anon' and g.table_schema = 'public'));
$$;
-- CHECK constraints run with the inserting role's privileges: the offline pipeline (service_role) inserts
-- candidates, so it needs EXECUTE on the pure validator used by rcc_config_valid (no data access, no side effects).
grant execute on function public.aura_config_valid(jsonb) to service_role;

revoke execute on function public.aura_feedback_schema_report() from public, anon, authenticated;
grant execute on function public.aura_feedback_schema_report() to service_role;

commit;

notify pgrst, 'reload schema';
