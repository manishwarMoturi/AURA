-- =====================================================================
-- AURA 009 ROLLBACK (PROPOSED; for revision 3). Removes everything 009 adds and restores the pre-009 state:
--   * the grants 009 revoked (003: authenticated UPDATE(status) on alerts, INSERT(columns) on analyst_feedback,
--     service_role INSERT on analyst_feedback; 004: authenticated INSERT(columns) and service_role INSERT on
--     risk_scoring_config)
--   * 003's original match_behavioral_memory() body
-- It DELETES all 009 decision / review / action / candidate records. Existing 001-008 data is kept.
-- analyst_feedback rows written through 009 decisions stay (their decision_id column is dropped).
-- audit_logs rows written by 009 stay (the audit log is append-only by design).
-- Validated locally: apply 009 -> rollback -> privileges and functions compared with the pre-009 snapshot
-- -> re-apply 009.
-- =====================================================================
begin;

drop trigger if exists trg_rsc_frozen on public.risk_scoring_config;
drop trigger if exists trg_alerts_status_maintenance on public.alerts;          -- Revision 4
drop trigger if exists trg_rsc_candidate_release on public.risk_scoring_config;
alter table public.analyst_feedback drop constraint if exists af_decision_required;
alter table public.analyst_feedback drop constraint if exists af_decision_fk;
drop index if exists public.idx_af_decision;
alter table public.analyst_feedback drop column if exists decision_id;

drop function if exists public.match_reviewed_incidents(bigint, text, integer, timestamptz, boolean);
drop function if exists public.aura_feedback_schema_report();

drop table if exists public.candidate_reviews, public.risk_config_candidates, public.security_action_events,
  public.security_actions, public.security_action_templates, public.urgent_review_requests,
  public.alert_status_events, public.decision_events, public.decision_resolutions, public.decision_disagreements,
  public.decision_reviews, public.alert_decisions cascade;
alter table public.security_recommendations drop constraint if exists sr_id_employee_uq;

-- restore 003's match_behavioral_memory() body (before dropping the helpers it no longer needs)
do $mbm$
declare v_args text; v_res text;
begin
  select pg_get_function_arguments(p.oid), pg_get_function_result(p.oid) into v_args, v_res
  from pg_proc p join pg_namespace n on n.oid = p.pronamespace
  where n.nspname = 'public' and p.proname = 'match_behavioral_memory';
  if v_args is null then
    raise exception 'match_behavioral_memory() not found';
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
$body$
$ddl$;
end $mbm$;

do $$
declare f regprocedure;
begin
  for f in select p.oid::regprocedure from pg_proc p join pg_namespace n on n.oid = p.pronamespace
           where n.nspname = 'public' and p.proname in (
             'aura_transition_allowed', 'aura_reason_code_valid', 'aura_decision_kind', 'aura_text_ok',
             'aura_sha256_jsonb', 'aura_row_digest', 'aura_evidence_sufficient', 'aura_normalize_refs',
             'aura_jwt_role', 'aura_rpc_caller', 'aura_uid_can_access_employee', 'aura_decision_content',
             'aura_decision_before_insert', 'aura_decision_guard', 'aura_disagreement_guard', 'aura_action_guard',
             'aura_config_canonical', 'aura_config_row_content', 'aura_config_valid', 'aura_config_keys_ok',
             'aura_candidate_before_insert', 'aura_candidate_review_before_insert', 'aura_candidate_review_status',
             'aura_block_config_publication', 'aura_guard_candidate_release', 'aura_block_governance_mutation',
             'aura_decision_label_at', 'aura_decision_outstanding_at', 'aura_employee_day_label_at',
             'aura_alert_assessment', 'aura_evidence_snapshot', 'aura_apply_status', 'aura_audit_event',
             'aura_decision_event', 'aura_retire_head', 'aura_submit_decision', 'aura_review_decision',
             'aura_resolve_disagreement', 'aura_withdraw_decision', 'aura_void_stale_decision',
             'aura_request_urgent_review', 'aura_change_alert_status', 'aura_propose_action', 'aura_decide_action',
             'aura_review_candidate', 'match_reviewed_incidents', 'aura_guard_status_maintenance')
  loop
    execute format('drop function %s', f);
  end loop;
end $$;

-- restore the pre-009 grants exactly (003, 004)
grant update (status) on public.alerts to authenticated;
grant insert (alert_id, analyst_id, review_outcome, review_notes) on public.analyst_feedback to authenticated;
grant insert on public.analyst_feedback to service_role;
grant insert (scoring_version, aggregation_method, source_weights, required_sources, optional_sources,
              normalization, ueba_metric_weights, corroboration, coverage, band_thresholds, band_basis,
              temporal, half_life_days, config_sha256, provenance)
  on public.risk_scoring_config to authenticated;
grant insert on public.risk_scoring_config to service_role;

commit;
notify pgrst, 'reload schema';
