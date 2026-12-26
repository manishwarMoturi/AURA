-- =====================================================================
-- AURA 008: alert review workflow enforced in the database (fail-closed)
-- Approved for deployment 2026-12-17 (run manually in the Supabase SQL Editor).
--
-- Why: 003 lets an authenticated analyst UPDATE alerts.status (RLS alerts_update_status, column grant
-- `status` only) but nothing checks the TRANSITION, so a client calling PostgREST directly could skip
-- review steps or reopen a closed alert without the senior role. The API enforces the table below; this
-- trigger enforces the same table in the database.
--
-- Who may change alerts.status (decided on the DATABASE role, current_user, never on a JWT claim alone):
--   * database maintenance: the owner of public.alerts (the SQL Editor's `postgres`) or a superuser
--       -> not restricted (data repair and migrations).
--   * backend service: current_user = service_role AND the request's JWT role claim = 'service_role'
--       -> not restricted (ingestion / risk pipeline). A missing or different claim is refused.
--   * authenticated user: current_user = authenticated
--       -> ALWAYS enforced, whatever the JWT claims say. The application role (aura_user_access via
--          aura_current_role()) must be analyst, senior_analyst or admin; NULL or any other role is refused.
--          Then the transition table applies; every test is NULL-safe (a NULL never lets an update through).
--   * any other role (anon, authenticator, custom roles) -> refused.
--
-- Transition table (statuses unchanged from 001):
--   open           -> under_review | dismissed
--   under_review   -> open | escalated | closed_benign | closed_policy_violation | dismissed
--   escalated      -> under_review | closed_benign | closed_policy_violation
--   closed_benign | closed_policy_violation | dismissed -> under_review   (senior_analyst / admin only)
--
-- SECURITY INVOKER on purpose: current_user inside the function is the caller's effective role (a
-- SECURITY DEFINER function would see its owner). It reads only pg_class/pg_roles and calls
-- aura_current_role(), which 003 grants to authenticated and service_role. PostgreSQL does not check
-- EXECUTE on trigger functions when the trigger fires, so EXECUTE stays revoked from client roles.
--
-- Errors: 42501 (insufficient_privilege) for a refused context or role; 23514 (check_violation) for a
-- transition that is not allowed. Requires 001-007. One function, one trigger; changes no rows.
-- Safe to re-run.
-- =====================================================================

create or replace function public.aura_check_alert_transition()
returns trigger
language plpgsql
security invoker
set search_path = public, pg_catalog, pg_temp
as $$
declare
  v_db_role    text := current_user;
  v_claim_role text;
  v_claims     text := nullif(current_setting('request.jwt.claims', true), '');
  v_owner      text;
  v_is_super   boolean;
  v_app        text;
  v_ok         boolean;
begin
  -- JWT role claim: per-claim setting or the JSON form PostgREST also provides. Malformed JSON -> NULL.
  v_claim_role := nullif(current_setting('request.jwt.claim.role', true), '');
  if v_claim_role is null and v_claims is not null then
    begin
      v_claim_role := nullif(v_claims::jsonb ->> 'role', '');
    exception when others then
      v_claim_role := null;
    end;
  end if;

  -- 1. database maintenance (table owner or superuser): unrestricted
  select pg_get_userbyid(c.relowner) into v_owner from pg_class c where c.oid = 'public.alerts'::regclass;
  select r.rolsuper into v_is_super from pg_roles r where r.rolname = v_db_role;
  if v_db_role is not distinct from v_owner or coalesce(v_is_super, false) then
    return new;
  end if;

  -- 2. backend service: database role AND JWT claim must both be service_role
  if v_db_role = 'service_role' then
    if v_claim_role is distinct from 'service_role' then
      raise exception 'alert status change refused: service_role session without a service_role JWT claim'
        using errcode = '42501';
    end if;
    return new;
  end if;

  -- 3. anything that is not an authenticated user session is refused
  if v_db_role is distinct from 'authenticated' then
    raise exception 'alert status change refused for database role %', coalesce(v_db_role, 'none')
      using errcode = '42501';
  end if;

  -- 4. authenticated: always enforced; application role must be explicit and permitted
  v_app := public.aura_current_role();
  if v_app is null then
    raise exception 'alert status change refused: no AURA application role for this user'
      using errcode = '42501';
  end if;
  if not coalesce(v_app in ('analyst', 'senior_analyst', 'admin'), false) then
    raise exception 'alert status change refused for application role %', v_app
      using errcode = '42501';
  end if;
  if old.status is null or new.status is null then
    raise exception 'alert status change refused: status must not be null' using errcode = '23514';
  end if;
  if new.status = old.status then
    return new;
  end if;

  v_ok := coalesce(
       (old.status = 'open'         and new.status in ('under_review', 'dismissed'))
    or (old.status = 'under_review' and new.status in ('open', 'escalated', 'closed_benign',
                                                       'closed_policy_violation', 'dismissed'))
    or (old.status = 'escalated'    and new.status in ('under_review', 'closed_benign', 'closed_policy_violation'))
    or (old.status in ('closed_benign', 'closed_policy_violation', 'dismissed')
        and new.status = 'under_review' and v_app in ('senior_analyst', 'admin')),
    false);
  if not v_ok then
    raise exception 'alert status transition % -> % is not allowed for role %', old.status, new.status, v_app
      using errcode = '23514';
  end if;
  return new;
end;
$$;

drop trigger if exists trg_alerts_transition on public.alerts;
create trigger trg_alerts_transition
  before update of status on public.alerts
  for each row execute function public.aura_check_alert_transition();

revoke execute on function public.aura_check_alert_transition() from public, anon, authenticated, service_role;

notify pgrst, 'reload schema';
