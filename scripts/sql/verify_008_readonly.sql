-- AURA: read-only verification of migration 008 (run in the Supabase SQL Editor; changes nothing).
-- Returns one row with one JSON value. Copy that value back for comparison.
select jsonb_pretty(jsonb_build_object(
  'function', (select jsonb_build_object(
      'security_invoker', not p.prosecdef,
      'config', p.proconfig,
      'owner', pg_get_userbyid(p.proowner),
      'body_md5', md5(replace(p.prosrc, chr(13), '')),
      'execute_anon', has_function_privilege('anon', p.oid, 'EXECUTE'),
      'execute_authenticated', has_function_privilege('authenticated', p.oid, 'EXECUTE'),
      'execute_service_role', has_function_privilege('service_role', p.oid, 'EXECUTE'),
      'execute_public_acl', coalesce(p.proacl::text, 'default'))
    from pg_proc p join pg_namespace n on n.oid = p.pronamespace
    where n.nspname = 'public' and p.proname = 'aura_check_alert_transition'),
  'trigger', (select jsonb_build_object(
      'enabled', t.tgenabled,
      'definition', pg_get_triggerdef(t.oid))
    from pg_trigger t where t.tgname = 'trg_alerts_transition' and t.tgrelid = 'public.alerts'::regclass),
  'alerts_table', (select jsonb_build_object(
      'owner', pg_get_userbyid(c.relowner),
      'rls_enabled', c.relrowsecurity,
      'rls_forced', c.relforcerowsecurity)
    from pg_class c where c.oid = 'public.alerts'::regclass),
  'alerts_policies', (select jsonb_agg(jsonb_build_object(
      'name', pol.policyname, 'cmd', pol.cmd, 'roles', pol.roles,
      'using', pol.qual, 'with_check', pol.with_check) order by pol.policyname)
    from pg_policies pol where pol.schemaname = 'public' and pol.tablename = 'alerts'),
  'alerts_privileges', (select jsonb_agg(distinct g.grantee || ':' || g.privilege_type)
    from information_schema.role_table_grants g
    where g.table_schema = 'public' and g.table_name = 'alerts'
      and g.grantee in ('anon', 'authenticated', 'service_role')),
  'alerts_column_update_authenticated', (select jsonb_agg(cp.column_name order by cp.column_name)
    from information_schema.column_privileges cp
    where cp.table_schema = 'public' and cp.table_name = 'alerts'
      and cp.grantee = 'authenticated' and cp.privilege_type = 'UPDATE'),
  'migration_007_constraint', (select jsonb_build_object(
      'definition', pg_get_constraintdef(con.oid), 'validated', con.convalidated)
    from pg_constraint con where con.conname = 'am_post_assessment_phase')
)) as aura_008_verification;
