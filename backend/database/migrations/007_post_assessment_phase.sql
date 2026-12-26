-- =====================================================================
-- AURA 007: corrective constraint for attack_mappings (Phase 8 final review, point 2)
--
-- 006 was deployed from a copy that predates the am_post_assessment_phase
-- constraint. 006 is not edited after deployment; this migration adds the
-- constraint on its own. A mapping supported only by post-assessment evidence
-- must be shown as phase 'after'. ADD CONSTRAINT validates every existing row.
-- Changes no data. Safe to re-run.
-- =====================================================================
do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'am_post_assessment_phase') then
    alter table public.attack_mappings
      add constraint am_post_assessment_phase check (not post_assessment_context or phase = 'after');
  end if;
end $$;

notify pgrst, 'reload schema';
