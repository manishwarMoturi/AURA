-- =====================================================================
-- AURA migration 002: pgvector + semantic behavioral memory (revision 2)
--
-- Stores deterministic, PII-minimised daily behaviour summaries and their
-- normalised all-MiniLM-L6-v2 embeddings (384 dims).
--
-- Revision 2 (pre-deployment correction):
--   * feature_extraction_version and summary_template_version are part
--     of the identity, so incompatible versions coexist instead of
--     overwriting each other.                                  (Task 1.3)
--   * The similarity-search RPC is defined in 003 only (it needs the
--     authorisation helpers created there).                    (Task 1.4)
-- =====================================================================

create schema if not exists extensions;
create extension if not exists vector with schema extensions;

create table if not exists public.behavioral_memory (
  id                         bigint generated always as identity primary key,
  employee_id                uuid not null references public.employees(id) on delete cascade,
  activity_date              date not null,
  summary                    text not null check (length(summary) between 1 and 2000),
  embedding                  extensions.vector(384) not null,
  evidence_refs              jsonb not null default '{}'::jsonb,
  feature_extraction_version text not null,
  embedding_model_version    text not null,
  summary_template_version   text not null,
  created_at                 timestamptz not null default now(),
  constraint bm_unique unique (employee_id, activity_date, feature_extraction_version,
                               embedding_model_version, summary_template_version)
);

create index if not exists idx_bm_employee_date
  on public.behavioral_memory (employee_id, activity_date desc);

-- Approximate nearest-neighbour index (cosine distance on normalised vectors)
create index if not exists idx_bm_embedding_hnsw
  on public.behavioral_memory
  using hnsw (embedding extensions.vector_cosine_ops);

drop trigger if exists trg_audit_bm_ins on public.behavioral_memory;
create trigger trg_audit_bm_ins after insert on public.behavioral_memory
  referencing new table as new_rows for each statement execute function public.aura_audit_statement();
