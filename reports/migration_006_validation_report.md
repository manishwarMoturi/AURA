# Migration 006 (`006_timeline_frameworks.sql`): local validation report

**Status: validated locally, NOT deployed.** Deployment waits for your approval.

| Item | Value |
|---|---|
| File | `backend/database/migrations/006_timeline_frameworks.sql` (305 lines, SHA-256 `2a9192cf0cd2a9e53e74405c1185d4d3bbe5413952d59004f07de08c4f8e8d10`) |
| Validator | `scripts/validate_migrations_local.py` → `reports/migration_validation_local.json` |
| Engine | Throwaway PostgreSQL 17.5 cluster (port 55432), deleted after the run |
| Result | **288 / 288 checks passed, 0 failed** (67 s) |
| By group | existing 55, 001–003 corrections 56, 004 48, 005 56, **006 73** |
| Changes to 001–005 | None (file hashes in `research_evidence_manifest.md`) |

## What 006 adds

* Three tables: `investigation_timelines`, `attack_mappings`, `security_recommendations`.
* Composite consistency keys on existing tables, added only if absent: `employees(id, source_dataset)`,
  `risk_assessments(id, employee_id, activity_date)`, `alerts(id, employee_id)`. These add no rows and
  change no data.
* RLS through `aura_can_access_employee`. Grants: `authenticated` SELECT; `service_role` SELECT and
  INSERT. No UPDATE, DELETE or TRUNCATE for anyone except through the blocking triggers.
* Immutability triggers, statement-level audit triggers, and the service-only
  `aura_timeline_schema_report()`. `aura_storage_usage()` is extended to cover 17 tables.

## Checks (all 73 passed)

**Apply**
* Applies onto a database that already holds data.
* Re-applying it is idempotent.
* RLS is enabled on all 17 tables, and there are no unconditional policies.

**Timeline consistency and dataset isolation (`investigation_timelines`)**
* Accepted: a detection-time timeline consistent with its employee, dataset and assessment.
* Accepted: a retrospective timeline for the same day (a different identity).
* Accepted: an alert-linked timeline for the same employee.
* Rejected:
  * a duplicate identity;
  * another dataset than the employee's;
  * another employee's assessment;
  * an assessment of another date;
  * another employee's alert;
  * a detection-time window extending past the assessed day;
  * a window over 30 days;
  * a window not containing the assessed day;
  * a cutoff other than the end of the window;
  * a raw URL or email address in stored items;
  * `n_items` not matching the stored items.

**ATT&CK mappings (`attack_mappings`)**
* Accepted: a candidate citing a pattern; `no_mapping` with strength `none`; a post-assessment mapping
  with phase `after`.
* Rejected:
  * a duplicate (timeline, technique, rule, versions);
  * `no_mapping` carrying a strength;
  * a candidate or context mapping without a pattern;
  * an unknown pattern id;
  * a probability-like strength;
  * a non-ATT&CK URL;
  * a malformed technique id;
  * another employee's timeline;
  * **new:** a post-assessment mapping labelled as an assessed-day finding (`am_post_assessment_phase`).

**NIST recommendations (`security_recommendations`)**
* Accepted: an SP 800-53 control; a CSF 2.0 outcome.
* Rejected:
  * a duplicate;
  * termination, access revocation or surveillance wording;
  * a malformed control id;
  * a non-NIST source URL;
  * an unknown framework;
  * an untyped trigger;
  * another employee's timeline.

**Immutability and privileges (each of the 3 tables)**
* `service_role` cannot UPDATE (no privilege) and cannot DELETE.
* Even the owner cannot UPDATE (trigger) or TRUNCATE.
* `anon` is denied SELECT.

**Audit:** inserts into all three tables are audited.

**RLS by role (simulated JWT claims)**
* An analyst sees timelines, mappings and recommendations of permitted datasets only.
* An analyst of another dataset sees nothing.
* An auditor without dataset access sees no timelines.
* An analyst cannot insert.

**Invariance:** existing `risk_assessments`, `alerts` and `agent_results` are unchanged by applying 006
and by timeline writes.

**Functions**
* Every SECURITY DEFINER function keeps a fixed `search_path`.
* `anon` and PUBLIC cannot execute any AURA function.
* The schema report is available to `service_role` only.
* The storage function covers the 17 tables.

**Erasure:** deleting an employee cascades through their timelines, mappings and recommendations.

The application layer mirrors these rules in `backend/services/timeline/persistence.py`.
`test_timeline_persistence.py` exercises every rejection rule through `LocalTimelineStore`: 8 pass.

## Not validated locally (needs live deployment)

The local cluster stands in for Supabase roles, `auth.uid()`/`auth.role()` and default privileges, so
some behaviour can only be confirmed live. These 4 live checks are **BLOCKED** (006 not deployed), not
passed:
* the live 006 schema, RLS and grants report (`aura_timeline_schema_report()`);
* live timeline persistence and idempotency;
* live immutability (UPDATE/DELETE refused for `service_role`);
* live 006 audit triggers.

Also not covered: PostgREST request handling with real JWTs and `notify pgrst` schema reload. The 11
identity-based authorization tests remain **DEFERRED** (no Supabase Auth test accounts).

## Deployment, when approved

Run the file in Supabase Dashboard → SQL Editor. It only adds objects; it changes no existing rows and
is safe to re-run. After that, `test_timeline_persistence.py` can be extended with the 4 live checks.
Nothing would be persisted until a timeline is explicitly requested.
