# Phase 9b — schema_009 readiness drift: diagnosis and fix (2026-12-17)

## Outcome
`GET /api/v1/health/ready` after the API restart:
`{"status":"ok","version":"phase9_api_v1.0","checks":{"jwt_verifier":"ok","external_llm":"disabled","schema_009":"ok"}}`

No database change was made. Migration 009 was not re-run, the rollback was not executed and nothing was written to Supabase.

## Root cause
Before this fix, `schema_check.evaluate()` compared the live `aura_feedback_schema_report()` with `reports/migration_009_expected_local.json` (the local manifest). The comparison used the raw `md5(prosrc)` and the exact function signature. The live report differed from the local manifest in 27 functions, for two reasons. Neither is a security difference.

| Difference | Functions | Cause |
|---|---|---|
| `body_md5` differs | 26 functions created by migrations 001–008 (for example `aura_is_service()`, `aura_can_access_employee(uuid)`, `aura_check_alert_transition()`, `aura_storage_usage()`) | Line endings. `prosrc` keeps the line endings the SQL client sent. The live bodies are byte-identical to the reviewed bodies with **CRLF** line endings, which is what pasting into the Supabase SQL Editor on Windows produces. The local harness stored those files with LF. PostgreSQL computed both forms from the local `prosrc` (`md5(replace(prosrc, chr(13), ''))` and its CRLF form), and every one of the 26 live hashes equals the CRLF form. |
| signature differs | `match_behavioral_memory` | `real[]` locally versus `extensions.vector` live. This is the documented local pgvector stand-in in validate_migrations_local.py. The body hash matches. |

All 46 functions that migration 009 creates matched live exactly, including body, SECURITY DEFINER, search_path and EXECUTE privileges. Tables, RLS, policies, effective privileges, `status_maintenance_guard`, `config_publication_frozen` and `n_templates` also matched. `anon_grants` was absent from the old manifest (live value 0); it is enforced separately.

Causes ruled out:
- **Revision 3 vs 4.** The guard and all 009 bodies match Revision 4. The file's SHA-256 is `995b0f44…2161`.
- **Missing controls.** None are missing.
- **Readiness cache.** The cache TTL is 60 s, and the drift reproduced from a fresh RPC call.
- **PostgREST schema cache.** The RPC resolved.
- **Wrong project.** The report came from the configured project and matched it.

## Fix (narrow; no security check removed)
**`backend/api/schema_check.py`:**
- The manifest now records `body_md5_lf` and `body_md5_crlf` for every reviewed body. A live hash must equal the recorded hash, or the all-LF or all-CRLF form of the same body. Mixed line endings, or a change of a single character, are still drift.
- The `real[]` → `extensions.vector` substitution is applied only with `environment="deployed"` (the default). The local harness declares `schema_environment = "local_harness"`. A deployed function that still takes `real[]` is drift.
- Stricter than before: each function's SECURITY DEFINER, search_path and anon / authenticated / service_role EXECUTE are now compared. So are unexpected extra functions, the policy set, the RLS table set, `n_templates` and the guard and freeze flags. Previously only body hashes were compared.
- The required checks are unchanged and still return `incompatible`: tables with RLS, the 11 RPCs, closed privileges, the publication freeze and the Revision 4 guard.

**Other files changed:**
- `backend/api/runtime.py`: passes the factories' environment to the check.
- `scripts/local_sql_harness.py`: adds `LocalSqlFactories.schema_environment = "local_harness"`.
- `scripts/test_phase9b_api_sql.py`: computes the line-ending variants from the local `prosrc` and records the substitution in the manifest. Calls are marked as local.
- `reports/migration_009_expected_local.json`: regenerated with 72 functions, each with its variants.
- `scripts/test_schema_readiness.py`: new.

## Tests
| Suite | Result |
|---|---|
| `test_schema_readiness.py` | 12/12: 9 unit tests, 3 live read-only tests |
| `test_phase9b_api_sql.py` (local PostgreSQL with the exact 009 file) | 35 pass / 0 fail / 2 deferred |
| `test_api_endpoints` / `authorization` / `contracts` / `auth` | 29 / 16 (+1 deferred) / 10 / 22 pass, 0 fail |

**Live read-only tests:**
- The live report against the manifest returns `ok`.
- A raw comparison would have failed on exactly the 26 functions that differ only in line endings.
- Tampered copies of the live report are all refused: changed RPC body, changed body of a 001–008 helper, RPC without SECURITY DEFINER, helper executable by anon, an extra function and a removed policy each give drift; a missing guard gives incompatible.

## Limitations
- The check trusts the local manifest produced from the reviewed files. It verifies the reported attributes, not the database owner's actions outside them.
- The real-user authorization tests (Phase 9: 11; Phase 9b: 12) remain deferred until the Supabase Auth test accounts exist.
