# AURA: Research evidence manifest (status at Phase 9: FastAPI backend)

This manifest records how each result was produced, so a reader can trace a claim to its data, code,
version and test. It covers the work through Phase 9 (2026-12-17). SHA-256 values are full-file hashes
computed on 2026-12-16 unless marked otherwise; the model and configuration hashes in §3 were re-checked
on 2026-12-17 and are unchanged.

## 1. Environment

| Item | Value |
|---|---|
| OS / hardware | Windows 11 Home (10.0.26300), 16 GB RAM, CPU only |
| Python | 3.11.9, project `venv` |
| Key packages | pandas 3.1.2, pyarrow 26.0.1, numpy 2.4.6, scikit-learn 1.9.1, xgboost 3.2.0, shap 0.51.0, torch 2.15.0, sentence-transformers 6.3.0, supabase 2.34.2, pydantic 2.14.4, langgraph 1.3.2, groq 1.7.0, google-genai 3.9.0, psutil 7.2.2 |
| Agent dependencies | `requirements-agents.txt` (pinned, hash-checked), SHA-256 `0681747e…ddd9` |
| API dependencies (Phase 9) | `requirements-api.txt` (pinned, hash-checked, installed `--require-hashes --no-deps`), SHA-256 `c785ca3f…a671`. Added only fastapi 0.165.2, uvicorn 0.56.0, starlette 1.10.0, opentelemetry-api 1.46.1; environment before/after in `reports/env/pip_freeze_*_phase9.txt`; `pip check` clean |
| Database | Supabase (PostgreSQL + pgvector). Migrations 001–006 live; the 007 rule (`am_post_assessment_phase`) is present and enforced live (whether it came from 006 or 007 is not recorded; see `phase9_security_review.md` §7). `008_alert_workflow.sql` deployed by the user on 2026-12-17 (SHA-256 below); trigger verified installed live. Local validation: 329/329 on PostgreSQL 17.5; deployed 008 SHA-256 `63f6d373c063893da0406ef992b7ec25b5ea0c59053e33e9efcf2d4aa77cd6da`, function body md5 `34dbd5a7abca69670b03ae1cccb51329` |
| External LLMs | Disabled (`AURA_EXTERNAL_LLM_ALLOWED=false`). **0 external requests** in every phase so far; the Groq smoke test has not been run |

## 2. Datasets

| Dataset | Use | Integrity |
|---|---|---|
| `mdhuzaifa12/CERT-SLM-Dataset-v1` (Hugging Face) | Training, validation and test for the tabular models (Phase 3); risk tuning and held-out partitions (Phase 6) | Splits stored as `data/processed/{train,validation,test}.parquet` |
| CERT Insider Threat r4.2 (CMU SEI), `datasets/r4.2/` | Raw logs for feature extraction (Phase 4/5), the 16-employee live subset (Phase 5–7a), and the Phase 8 event index | Full-file SHA-256 for 23 files in `data/processed/event_index/event_index_v1/raw_sha256.json` (see below). `scripts/hash_raw_dataset.py --verify` reports OK |
| CERT r4.2 answers (`datasets/answers/`) | Offline ground truth only (`data/processed/risk_eval/ground_truth_eval_only.parquet`) | Never an inference input or an event-index input |

Raw CERT r4.2 index inputs:

| File | Bytes | SHA-256 |
|---|---|---|
| logon.csv | 58,514,706 | `a770601339829d544535b3cb08b2f2020a1feaa81bd88cdbfc2d452444f12a13` |
| device.csv | 28,982,749 | `39925627f0219c77dbb39e5a416715298ef47c2fd25322aa44c66cb128d7291d` |
| file.csv | 193,055,265 | `637281bd6d8947b2cccf90bca7096e8cfad711eab1e425c61f886b0e4edfda7f` |
| email.csv | 1,362,101,939 | `2ac157015873ce139f515b931ed83c6140fcd77cee3568565bea7335b318087f` |
| http.csv | 14,536,257,467 | `30c779a3c98d243650e65b6ac77f90327e5b4f0b8a9feb26a55f030f6fa2fb39` |

Hashes for the 18 LDAP monthly snapshots are in `raw_sha256.json`. Note that `LDAP/2009-12.csv` and
`LDAP/2010-01.csv` are byte-identical (`62141725…4a06`).

**Provenance caveat:** the HF dataset was derived from CERT data, so CERT r4.2 is not independent
external validation of any model trained on it. The HF data also mixes several CERT releases: only
148/450 of its test-split users exist in r4.2.

## 3. Models and configurations (unchanged since they were frozen)

| Artifact | SHA-256 | Notes |
|---|---|---|
| `models/tabular/xgboost.json` | `bb9e7169…3464` | Primary classifier. Threshold **0.9271**, unchanged |
| `models/tabular/random_forest.joblib` | `ca1fced6…7431` | Benchmark |
| `models/tabular/isolation_forest.joblib` | `4e54101b…fc43` | Experimental, weight 0 |
| `models/tabular/feature_schema.json` | `80b5e8f2…6c28ee` | 15 features in fixed order |
| `models/tabular/model_metadata.json` | `c5aa2462…5916` | Seeds, parameters, versions |
| `models/risk_scoring/scoring_config_v1.json` | `b171ba19…9ab7` | risk_v1.0. Canonical config hash `47cb176e7c66…2970` (stored live, matches) |
| `models/risk_scoring/normalization_tables.json` | `63175d86…762f` | Fitted on tuning normal days only |
| `models/all-MiniLM-L6-v2/` | (directory) | Local embedding model, unmodified |
| `models/CERT-SLM-v1/` | (directory) | Rejected in Phase 2, preserved as experimental |

## 4. Framework sources (Phase 8)

| Source | Version / tag | SHA-256 |
|---|---|---|
| MITRE ATT&CK Enterprise STIX (`mitre-attack/attack-stix-data`) | v20.1 | `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5` |
| NIST SP 800-53 Rev. 5 OSCAL catalog (`usnistgov/oscal-content`) | v1.6.0 (catalog 5.2.0) | `1cbaf5f25aa1c70610324e278323f1d3be380b9183a0e1f44074976d5da55291` |
| NIST CSF 2.0 OSCAL catalog | v1.6.0 | `0ac12904a4bcd877ec91be8e7ddc27278c88b0088c7db77d60ee24918e2563e2` |
| NIST SP 800-61 Rev. 3 (PDF, DOI 10.6028/NIST.SP.800-61r3) | April 2025 | `e5593d6bb85daecec7e8d9549400c7b3473bcc3f06e469c82218073afa7fba2d` |
| AURA curated KB `nist_kb_v1.0` | 34 entries | `027a4b34…ca33` |

ATT&CK attribution (Terms of Use, `data/frameworks/attack/LICENSE.txt`): "© 2026 The MITRE Corporation.
This work is reproduced and distributed with the permission of The MITRE Corporation."

## 5. Phase 8 versions

| Component | Version |
|---|---|
| Normalization / index | `cert_norm_v2.0` / `event_index_v1` (manifest SHA-256 `333c6306…d748`) |
| URL categories | `url_category_fx_v1.1` (same keyword rules as the imperfect HTTP features) |
| Timeline builder | `timeline_builder_v1.1` |
| Sequence rules | `sequence_rules_v1.1`, frozen hash `bc4d4e9f4c15dcde74685afc12e6bfc935d0efc4359a29714c0bbbbc99857389`. Parameters are identical to v1.0; v1.1 changed only logic, after the final review and before any v1.1 CERT run |
| ATT&CK mapping | `attack_mapping_table_v1.1` (rule version 1.1) |
| NIST recommendations | `nist_recommendation_rules_v1.0` with `nist_kb_v1.0` |
| LLM layer additions | `sanitizer_v1.3`, `framework_grounding_v1.2`, `investigation_prompt_v1.0`, `investigation_summary_schema_v1` |
| Migration 006 | `006_timeline_frameworks.sql`, SHA-256 `2a9192cf…8d10`: deployed and verified live 2026-12-16 |
| Migration 007 | `007_post_assessment_phase.sql`, SHA-256 `9a996a62…0500`: corrective, adds `am_post_assessment_phase` if absent; constraint verified present live |

Migration file hashes (001–006 are deployed and were not modified): 001 `c1ae1048…32fc`,
002 `518ab94f…f757`, 003 `69a1b455…313e`, 004 `c7eebfd4…0d95c`, 005 `5111f5db…9a97`.

## 6. Claim-to-evidence map (Phase 8)

| Claim | Evidence (command → artifact) |
|---|---|
| The index contains all 32,770,222 raw rows with no losses or duplicates | `scripts/build_event_index.py` → `event_index_v1/manifest.json`; `test_event_store.py` (row counts) |
| The index reproduces the independently extracted subset features exactly | `test_event_store.py` (960 user-days × 14 measures) |
| The raw files are the ones the index was built from | `scripts/hash_raw_dataset.py --verify`; `test_phase8_review.py` 1 |
| ±3-day query < 2 s, < 1.5 GB | `test_event_store.py`; `scripts/demo_investigation.py` → `timeline_demonstrations.json` |
| 30-day query < 2 s, < 1.5 GB | `scripts/benchmark_30day.py` → `benchmark_30day.json` (70 builds) |
| Rules are fixed in advance and not tuned on labels | `test_sequence_patterns.py` frozen-hash test; `timeline_architecture.md` |
| No mapping from scores, agents or labels | `test_attack_mapping.py`, `test_timeline_persistence.py` (static import check) |
| Post-assessment, equal-timestamp, ambiguous-pairing and coverage handling | `test_phase8_review.py` 2a–5 |
| Authorization of the local evidence path | `test_phase8_review.py` 6a–6e |
| LLM cannot add mappings or recommendations; zero network when disabled | `test_framework_narrative.py` |
| Migration 006 constraints, RLS, immutability, audit | `scripts/validate_migrations_local.py` → `migration_validation_local.json`; `migration_006_validation_report.md` |
| Existing live results are unchanged | `scripts/live_invariance_check.py` → `live_invariance_phase8.json`; protected-file hashes in `test_timeline_persistence.py` |
| CCL0068 email change gives no exfiltration mapping | `timeline_demonstrations.json`, `test_attack_mapping.py`; live read-back in `phase8_live_test_results.json` |
| Live 006 schema, RLS, grants, immutability, audit; six investigations persisted idempotently | `scripts/persist_investigations_live.py` → `phase8_live_test_results.json`, `phase8_live_persistence.json`; `test_timeline_persistence.py --live` |
| Live records from earlier phases unchanged by Phase 8 | `scripts/live_invariance_check.py` → `live_invariance_phase8.json` (`all_unchanged: true`) |

All Phase 8 test outcomes, including blocked and deferred tests, are in `reports/phase8_test_results.json`.

## 6b. Claim-to-evidence map (Phase 9)

| Claim | Evidence (command → artifact) |
|---|---|
| JWT verification is asymmetric (ES256 via JWKS), fails closed and refuses service-role, anonymous and HS tokens | `test_api_auth.py` (22); live JWKS check in `test_api_live.py` → `phase9_test_results.json` |
| Roles, dataset scope and object-level 404 are enforced by the API | `test_api_authorization.py` (16, synthetic identities, simulated RLS) |
| No service-role fallback; per-request clients; shared pool leaks no credentials or cookies | `test_api_authorization.py` (on-the-wire header test) |
| Alert status changes are atomic compare-and-set | `test_api_endpoints.py` (12-way in memory); `test_api_live.py` (8-way live: one 200, seven 412) |
| Feedback attribution comes from the verified token | `test_api_authorization.py`, `test_api_live.py` |
| Investigations through the API keep temporal integrity and Phase 8 identities; partial saves are detected and repaired | `test_api_endpoints.py` (CERT cases incl. CCL0068) |
| OpenAPI contract with problem+json errors, disclaimers and synthetic examples | `test_api_contracts.py` → `phase9_openapi.json` |
| Latency, memory and concurrency figures | `scripts/benchmark_api.py` → `phase9_performance.json`; live: `phase9_live_latency.json`; `phase9_performance_report.md` |
| Earlier phases unaffected | regression suites (table in `phase9_backend_implementation_report.md`); `scripts/live_invariance_check.py` → `live_invariance_phase9.json` (`all_unchanged: true`) |
| 008 fails closed: only owner/superuser and verified service_role sessions bypass; NULL or unauthorized roles refused; NULL-safe | `validate_migrations_local.py` group `008` (34/34); the 15 correction checks fail (11) against the earlier draft. Live: trigger installed, backend path unblocked, anon refused (`test_api_live.py`). Live refusal of real users not yet tested |

All Phase 9 API test outcomes, including deferred ones, are in `reports/phase9_test_results.json`.

## 6c. Claim-to-evidence map (Phase 9b, migration 009 revision 4, NOT deployed)

009 Revision 4 SHA-256 `995b0f44d09a2764378a1a1adfd6f2e8e02726e7ef236dd257df389416e22161` (Revision 3, the accepted
baseline: `cefe66b7…938e`); rollback `09d65c1f…a192`.

| Claim | Evidence (command → artifact) |
|---|---|
| The exact 009 file applies on a populated 001–008 database and on a clean one, reruns safely, fails atomically and rolls back to an identical privilege/function/constraint snapshot | `validate_migrations_local.py` (545/545, incl. 009 202 + 009-clean 14) → `migration_validation_local.json`; no harness rewriting of 009 |
| Learning labels come from one employee-day policy, identical in SQL and Python | 511 evaluations, 0 mismatches (`validate_009.py` §F) + API boundary sweep at every decision timestamp ±1 µs, 0 mismatches (`test_phase9b_api_sql.py`) |
| Consequential decisions need an independent senior; self-confirmation, stale evidence and stale hashes are refused; concurrent confirmations/submissions serialize | group `009` §C; HTTP-over-SQL tests (concurrent confirmations: exactly one 201) |
| The service-role maintenance path cannot contradict or replace a human decision (Revision 4) | group `009` §F2 (11 checks) + `test_phase9b_api_sql.py` "service-role maintenance path" |
| The API exposes the workflow only through database RPCs with the user's JWT, fails closed without 009, maps errors without leaking database details | `test_phase9b_api_sql.py` (35/35, categories http_sql_local / sql_local) → `phase9b_test_results.json` |
| No application role can publish or activate a scoring configuration; simulated candidates cannot be approved | group `009` frozen-publication tests; HTTP test "candidates … simulated candidates can never be approved" (422); contract test: no activation route |
| Feedback analytics use the same eligibility policy and distinguish no data from zero | HTTP test "analytics use feedback_eligibility_v1" → `feedback_analytics_local_example.json` |
| Simulated feedback did not justify any change to risk_v1.0 | `run_feedback_experiments.py` → `candidate_evaluation_results.json`, `feedback_noise_experiment.csv`; 60/60 runs `baseline_retained` |

### Phase 9b offline learning experiment (for the paper)

* Command: `venv/Scripts/python.exe scripts/run_feedback_experiments.py` (≈25 s, peak RSS ≈0.8 GB);
  checks: `scripts/test_feedback_learning.py` (9/9).
* Script SHA-256 `848622f507a3a41011514d0aaf3e7fe8244739594a8771b2b88f7acdf1eb880c`; `signals.parquet` SHA-256 `bfe82f6b3987f949f47d73ca4f9eab96ca1c5d485d6b89a4b7ab3037687ac9f0`;
  risk_v1.0 content SHA-256 `47cb176e…2970` (canonical 009 hash `ea4abfb0…5901`), normalization `8f48ffca…1b4d`,
  all unchanged after the run.
* Partitions: tuning 141 users / 10 insiders / 9,491 days (selection, simulated feedback); held-out 145 users /
  11 insiders / 10,289 days (evaluation only, ground truth); user-disjoint; in-sample unused.
* Seeds 11, 23, 37, 41, 59; noise symmetric / asymmetric / reviewer-correlated at 0, 5, 10, 20 %.
* Policy (fixed before running, `feedback_learning_v1`): ≥30 eligible, ≥10 per class, reviewer cap 35 %, 3 % non-alert
  audit, 36-point bounded grid, equal alert volume (159 tuning / 182 held-out), HT estimate + bootstrap guard
  (5th percentile > 0 and ≥2 % gain).
* Baseline reproduction: tuning tp 88 / fp 71, held-out tp 119 / fp 63 (= Phase 6).
* Results: 0/60 candidates passed the guard. The unguarded argmax differed from the baseline in 24/60 runs, was
  worse on held-out in 7 (F1 down to 0.080 vs 0.610) and better in 14 (max F1 0.675). Ground-truth ceiling of the
  grid at matched volume: held-out F1 0.645 (k 3, tail 0.95). Two-person confirmation lowered the label error in the
  eligible sample below the injected rate (e.g. 20 % symmetric → 11.3 %), under an independence assumption.
* Negative finding: with ~85 positive samples per run and 3 % audit weights, feedback could not reliably detect a
  ≈+10 % improvement; an unguarded learner would have chosen harmful configurations.

Substitutes used: local identities are minted ES256 tokens / `set role authenticated` + `request.jwt.claims` (not
Supabase Auth users); 002/003 run with the local `real[]` vector stand-in (pgvector not installed). Live tests
(`test_phase9b_live.py`, 12 checks) are prepared and deferred.

## 7. What must not be claimed from this work

* Detection performance from the 16-employee subset (4 insiders), or from any CERT-derived run, as
  independent validation.
* Risk scores, XGBoost scores or normalized contributions as probabilities of malicious intent.
* Candidate ATT&CK mappings as findings that a technique was used. Temporal associations as causation.
* That `http_after_hours`, `http_job_sites` and `http_cloud_storage` are faithfully reproduced. Their
  exact-match rates against the HF reference were 73.1%, 60.8% and 85.4%, and the original definitions
  are unavailable.
* That the audit logs are tamper-proof. The database and local hash-chained logs make edits detectable
  to non-owners; they do not prevent edits by owners.
* That the 12 persisted investigations represent the population: only six hand-selected cases are
  stored; other timelines are generated on demand.
* That live identity-based authorization has been tested. Those 11 tests are deferred (no Supabase Auth
  test accounts). The Phase 9 live API tests use the secret-key path and are **not** evidence of user-level
  RLS behaviour.
* That Phase 9 security validation is complete, or that alert transitions are enforced by the database
  (008 is installed live, but its refusal of real signed-in users has only been tested locally).
* That the API latency figures generalise: one laptop, one network, five samples per live endpoint.
* That Phase 9b human-centered review is live or validated with real users: migration 009 is not deployed,
  and its tests used local stand-in identities.
* Any improvement from feedback learning: no candidate passed the guard (0/60 simulated runs), and simulated
  feedback reflects CERT labels with a parametric noise model, not real analyst behaviour.
* That two-person review halves label noise in practice: the reduction measured assumes independent reviewers.
* That analyst confirmation or agreement rates measure detection accuracy.

## 8. Reproduction order (offline)

1. `scripts/hash_raw_dataset.py --verify` (raw integrity)
2. `scripts/build_event_index.py` (skips streams that are up to date)
3. `scripts/test_event_store.py`, `test_timeline_builder.py`, `test_sequence_patterns.py`,
   `test_attack_mapping.py`, `test_nist_recommendations.py`, `test_framework_narrative.py`,
   `test_phase8_review.py`, `test_timeline_persistence.py`
4. `scripts/demo_investigation.py`, `scripts/benchmark_30day.py`
5. Optional, read-only: `scripts/live_invariance_check.py`
6. Phase 9: `scripts/test_api_auth.py`, `test_api_authorization.py`, `test_api_endpoints.py`,
   `test_api_contracts.py`, `scripts/benchmark_api.py`; live (creates and deletes a temporary
   `aura_selftest_api` fixture): `scripts/test_api_live.py`
7. Run the API: `venv\Scripts\python.exe -m uvicorn backend.api.main:app --workers 1 --port 8000`
8. Phase 9b: `scripts/validate_migrations_local.py`, `scripts/test_phase9b_api_sql.py`,
   `scripts/run_feedback_experiments.py`, `scripts/test_feedback_learning.py`,
   `sh scripts/run_phase9b_regression.sh`; after deployment + accounts: `scripts/test_phase9b_live.py --execute`
