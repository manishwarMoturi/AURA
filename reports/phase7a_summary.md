# AURA Phase 7a: summary (LLM integration and multi-agent intelligence)

**Status (2026-12-16):**
- Agents, consensus and LLM infrastructure are implemented and tested.
- **Migration 005 is deployed live.** 3,355 deterministic agent and consensus results are stored, and the run is idempotent.
- `risk_v1.0`, alerts and review statuses are unchanged.
- **External LLM calls: 0 so far.** The Groq smoke test is prepared and waits for your confirmation that the account's Data Controls and retention were checked (§9). CERT-derived data stays local until institutional approval.

## 1. Gate from Phase 6 (passed before Phase 7a)
- Live idempotency pass over 16 employees: 0 new assessments, 0 new alerts, 0 mismatches, 0 status changes, config hash equal to the frozen `risk_v1.0`.
- 5 live risk tests: pass.

## 2. Implemented components
- `backend/services/llm/`:
  - contracts, configuration, sanitizer (`sanitizer_v1.2`), grounding (`grounding_v1.1`), cache, rate limiter and circuit breaker, router (`llm_router_v1.0`), prompts;
  - providers: Groq, Gemini, Template (`template_v1.2`), Fake.
- `backend/services/agents/`: contracts, context loader, base, four agents (`agent_v1.0`), consensus (`consensus_v1.1`), narrative, LangGraph orchestrator (`agent_graph_v1.0`), persistence.
- `backend/database/repositories.py`: agent-result, narrative and invocation methods, plus a bounded batch insert (`insert_agent_results_batch`) for the Supabase and local backends.
- `backend/database/migrations/005_agent_intelligence.sql`: **deployed**.
- Scripts:
  - `run_agents_cert.py`, `persist_agents_live.py`, `demo_agents_cert.py`, `groq_smoke_test.py` (not yet run), `agent_test_common.py`;
  - six test suites.
- Configuration: `requirements-agents.txt` (21 hash-pinned packages); `.env.example` Phase 7a variables (switch off); `.gitignore` covers the LLM cache and agent outputs.

## 3. Live database integration (migration 005)

| Item | Result |
|---|---|
| Live table counts | employees 16 · daily_activity_features 960 · behavioral_baselines 6,720 · behavioral_memory 960 · detection_results 671 · alerts 24 · analyst_feedback 0 · risk_scoring_config 1 · risk_assessments 671 · **agent_results 3,355** · agent_narratives 0 · llm_invocations 1 (selftest metadata row) · audit_logs 1,494+ |
| New records | 671 each of behavior, device, communication, file_access and consensus = **3,355** |
| Idempotency | run 1: 3,355 created (17.0 s, 5.1 ms/row, batches of 200); run 2: 0 created, 3,355 existing (13.6 s) |
| Identity check before writing | 671/671 live assessments matched the local recomputation on versions and scores; 0 problems |
| Risk and alert invariance | assessments and alerts fingerprints identical before and after; 24 alerts, all open; other counts unchanged |
| Narratives | none stored. Template text is reconstructible, and FakeProvider output is never stored as provider output. |
| Storage | `agent_results` 8.6 MB; AURA schema 57.3 MB in total (48.8 MB before) |
| Live 005 tests | **4/4 pass** (see §7) |

## 4. Consensus review (`agent_consensus_report.md` §5–6)

| Issue you raised | Resolution in `consensus_v1.1` (`risk_v1.0` unchanged) |
|---|---|
| All agents cold start vs assessed with no findings | New `assessment_completeness` (complete / incomplete / not_assessed / failed). A not-assessed consensus row has status `insufficient_history` or `not_available`, and its text says no finding is made either way. On CERT: 592 complete, 79 not_assessed. The case-summary template matches. |
| Strength variation vs genuine contradiction | `cross_domain_strength_variation` (41 days) moved to `variations`. Disagreements are now model-vs-agent only: 40 `agent_finding_without_model_flag`, 19 `model_flag_without_agent_finding` (20 → 19 because one flagged day is cold start), 612 none. |
| CCL0068 2010-11-29: critical with only an email finding | Noisy-OR of XGBoost 0.819 and UEBA 0.844 = **97.17**, against a daily critical cut of 96.93. XGBoost's contribution comes from the 98.2nd percentile of normal days, although the raw 0.903 is below its own 0.927 threshold. Its domains (device, logon) come from population-level SHAP features, and UEBA's from email, so the sources were non-overlapping and the day counted as corroborated. Under `band_basis = accumulated`, a corroborated daily critical overrides the accumulated band (52.98, which alone would be medium). The agents found no personal change in device or logon. v1.1 now shows "engine domains without agent finding" (67 of 671 days). No change to `risk_v1.0`; two ideas for any future evaluated v2.0 are recorded. |

## 5. Package versions (verified, hash-pinned)
- langgraph 1.3.2, langgraph-checkpoint 4.3.2, langgraph-prebuilt 1.1.3, langgraph-sdk 0.4.16.
- langchain-core 1.9.4, langchain-protocol 0.0.22, langsmith 0.16.12 (tracing off).
- groq 1.7.0, google-genai 3.9.0, google-auth 2.63.4.
- meteorjson 3.13.0 (maintained until 2027-05-31).
- pydantic 2.14.4.
- 0 upgrades; `pip check` clean.

## 6. Security and privacy verification
- **Sanitizer and grounding:** 33 security tests. Covered: planted identifiers, secrets and injections; tampered payloads (blocked on every path, including offline); real CERT payloads clean; intent, employment and score language rejected; overstated changes rejected.
- **External calls:** off by default. The `.env` switch is `false`. Gemini is listed in your `.env` allow-list, but the smoke test forces a Groq-only allow-list and routing in-process. I recommend removing `gemini` from `AURA_LLM_ALLOWED_PROVIDERS` yourself.
- **Live database:**
  - anon is denied on all agent tables;
  - the service role cannot UPDATE or DELETE agent rows or invocations;
  - immutability and append-only triggers are active;
  - invocation rows hold metadata only, with the actor set by trigger.
- **No secrets in reports:** a scan found no API keys.
- **Licence position for CERT-derived data:** unchanged. It needs institutional approval before any external use.

## 7. Tests

| Suite | Pass | Fail | Blocked |
|---|---|---|---|
| llm_router | 27 | 0 | 3 (live Groq, live Gemini, account checks) |
| llm_security | 33 | 0 | 0 |
| agents | 21 | 0 | 0 |
| agent_consensus | 19 | 0 | 0 |
| agent_orchestration | 14 | 0 | 0 |
| agent_persistence (`--live`) | 14 | 0 | 1 (11 identity tests, deferred) |
| **Total** | **128** | **0** | **4 entries** |

By category: synthetic 108, CERT integration 15, local SQL 1, **live Supabase 4 (pass)**, external API 0 (3 blocked).

Regression after the install: all earlier suites passed (Supabase 47/0 with 11 deferred, risk 27, 10 and 21, behavioral memory 18, UEBA 19, semantic memory 17, tabular, pipeline), the migration validator 215/215, `pip check` clean.

## 8. Runtime and memory
- Agent graph: 21.5 ms per employee-day.
- Full local CERT run: 193 s.
- Live persistence: 17 s for 3,355 rows.
- Peak memory 935 MB.
- Demonstrations: 46 s, 842 MB.

## 9. Groq smoke test: prepared, not run
`scripts/groq_smoke_test.py --confirm-data-controls-checked`:
- **Fixtures:** entirely artificial values (4 agent narratives and 1 case summary); no CERT, Supabase or snapshot data.
- **Provider scope:** Groq-only in-process; Gemini is never constructed; `.env` is never modified.
- **Switch:** forced back to `false` in a `finally` block.
- **Model check:** one model-list call verifies `openai/gpt-oss-20b` before any generation, and the run stops if the model is missing or on auth errors.
- **Cap:** **≤ 10 generation attempts including retries**, enforced by a budget file persisted per UTC day.
- **Recorded:** requests, tokens, latency, grounding and fallback.
- **Offline check:** the fixtures pass the sanitizer, and their template narratives pass grounding with 0 network attempts.
- **Waiting on:** your confirmation that Groq Data Controls and retention were checked. I can't see that setting through the API.

## 10. Remaining blocked and deferred
- Live Groq smoke test and account model/limit checks: awaiting your confirmation.
- Live Gemini: disabled by decision.
- 11 identity-based authorization tests: deferred (no Supabase Auth test accounts).
- External calls for CERT-derived data: not allowed until institutional approval.

## 11. Limitations
- **Inherited:**
  - three imperfect HTTP features (`http_after_hours`, `http_job_sites`, `http_cloud_storage`);
  - training-time feature definitions unavailable;
  - shared provenance, so not independent validation;
  - uncalibrated XGBoost scores;
  - experimental Isolation Forest.
- **Agents:** they describe personal deviations and are not detectors; there are only 4 insiders in the subset.
- **Risk engine:** the `risk_v1.0` corroboration property shown by CCL0068 is documented, not changed.
- **Dependency horizon:** meteorjson maintenance ends 2027-05-31.

## 12. Next phase
The Phase 8 architecture is drafted in `reports/phase8_architecture_plan.md`: event timeline reconstruction and evidence-grounded ATT&CK and NIST recommendations. It is design only, with 4 decisions listed for you.
