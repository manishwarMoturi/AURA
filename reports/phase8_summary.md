# AURA Phase 8 summary: event timeline reconstruction and security framework intelligence

**Status:** approved offline and **integrated live** (2026-12-16). Migration 006 is deployed and verified;
the six demonstration investigations are persisted in both modes (12 timelines, 33 mappings, 187
recommendations); a second run was idempotent; existing records are unchanged. Live checks: 27 passed,
0 failed, 1 deferred. External LLM calls remain disabled (0 requests). Details:
`phase8_live_integration_report.md`, `phase8_live_test_results.json`.

## 1. Prerequisite (Phase 7a)

| Item | Status |
|---|---|
| Migration 005 | Live; its 4 live tests passed in Phase 7a |
| Agent and consensus records | 3,355 persisted live (671 × 4 agents + consensus v1.1); a second run was idempotent |
| Consensus semantics | consensus v1.1 (completeness status; strength variation vs contradiction) |
| Groq smoke test | **Not run:** awaiting your confirmation of the Groq account's data-controls and retention settings. Not a Phase 8 prerequisite |
| Identity-based authorization | 11 tests **deferred** (no Supabase Auth test accounts) |

## 2. What was built

* **Event index:** `event_index_v1`, built from the full CERT r4.2 logs. It holds 32,770,222 events in
  39 zstd Parquet files (814.6 MiB), with no losses or duplicates. It is resumable and fingerprinted,
  and full-file SHA-256 is recorded for every raw input.
* **Timeline service:** `TimelineBuilder` v1.1, deterministic, with detection-time and retrospective
  modes, ±3 days by default and a maximum span of 30 days. It is not a LangGraph agent.
* **Sequence rules:** P1–P5 (`sequence_rules_v1.1`, frozen; parameters fixed before any CERT run).
* **ATT&CK:** pinned **v20.1** (SHA-256 `539a843a…10b5`), mapping table v1.1 with 5 rules and statuses
  candidate / context / none.
* **NIST:** curated KB with 34 entries verified against SP 800-53 Rev. 5, CSF 2.0 and SP 800-61 Rev. 3,
  plus 9 recommendation rules. All recommendations are organisational reviews, never actions against
  employees.
* **LLM integration (optional):** an investigation summary through the existing Phase 7a router, using
  sanitizer v1.3 and grounding v1.2. With external calls off, the deterministic template is used.
* **Authorized access:** `InvestigationService`, with access checks for the local index, cache and
  evidence resolution and a hash-chained local audit.
* **Migration 006:** validated locally (288/288 checks); not deployed.

Reports: `event_index_report.md`, `timeline_architecture.md`, `timeline_implementation_report.md`,
`framework_validation_report.md`, `attack_mapping_catalog.json`, `nist_recommendation_catalog.json`,
`timeline_demonstrations.json`, `benchmark_30day.json`, `migration_006_validation_report.md`,
`live_invariance_phase8.json`, `research_evidence_manifest.md`, `phase8_test_results.json`.

## 3. Final-review checklist

| # | Requirement | Result | Evidence |
|---|---|---|---|
| 1 | Full-file SHA-256 integrity of the operational dataset | **Done.** Covers the 5 index inputs (16.2 GB) and 18 LDAP files. `--verify` reports OK, and sizes match the index manifest | `hash_raw_dataset.py`, `raw_sha256.json`, review test 1 |
| 2 | Patterns that start before the assessment and need later evidence to complete | **Done.** Such a match is post-assessment context (`requires_post_assessment_evidence`). A mapping supported only by such matches is `phase=after`; later matches never strengthen an assessed-day mapping. **A defect was found and fixed**: a P4 completed the next day had labelled T1048 `assessed_day`. It is also enforced in migration 006 (`am_post_assessment_phase`) | review tests 2a–2c; 006 checks |
| 3 | Equal timestamps without invented order | **Done.** They are flagged and counted. P4 needs strictly earlier activity. Copies on a window boundary are ambiguous. Grounding v1.2 refuses order claims between equal times; v1.1 had accepted them | review tests 3a–3c |
| 4 | Ambiguous USB pairing cannot strengthen a mapping | **Done.** Overlapping connects, an unpaired or unobserved end, or copies only on a boundary cap T1052.001 at `limited`; the same activity with clear pairing gives `moderate` | review test 4 |
| 5 | No recorded activity vs unavailable data vs unknown coverage | **Done.** Each stream gets `recorded_activity`, `no_recorded_activity`, `unknown_coverage` or `unavailable`, with a reason | review test 5; CERT cases |
| 6 | Application-layer authorization for the local event store, timeline cache and raw evidence | **Done.** Role and dataset checks run before any index or cache access; evidence resolution is senior analyst or admin only, limited to references in the caller's own timeline for that employee; every call is audited | review tests 6a–6e |
| 7 | 30-day investigation performance | **Done.** Over 70 builds: median **407 ms**, p95 **646 ms**, max **767 ms**, peak RSS **621 MB**. The worst case is 9,210 events in 684 ms, with no truncation. Targets (< 2 s, < 1.5 GB) are met | `benchmark_30day.json` |
| 8 | Complete migration 006 local SQL validation | **Done.** Now 295/295 checks (73 for 006, 7 for corrective 007). The 4 live 006 check groups have since **run and passed** | `migration_006_validation_report.md`, `phase8_live_test_results.json` |
| 9 | Research evidence manifest | **Done** | `research_evidence_manifest.md` |
| 10 | Invariance of risk scores, agent results, consensus, alerts and review statuses | **Done.** A read-only live check shows the 671 risk_v1.0 assessments, 24 alerts (all `open`) and 3,355 agent/consensus rows identical to the end of Phase 7a. The `audit_logs` count is unchanged, so nothing has been written since. The only count difference is one Phase 7a self-test `llm_invocations` row, written 5 minutes after the Phase 7a snapshot. Local risk, agent and model artifacts are byte-identical | `live_invariance_phase8.json`; persistence test |

I did not have the text of the earlier "final review and validation" prompt in this session. The
checklist above follows the 10 points restated in your latest message.

## 4. Key results (offline, CERT r4.2 16-employee subset; shared provenance; not performance claims)

* **CCL0068 2010-11-29** (the risk engine's critical false positive): the detection-time view has no
  pattern and **no exfiltration mapping**; the email-volume change alone produces nothing. The
  retrospective view adds only later context marked `after`.
* **BDV0168 2010-07-30 and BTL0226 2010-10-08:** T1052.001 is a candidate (moderate, assessed day), with
  authorisation, device and file sensitivity listed as unobserved.
* **The XGBoost-flagged day without agent findings** (BDV0168 2010-08-10): one P2 pattern and no
  candidate mapping.
* **Cold start** (RJB0088): no pattern; device and file streams are `unknown_coverage`, never zero.
* **Bulk detection-time run, 671 days:** T1052.001 candidates on 77 days. T1567.002 and T1048 appear
  only as context (6 and 28 days). T1074.001 and T1078 are never mapped. Ground truth was joined only
  after the run: 18 of the 28 labelled insider days and 59 of the 643 other days have a candidate. These
  numbers describe the subset; they do not measure detection performance.

## 5. Tests

**Phase 8 suites: 122 passed, 0 failed, 0 blocked, 1 deferred** (the 4 formerly blocked live groups
were executed against Supabase after 006 was deployed). Separate live check list: 27 passed, 0 failed,
1 deferred.

| Suite | Pass | Fail | Blocked | Deferred |
|---|---|---|---|---|
| event_store | 17 | 0 | 0 | 0 |
| timeline_builder | 26 | 0 | 0 | 0 |
| sequence_patterns | 14 | 0 | 0 | 0 |
| attack_mapping | 18 | 0 | 0 | 0 |
| nist_recommendations | 11 | 0 | 0 | 0 |
| framework_narrative | 10 | 0 | 0 | 0 |
| phase8_review | 14 | 0 | 0 | 0 |
| timeline_persistence (`--live`) | 12 | 0 | 0 | 1 (the 11 identity tests, as one record) |

Migration validator: 295/295 (adds 7 checks for corrective migration 007). Earlier suites after the Phase 8 changes all pass:

| Suite | Result |
|---|---|
| llm_router | 27 pass, 3 blocked (external API) |
| llm_security | 33 pass |
| agents | 21 pass |
| agent_consensus | 19 pass |
| agent_orchestration | 14 pass |
| agent_persistence | 10 pass, 5 blocked (live) |
| risk scoring | 27 pass |
| risk temporal | 10 pass |
| ueba | 19 pass |
| behavioral memory | 18 pass |
| semantic memory | 17 pass |
| input validation | 17/17 |
| detection pipeline | 8/8 |
| tabular models | smoke script clean |

**Two pre-existing test problems were fixed (test expectations only, no product code):**
* `test_agent_persistence` pinned the validator total at 215, which broke once 006 checks were added.
  It now checks the 005 group: 56/56.
* `test_detection_pipeline` encoded the superseded 08:00–17:00 rule and had been failing since the
  2026-12-15 working-hour correction. Its expectations now follow 07:00–20:00.

## 6. Performance

| Measure | Value |
|---|---|
| ±3-day query | median 283–285 ms; max 409 ms cold, 322 ms warm |
| 30-day query | median 407 ms, p95 646 ms, max 767 ms; peak 621 MB |
| Index build (one-off) | 337 s, peak 3.0 GB |
| HTTP CSV rescans per investigation | 0 |
| External calls | 0 |

## 7. Limitations

* **Shared provenance:** CERT r4.2 shares provenance with the training data. The 16-employee subset
  (4 insiders) supports demonstrations only.
* **Missing source fields:** CERT has no device identifiers, file paths, upload, DLP or authorisation
  records, ingestion times or time zones. Several ATT&CK behaviours are therefore unobservable and stay
  `no_mapping` with the missing evidence listed.
* **Temporal association only:** patterns are not causation, and candidate mappings are for analyst
  review, not findings about a person.
* **Imperfect HTTP features:** `http_after_hours`, `http_job_sites` and `http_cloud_storage` remain
  imperfectly mapped (73.1%, 60.8%, 85.4%), and the same URL keyword rules affect P3.
* **Uncalibrated scores:** XGBoost and risk scores are not probabilities of malicious intent. Isolation
  Forest stays experimental with weight 0.
* **Workload untested:** the P1–P5 thresholds are fixed in advance; their alert-workload effect has not
  been evaluated beyond the subset counts.
* **Local authorization:** the application-layer checks mirror the database rules, but live identity
  tests are deferred. The local audit chain detects edits; it does not prevent them.

## 8. Live integration (after approval)

| Item | Result |
|---|---|
| Migration 006 | Deployed by you; verified live: 17 tables, RLS, composite FKs, anon denied, service_role SELECT/INSERT only, immutability and audit triggers |
| `am_post_assessment_phase` | Missing at my first live check; corrective `007_post_assessment_phase.sql` written (006 not edited). Present live when the checks ran |
| Persisted | 12 timelines (6 cases × 2 modes), 33 ATT&CK mapping rows, 187 NIST rows, 35 audit entries |
| Idempotency | Second run: 0 new rows; 0 duplicates on the 006 unique keys |
| Invariance | 671 assessments, 3,355 agent/consensus rows, 24 alerts (all `open`) unchanged |
| Storage | 58.5 MB in total; the three 006 tables 1.0 MB |
| Latency | local build median 349 ms; persist median 949 ms; read back median 615 ms |

## 9. Remaining manual actions

1. **Phase 9 architecture approval** (`phase9_backend_architecture_plan.md`).
2. **Groq smoke test:** only after you confirm the Groq data-controls and retention settings.
3. **Supabase Auth test accounts** whenever you want the 11 identity-based tests run.
4. **Institutional approval** before any CERT-derived evidence is sent to an external LLM.

FastAPI and React work has not started.
