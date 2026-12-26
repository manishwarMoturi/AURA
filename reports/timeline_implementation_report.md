# AURA Phase 8: Timeline and framework implementation report

All results are offline, from the full CERT r4.2 event index (`event_index_v1`). External LLM calls
were disabled throughout and 0 network calls were made. Nothing was written to Supabase.

## 1. Components implemented

| Package / file | Purpose |
|---|---|
| `backend/services/timeline/configuration.py` | Versions, paths, working hours (07:00–20:00), windows (default ±3, max span 30), timeline parameters, frozen sequence-rule parameters |
| `timeline/indexer.py`, `scripts/build_event_index.py` | Chunked, resumable, fingerprinted Parquet index build (see `event_index_report.md`) |
| `timeline/contracts.py` | `NormalizedEvent`, `TimelineItem`, `PatternMatch`, `Timeline` (frozen dataclasses) |
| `timeline/event_store.py` | Employee + time-range queries over the index, coverage, manifest/version checks |
| `timeline/session_builder.py` | Logon sessions per computer, unlock/extra logons, orphans, missing logoffs, overlaps |
| `timeline/device_window_builder.py` | USB windows per computer, ambiguity flags, copy association |
| `timeline/sequence_patterns.py` | P1–P5 rules (sequence_rules_v1.1, frozen) |
| `timeline/timeline_builder.py` | timeline_builder_v1.1: modes, windows, cutoff, ordering, phases, per-stream coverage status, equal-timestamp detection, `timeline_key` |
| `timeline/investigation_service.py` | Authorized entry point: `AccessContext` checks before index, cache and evidence access; hash-chained local audit |
| `timeline/persistence.py` | Rows for migration 006, validation mirroring the DB constraints, local and Supabase stores |
| `backend/services/frameworks/attack_knowledge_base.py` | Pinned ATT&CK v20.1 loader (hash, version, revoked/deprecated) |
| `frameworks/attack_mapper.py` | attack_mapping_table_v1.1 (5 rules) |
| `frameworks/nist_knowledge_base.py` | Curated, source-verified nist_kb_v1.0 (34 entries) |
| `frameworks/nist_recommender.py` | nist_recommendation_rules_v1.0 (9 rules), language guard |
| `frameworks/narrative.py`, `frameworks/grounding.py` | Investigation payload, deterministic template, grounding v1.2 |
| Phase 7a LLM layer (additive) | `INVESTIGATION_SUMMARY` task and schema, `sanitize_investigation_evidence` (sanitizer_v1.3), routing gemini → groq → template |
| `backend/database/migrations/006_timeline_frameworks.sql` | 3 tables, consistency keys, RLS, grants, immutability, audit. **Validated locally, not deployed.** |
| `scripts/demo_investigation.py` | Six-case demonstration and 671-day bulk run |
| `scripts/hash_raw_dataset.py` | Full-file SHA-256 record and verification of the raw CERT files |
| `scripts/benchmark_30day.py` | Maximum-span (30-day) investigation benchmark |
| `scripts/live_invariance_check.py` | Read-only live comparison against the end-of-Phase-7a state |

Timeline reconstruction is not a LangGraph agent. The four Phase 7a agents, consensus v1.1, risk_v1.0
and the XGBoost threshold (0.9271) are unchanged.

## 2. Demonstration cases (`timeline_demonstrations.json`)

"Stored" columns come from the existing Phase 6/7a results and were not recomputed. "GT" is offline
ground truth, joined only after all results were computed, for description.

| Case | Stored risk / XGBoost / agent domains | Detection-time view | Retrospective view (±3 d) | GT |
|---|---|---|---|---|
| **Normal**: JCR0921 2010-08-12 | low / normal / none | 93 items; no pattern; T1567.002 and T1048 `no_mapping`; data-gap reviews only (AU-8, CA-7, ID.IM-01, PR.PS-04) | 117 items; same | not insider |
| **Cold start**: RJB0088 2010-08-02 | incomplete, no band / normal / all agents insufficient history | 43 items; no pattern; no mapping rows; REC-TIMESTAMPS only. Device and file streams flagged "never observed for employee", not zero | 106 items; no pattern | not insider |
| **BDV0168 2010-07-30** | medium / normal / device, file, logon | 129 items (6 USB windows, 15 copies); P1×4, P2×2, P5×1, all on the assessed day; **T1052.001 candidate, moderate**; T1074.001, T1048, T1078 `no_mapping`; media-policy, device-logging, triage, preservation reviews | 157 items; same patterns (the later days add no pattern) | insider day |
| **BTL0226 2010-10-08** (XGBoost missed, review alert) | critical / normal / file | 105 items; P1, P2 on the assessed day, plus P1, P2×2, P5 on earlier days; **T1052.001 candidate, moderate, phase assessed_day** | 127 items; same; warning that the employee's file activity ends inside the window | insider day |
| **CCL0068 2010-11-29** (critical false positive) | critical / normal / email | 20 items; **no pattern, no candidate**; only T1052.001 `no_mapping` (USB without copies) | 88 items; P4 and P1 only **after** the assessed day, so T1052.001 candidate (limited) and T1048 context (weak), both `phase=after`, `post_assessment_context=true` | not insider |
| **XGBoost flag without agent finding**: BDV0168 2010-08-10 | medium / suspicious / none | 57 items; one P2 (after-hours session with a USB connection, no copy); T1052.001 `no_mapping` | 132 items; same | insider day |

What the cases show:
* **CCL0068:** the email-volume change that drove the critical band produces **no ATT&CK mapping** in
  the detection-time view. The retrospective view adds only later, labelled context and does not alter
  the stored assessment.
* **XGBoost flags with no pattern:** the timeline can sit on the same side as the agents. On the
  BDV0168 2010-08-10 flag, nothing in the recorded event sequence reaches a candidate mapping.
* **Cold start and coverage:** absent streams are reported as gaps, never as "no activity". For RJB0088
  and JCR0921 the device and file streams are `unknown_coverage` (the employee never appears in them).
  On CCL0068's assessed day the file stream is `no_recorded_activity`, a recorded zero inside the
  employee's observed span.
* **Sample template narrative** (BDV0168, retrospective): "S3: removable-media copies inside a USB
  connection window, from hour 5.86 to hour 5.89 relative to the start of the assessed day, involving 9
  timeline item(s)." Every narrative passed grounding; status `policy_blocked`, provider template,
  0 attempts.

## 3. Bulk detection-time run (671 subset employee-days)

| Pattern | Days | Recommendation rule | Days |
|---|---|---|---|
| P1 copy inside USB window | 77 | REC-TIMESTAMPS (dataset-wide gap) | 671 |
| P2 after-hours session with device activity | 19 | REC-FEATURE-MAPPING (URL categories) | 547 |
| P3 cloud visit near copy | 6 | REC-DEVICE-LOGGING | 98 |
| P4 external attachment after device activity | 28 | REC-TRIAGE / REC-PRESERVE | 86 / 86 |
| P5 repeated after-hours device sessions | 8 | REC-MEDIA-POLICY | 77 |
| | | REC-DLP-COVERAGE / REC-CORRELATE | 33 / 33 |
| | | REC-AUDIT-COVERAGE | 2 |

Mapping counts are in `framework_validation_report.md` §4. REC-TIMESTAMPS fires on every day because the
whole dataset lacks time zones. It is a data-source recommendation, not something about the employee.

## 4. Performance

| Measure | Value | Target |
|---|---|---|
| Timeline query, ±3 days, cold (12 case builds) | median 285 ms, max 409 ms | < 2 s |
| Warm | median 283 ms, max 322 ms | < 2 s |
| Bulk detection-time ±3 days, 671 days | 188.7 s; median 261 ms, p95 453 ms, max 583 ms | |
| **30-day window** (70 builds: 6 demo + 24 seeded-random subset days + 5 heaviest-web employees, both modes; `benchmark_30day.json`) | **median 407 ms, p95 646 ms, max 767 ms**; the heaviest case is MSS0001 with 9,210 events in 684 ms; no truncation | < 2 s |
| 30-day peak RSS | 621 MB | < 1.5 GB |
| Max RSS sampled in the demo process (including KBs) | 558 MB | < 1.5 GB |
| `test_event_store` dedicated query test | cold 221 ms, warm 166–182 ms, 569 MB | |
| Index build (one-off) | 337 s, peak 3.0 GB (http stream) | reported separately |
| HTTP CSV rescans per investigation | 0 | 0 |
| External LLM calls | 0 | 0 |

Cold and warm times are close because the per-query cost is dominated by reading and filtering one
compressed bucket file per stream, not by first-open overhead.

The first 30-day run used `tracemalloc` and reported a median of 2.4 s and a max of 7.2 s. Profiling
showed that tracemalloc caused about a 6× slowdown, and that session summaries rescanned every event
for each session. The counts now use per-computer sorted timestamps with binary search (identical
results; builder tests unchanged), and memory is sampled from RSS instead. Only the final run is
reported above.

## 5. Corrections made during implementation

1. **Grounding (v1.0 → v1.1):** candidate overstatement is now checked per sentence, so a negation in
   another sentence no longer excuses it. Found by `test_framework_narrative.py`.
2. **Mapping phase:** a mapping is `assessed_day` when any supporting pattern is on the assessed day.
   Before this, it showed the earliest phase, so BTL0226 read "before". No mapping had been persisted.
   A regression test was added.
3. **Indexer:** NaN external-domain values are converted to null, and the disk estimate uses
   `min(64 MB, file size)` for small files.
4. **Builder:** it sorts events itself, so out-of-order store output gives an identical timeline.

Changes after the final review (v1.1, all before any v1.1 CERT run; rule parameters unchanged):

5. **Post-assessment completion:** a match that starts on or before the assessed day but needs later
   evidence is post-assessment context. A mapping supported only by such matches is `phase = after`;
   later matches never strengthen an assessed-day mapping. A defect was found here by
   `test_phase8_review.py` 2a: a P4 started on the assessed day and completed the next day had produced
   a T1048 row labelled `assessed_day`. It is now fixed and also enforced in migration 006
   (`am_post_assessment_phase`).
6. **Equal timestamps:** they are flagged and counted. P4 requires strictly earlier device activity.
   Copies on a USB window boundary are ambiguous. Grounding v1.2 refuses any order claim between equal
   start times (v1.1 had accepted "before").
7. **Ambiguous USB pairing:** it can no longer raise T1052.001 to `moderate`.
8. **Coverage:** an explicit per-stream status (`recorded_activity`, `no_recorded_activity`,
   `unknown_coverage`, `unavailable`).
9. **Authorization:** `InvestigationService` for the local index, cache and evidence resolution.
10. **Performance:** binary-search session counts (see section 4).

The bulk pattern, mapping-status and recommendation counts are identical under v1.1 on the 671 subset
days.

## 6. Limitations

* **Temporal association only:** a pattern says two recorded events were close in time, not that one
  caused the other. No upload, exfiltration, sensitivity or intent is inferred.
* **Missing source fields:** CERT lacks device identifiers, file paths, upload/DLP records, ingestion
  times and time zones. The affected rules list these as unobserved, and the data-gap recommendations
  name them.
* **Fixed thresholds:** the P1–P5 parameters were fixed in advance. Their effect on alert workload has
  not been evaluated beyond the descriptive subset counts above.
* **Small subset:** the 16 employees (4 insiders) share provenance with the training data. None of these
  counts is a detection-performance claim.
* **Imperfect URL categories:** the URL-category limitation behind `http_after_hours`, `http_job_sites`
  and `http_cloud_storage` also affects P3 and the web blocks.
