# AURA Phase 8: Timeline and framework architecture (as implemented)

The investigation pipeline is a **separate, deterministic service**, not a fifth LangGraph agent. It
runs on demand for one authorized employee-day or alert. It reads only the local event index. It never
changes risk_v1.0 scores, bands, XGBoost results, agent findings, consensus or alerts.

```
EventStore (event_index_v1, local Parquet)
   │  employee + [window_start - lookback, cutoff)
   ▼
TimelineBuilder (v1.1) ── session_builder ── device_window_builder ── email bursts / web blocks
   │  items (observed / inferred), phases, warnings, timeline_key
   ▼
sequence_patterns (P1-P5, frozen sequence_rules_v1.1)
   ▼
AttackMapper (attack_mapping_table_v1.1, ATT&CK v20.1 pinned)   NistRecommender (nist_kb_v1.0)
   │  candidate_mapping / context_only / no_mapping                │ organisational reviews only
   └───────────────┬───────────────────────────────────────────────┘
                   ▼
   optional investigation summary: Phase 7a LLMRouter (policy gate → sanitizer_v1.3 → grounding
   framework_grounding_v1.2 → template fallback). External calls OFF: always the template.
                   ▼
   persistence (migration 006, NOT deployed): investigation_timelines, attack_mappings,
   security_recommendations. Immutable, idempotent, RLS.
```

## Access path

Callers reach the event index only through `InvestigationService`
(`backend/services/timeline/investigation_service.py`). It reuses `AccessContext`, the application-layer
mirror of the 003 RLS helpers, because the local Parquet index, the timeline cache and evidence
resolution are outside Supabase RLS.

| Operation | Allowed roles | Other rules |
|---|---|---|
| `investigate` (timeline + mappings + recommendations) | analyst, senior_analyst, admin, service | Dataset must be in the caller's allowed datasets; auditors are refused; employee id format checked |
| Timeline cache (in-process LRU, 64 entries) | same as `investigate` | Authorization runs **before** the cache lookup, so a hit never bypasses it. The key includes dataset, employee, mode, window, alert flag and every version |
| `resolve_evidence` (one normalized indexed event) | senior_analyst, admin, service | Only for a reference that belongs to a timeline built in this service for the same employee; no arbitrary or cross-employee lookups; never returns raw CSV text |
| Audit | every call, allowed or denied | Local hash-chained JSONL (`data/processed/investigation_audit/audit.jsonl`). Edits are detectable on verification; it is not tamper-proof against file-system access |

`EventStore`, `TimelineBuilder` and the mappers are backend internals and must not be exposed to API
callers directly.

## Inputs and forbidden inputs

| Component | Takes | Never takes |
|---|---|---|
| TimelineBuilder | employee id, assessed date, mode, window | labels, incident dates, risk scores, agent output |
| sequence_patterns | timeline items | same |
| AttackMapper | the timeline (items + patterns) | risk scores, XGBoost score, agent strength, ground truth |
| NistRecommender | timeline, mappings, `alert_open` flag | same; `alert_open` only adds triage/preservation reviews |

A static test confirms that the timeline and frameworks packages import no ground-truth, risk-engine or
agent-persistence code (`test_timeline_persistence.py`).

## Modes, windows, cutoff

* **detection_time:** the window is `[D-before, D]` and the cutoff is the start of D+1. Events at or
  after the cutoff are dropped even if the store returns them (tested). Event time is used as a proxy
  for availability, because CERT has no ingestion time; the warning
  `ingestion_time_unavailable_event_time_used` says so.
* **retrospective:** the window is `[D-before, D+after]`, with a default of ±3 days and a maximum total
  span of 30 days. Items and patterns are phased `lookback` / `before` / `assessed_day` / `after`.
  Anything that depends only on later days carries `post_assessment_context = true`. Retrospective
  evidence is never written back to risk, agent or alert records.
* Mode, window start/end, cutoff and every version are part of `timeline_key` (SHA-256) and of the 006
  unique key.

## Timeline reconstruction rules (timeline_builder_v1.1)

| Topic | Rule |
|---|---|
| Ordering | (timestamp, stream order, source row): stable and deterministic, independent of store order. For **equal timestamps** this is a display order only, not chronology. Groups of equal timestamps are counted (`equal_timestamp_groups`) and flagged `equal_timestamps_present_order_unknown`. No rule infers "before"/"after" between them: P4 needs strictly earlier device activity, and grounding refuses any order claim between equal times |
| Lookback | 24 h before the window, used only to pair sessions and USB windows that started earlier; lookback-only items are not returned |
| Logon sessions | Paired per (employee, computer). A further logon inside an open session counts as an additional logon or unlock and does not open a new session. A missing logoff leaves `end = null` with a warning. A logoff without an observed logon becomes `orphan_logoff`. Sessions longer than 24 h are not closed artificially; they are flagged. |
| Multiple computers | Sessions on different computers that overlap are both flagged `overlapping_sessions` |
| Midnight | Items crossing midnight are flagged and phased by their start |
| USB windows | Connect/disconnect pairing per computer (LIFO). The device identifier is always null, because CERT has none. Overlapping connects are flagged `overlapping_connects` / `ambiguous_pairing`, and **no claim is made that they are the same physical device**. Missing and orphan disconnects are explicit. |
| File copies | A copy is associated with a USB window on the **same computer** whose observed interval contains it (`relation = inferred_temporal_association`). Otherwise it gets a warning. Copies on another computer are never associated. |
| Email | One item per message (counts only), plus bursts of 3 or more messages with gaps of 15 minutes or less |
| Web | Hourly blocks: counts and category counts only, no domain names in items |
| After hours / weekend | 07:00–20:00 local time is working hours. 06:59:59 and 20:00:00 are after hours; 07:00:00 and 19:59:59 are not. Saturday and Sunday are weekend. |
| Coverage | Each stream gets an explicit status in `stats.stream_coverage`: `recorded_activity`; `no_recorded_activity` (the window is inside the dataset range and the employee's observed span, and nothing was recorded: a recorded zero); `unknown_coverage` (the employee was never observed in the stream, or the window extends beyond their observed span, so absence cannot be told apart from non-collection); `unavailable` (stream not indexed, or window outside the dataset range). Missing or unknown data is never presented as zero activity. |
| Copies on a window boundary | A copy at exactly the connect or disconnect second is contained, but its order relative to that event is unknown. It is flagged `copy_timestamp_equals_usb_window_boundary` and treated as ambiguous pairing |
| Relations | `observed` (both ends recorded) vs `inferred_temporal_association` (time overlap only) vs `unpaired` |

## Sequence rules (sequence_rules_v1.1; frozen hash `bc4d4e9f…7389`)

| Id | Matches when | Parameter |
|---|---|---|
| P1 | 1 or more removable-media copies inside an observed USB window on the same computer | min copies 1 |
| P2 | An after-hours logon session that contains device activity on the same computer | requires device activity |
| P3 | A cloud-storage-category web visit within 60 min of a removable-media copy | 60 min, inclusive |
| P4 | An external-recipient email with 1 or more attachments within 120 min **strictly after** device activity | 120 min; an equal timestamp does not count |
| P5 | 2 or more after-hours sessions with device activity in the window. Pre-assessment sessions are used when they suffice; later sessions never extend them | min 2 sessions |

v1.1 changes logic only; the parameters are identical to v1.0:
* P1 marks `unambiguous_device_pairing` as matched or missing. Pairing is ambiguous with overlapping
  connects, an unpaired or unobserved end, or copies only on window boundaries or in several windows.
* A match that **starts at or before the assessed day but needs a later event to complete** gets the
  matched condition `requires_post_assessment_evidence` and `post_assessment_context = true`.
* P4 requires strictly earlier device activity, and P5 prefers pre-assessment sessions.

These parameters were fixed before any CERT run, from the rule definitions. None were tuned on labels,
held-out users or the 16-employee demo. Every match lists matched and missing conditions, parameters,
limitations and its temporal relation type. **A temporal association is not causation**, and no rule
infers an upload, data exfiltration, file sensitivity or intent.

## ATT&CK mapping table (attack_mapping_table_v1.1, ATT&CK Enterprise v20.1)

| Rule | Technique | Result |
|---|---|---|
| M-USB-01 | T1052.001 Exfiltration over USB | `candidate_mapping` if P1 matches: `limited`, or `moderate` only if an **unambiguously paired** P1 copy is also inside P2/P5 after-hours activity. Ambiguous pairing never raises strength. USB use without copies gives `no_mapping`. Authorisation, device ownership, file sensitivity and whether data left organisational control are always listed as unobserved. |
| M-STAGE-01 | T1074.001 Local Data Staging | Always `no_mapping` on CERT: file.csv records only copies to removable media, with no local staging or paths |
| M-CLOUD-01 | T1567.002 Exfiltration to Cloud Storage | P3 gives `context_only`/`weak`. Visits alone give `no_mapping`. An upload is never asserted. |
| M-EMAIL-01 | T1048 Exfiltration Over Alternative Protocol | P4 gives `context_only`/`weak`. External email with attachments alone gives `no_mapping`. |
| M-ACCT-01 | T1078 Valid Accounts | Always `no_mapping`: after-hours logons and extra PCs alone do not indicate account misuse |

Pre-assessment and post-assessment matches are never mixed. If any supporting match is complete without
later evidence, only those matches support the mapping and set its strength. Otherwise the mapping is
built from post-assessment matches and has `phase = after` and `post_assessment_context = true`. This
includes matches that start on the assessed day but complete later, and migration 006 enforces it with
`am_post_assessment_phase`. For pre-assessment support, `phase` is `assessed_day` if any supporting
match falls on that day, otherwise the latest earlier phase. Technique names, IDs, tactics and URLs are checked against the
pinned STIX bundle at start-up; a revoked, deprecated or renamed technique stops the mapper.

## NIST recommendations (nist_recommendation_rules_v1.0, nist_kb_v1.0)

| Rule | Trigger | Entries (framework:identifier) |
|---|---|---|
| REC-MEDIA-POLICY | P1 matched (evidence) | SP 800-53 MP-7, AC-20(2) |
| REC-DEVICE-LOGGING | any USB window or orphan disconnect; the source has no device id (data gap) | SP 800-53 AU-3, AU-12, CM-8; CSF PR.PS-04 |
| REC-AUDIT-COVERAGE | unpaired or ambiguous logon/USB records (data gap) | SP 800-53 AU-2, AU-6; CSF DE.CM-09 |
| REC-TIMESTAMPS | time zone unknown (data gap) | SP 800-53 AU-8; CSF PR.PS-04 |
| REC-DLP-COVERAGE | P3 or P4 matched (evidence) | SP 800-53 SC-7(10), SI-4(4); CSF DE.CM-09 |
| REC-CORRELATE | P3 or P4 matched (evidence) | SP 800-53 AU-6(3); CSF DE.AE-03 |
| REC-TRIAGE | candidate ATT&CK mapping or open alert | SP 800-53 IR-4, IR-4(6), PM-12; CSF RS.MA-02, DE.AE-02; SP 800-61r3 RS.MA-02 |
| REC-PRESERVE | candidate ATT&CK mapping or open alert | SP 800-53 AU-9, AU-11; CSF RS.AN-06, RS.AN-07; SP 800-61r3 RS.AN-06, RS.AN-07 |
| REC-FEATURE-MAPPING | imperfect URL categories (data gap) | SP 800-53 CA-7; CSF ID.IM-01 |

All recommendations are organisational reviews. Termination, discipline, surveillance, automatic access
revocation and any automatic action are prohibited, and the check runs in code, in tests and in the
migration 006 constraint.

## Optional LLM summary

This stage reuses the Phase 7a router unchanged in behaviour. Additions:
`LLMTask.INVESTIGATION_SUMMARY`, schema `investigation_summary_schema_v1`, prompt
`investigation_prompt_v1.0`, `sanitize_investigation_evidence` (sanitizer_v1.3) and
`framework_grounding_v1.2`.

* The payload carries only fixed vocabularies, validated technique and control IDs, numbers, relative
  hours from the start of the assessed day, and request-local handles `S#`/`M#`/`R#`. It carries no
  employee ids, event ids, dates, computer names, file names, domains, URLs or addresses.
* The LLM may only rephrase. Its output schema has no field for new mappings, recommendations or scores.
  Grounding rejects unknown handles, technique or control IDs absent from the payload, candidate
  overstatement (checked per sentence), unsupported numbers, wrong sequence order (and any order claim
between equal start times), unsupported data
  gaps, intent or guilt language, employment actions and leaks. Any rejection falls back to the
  template.
* Routing is gemini → groq → template. With `AURA_EXTERNAL_LLM_ALLOWED=false` (current) the template is
  always used and no provider is constructed or called. No CERT-derived request may go to an external
  provider without institutional approval.
