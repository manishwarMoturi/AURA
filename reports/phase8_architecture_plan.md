# AURA Phase 8: architecture plan (for review; nothing implemented)

**Scope:** event timeline reconstruction, plus evidence-grounded MITRE ATT&CK context and NIST security recommendations.
**Principles carried over:**
- decision support only;
- no change to `risk_v1.0`, the XGBoost threshold, the agents or the stored results;
- deterministic first, LLM optional;
- nothing CERT-derived leaves the machine without institutional approval.

## 1. Goals

1. For any assessed employee-day (or review alert), give the analyst an **ordered, source-referenced timeline** of what happened around it: sessions, USB windows, file copies, email bursts and web categories.
2. Attach **ATT&CK context** only where the evidence matches a technique's observable behaviour. Every mapping carries a confidence label and the events behind it, and is stated as "consistent with", never "is".
3. Produce **organizational security recommendations** (NIST SP 800-53 Rev. 5 controls, NIST CSF 2.0 functions, NIST SP 800-61 incident-handling steps). These cover controls and processes, **never actions against a person**.

## 2. Components (proposed `backend/services/timeline/` and `backend/services/frameworks/`)

| Component | Role |
|---|---|
| `event_store.py` | Reads raw CERT r4.2 events for one employee and a bounded window (default the day ±3 days). It uses the existing chunked readers and Parquet caches, and never rescans the 14.5 GB `http.csv` per request: the HTTP side uses a per-user, per-day Parquet index built once. It emits the existing normalized schema (`event_id, timestamp, user_id, computer_id, event_type, action, source, destination, metadata`). The current `scripts/normalize_events.py` covers only the answer-file excerpts, so it will be generalized to the full logs. |
| `timeline_builder.py` (deterministic) | Orders events. Pairs logon and logoff into sessions. Pairs USB connect and disconnect into **device windows**, and attaches file copies to the window they fall in. Groups email into bursts. Maps URLs to the existing categories (job, leak, cloud storage, other) and drops raw URLs. Marks after-hours and weekend periods with the existing 07:00–20:00 working-hour definition. Every element keeps its source event ids. |
| `sequence_patterns.py` (deterministic, versioned rules) | Detects ordered patterns. Examples: "USB connect → ≥ N removable-media copies within M minutes → disconnect"; "after-hours session containing a device window"; "cloud-storage or leak-site visit within T minutes of a removable-media copy"; "external email with attachments after a device window". Each pattern is a finding with thresholds stored in a versioned rule file. Thresholds are set on tuning users only, never on held-out users or labels. |
| `attack_mapper.py` | Maps patterns and agent findings to ATT&CK techniques through a **curated, versioned mapping table** (§3). It never maps from scores alone. |
| `nist_recommender.py` | Maps the observed evidence domains, patterns and data gaps to NIST controls and actions through a curated table (§4). |
| `timeline_agent` (optional 5th LangGraph node) | Runs after `load_context` in the existing graph. It is deterministic. Its narrative goes through the same router, sanitizer and grounding as Phase 7a. It does not affect consensus. |
| Migration `006_timeline_frameworks.sql` | `timelines` (per assessment × timeline version), `framework_mappings` (technique or control, rule id, evidence refs, confidence, mapping-table version). Both immutable, with the same RLS, grants and audit pattern as 004 and 005. |

## 3. MITRE ATT&CK mapping: evidence-grounded

ATT&CK describes adversary behaviour. For an insider-risk tool the mapping is **context for the analyst**, not attribution.

**Pinning the source.** The ATT&CK Enterprise STIX bundle is a data download (about 40 MB), so it needs your approval under the no-new-datasets rule. Without it, the curated table below is used, and its technique IDs and names must be checked against the official ATT&CK site before release. The table records the ATT&CK version it was checked against.

| Observable pattern (AURA evidence) | Candidate technique | Mapping strength |
|---|---|---|
| Removable-media file copies inside a USB device window | T1052.001 Exfiltration over USB | moderate: the observable matches the technique, but USB copies are common in normal work |
| Many files copied locally before a device window or external send | T1074.001 Local Data Staging | weak: only an ordering pattern |
| Upload-like activity to cloud-storage sites near file copies | T1567.002 Exfiltration to Cloud Storage | weak: `http_cloud_storage` is one of the partially verified features, and CERT shows visits, not uploads |
| External email with attachments after collection activity | T1048 Exfiltration Over Alternative Protocol (email) | weak: content is not observed |
| Logons on additional PCs or unusual hours | T1078 Valid Accounts (context only) | context only, never a finding by itself |
| Job-site browsing, working late, a single USB use | **no mapping** | ordinary behaviour; explicitly excluded |

**Rules:**
- A mapping needs a **pattern finding with event references**.
- An agent finding alone produces at most "context", and a score never produces a mapping.
- Partially verified HTTP features cap a mapping at "weak".
- The output wording is fixed: "Observed activity is consistent with the behaviour described by ATT&CK technique X. This is not evidence of intent."

## 4. NIST recommendations: organizational, not personal

The output is a short list of controls or actions, each tied to an evidence domain or data gap:

| Trigger (evidence or gap) | Recommendation (examples) | Reference |
|---|---|---|
| Removable-media activity | Review removable-media policy and enforcement; media-use restrictions; device control logging | SP 800-53 MP-7, AC-19; CSF PR.DS |
| After-hours access patterns | Confirm access-hour policies and session monitoring coverage | AC-2(12) account monitoring, AU-6 audit review; CSF DE.CM |
| External email volume changes | Review data-loss-prevention coverage for outbound email | SC-7 boundary protection, SI-4 system monitoring |
| Any alert reviewed | Follow the documented insider-threat and incident-handling process (triage, evidence preservation, escalation through HR/legal channels as policy defines) | PM-12 insider threat program, IR-4 incident handling; SP 800-61 |
| Data gaps (missing streams, partial mappings) | Improve log collection and feature validation before relying on the signal | AU-2 event logging, AU-12 |

**Forbidden:** recommendations about an individual's employment, discipline, access revocation or surveillance beyond policy. Grounding (Phase 7a) is extended so that every recommendation must cite a trigger present in the evidence.

## 5. LLM use (optional, same controls as Phase 7a)

- The deterministic timeline, mappings and recommendations are complete without an LLM.
- An LLM may only rephrase them into an analyst summary. The input is sanitized timeline aggregates: relative times (`D0 +02:10`), counts, categories, pattern ids and handles. **No** event ids, hosts, URLs, file names or addresses.
- New grounding checks: each technique or control id cited must be in the deterministic output, timestamps must be relative and must match, and the sequence order must match.
- External calls for CERT-derived data remain disabled until institutional approval.

## 6. Testing plan

- **Synthetic timelines:** session pairing, overlapping USB windows, events across midnight, missing logoff or disconnect, duplicate events, timezone handling.
- **Pattern rules:** boundary tests at each threshold; no pattern from scores alone.
- **Mapping:** every mapping has events behind it; ordinary behaviour produces no mapping; partially verified features cap the strength.
- **Recommendations:** each cites a trigger; there is no person-directed language.
- **CERT integration:** the 16-employee subset, including the three XGBoost-missed review-alert days and the CCL0068 false positive, which should yield email-volume context and **no** exfiltration mapping unless a pattern supports it.
- **Performance:** per-user timeline build within the existing memory budget (target < 1.5 GB, < 2 s per day after the one-off HTTP index).
- **Invariance:** `risk_v1.0` scores, alerts, agent results and review statuses are unchanged.

## 7. Decisions needed from you before Phase 8

1. Approval to download the official ATT&CK Enterprise STIX bundle (about 40 MB), or use the curated table and check its IDs manually.
2. Which NIST references to include: SP 800-53 Rev. 5 only, or also CSF 2.0 and SP 800-61.
3. Timeline window around a day (default ±3 days) and whether to build timelines for every assessed day or on demand for alerts only. On demand is recommended.
4. Whether the timeline agent joins the LangGraph graph as a fifth node or stays a separate service.
