# AURA Phase 8: Framework sources and validation

## 1. MITRE ATT&CK Enterprise (pinned)

| Item | Value |
|---|---|
| Source | Official repository `mitre-attack/attack-stix-data`, release tag **v20.1** |
| URL | `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v20.1/enterprise-attack/enterprise-attack-20.1.json` |
| ATT&CK version | 20.1 (checked against the bundle's `x_mitre_version` / collection metadata at load) |
| Downloaded | 2026-12-16T07:59:26Z |
| Local file | `data/frameworks/attack/enterprise-attack-20.1.json` (55,277,605 bytes) |
| SHA-256 | `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5` |
| Objects | 26,699 STIX objects; 867 attack-patterns |
| Techniques | 706 active (227 techniques, 479 sub-techniques), 149 revoked (each with a `revoked-by` relationship), 12 deprecated |
| Licence | MITRE ATT&CK Terms of Use (`data/frameworks/attack/LICENSE.txt`). Attribution: "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation." |

How it is handled:
* The loader refuses a file whose SHA-256 or version differs.
* A parsed index (`attack_v20.1_index.json`) is cached with its own integrity hash and rebuilt if that
  hash does not match.
* Revoked techniques resolve to their replacement (for example T1066 → T1027.005). Revoked and
  deprecated techniques can never be used in a mapping: `require_usable` raises.
* The five techniques in the mapping table were checked against the bundle: T1052.001 "Exfiltration over
  USB", T1074.001 "Local Data Staging", T1567.002 "Exfiltration to Cloud Storage", T1048 "Exfiltration
  Over Alternative Protocol" and T1078 "Valid Accounts". IDs, names, tactics, sub-technique flags and
  URLs all match, and all are active.
* Each mapping stores the ATT&CK version, the bundle SHA-256, the rule ID/version and the official URL.

## 2. NIST

| Framework | Official source | Version | SHA-256 | Size |
|---|---|---|---|---|
| SP 800-53 Rev. 5 | `usnistgov/oscal-content` tag v1.6.0, `NIST_SP-800-53_rev5_catalog-min.json` (OSCAL catalog version 5.2.0) | Rev. 5 (5.2.0) | `1cbaf5f2…5291` | 4,909,051 B |
| CSF 2.0 | `usnistgov/oscal-content` tag v1.6.0, `NIST_CSF_v2.0_catalog.json` | 2.0 | `0ac12904…63e2` | 341,930 B |
| SP 800-61 Rev. 3 | `nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf`, DOI 10.6028/NIST.SP.800-61r3, April 2025 | Rev. 3 | `e5593d6b…ba2d` | 1,040,566 B |

* SP 800-61r3 is a CSF 2.0 Community Profile, so its recommendations are expressed as CSF outcomes. The
  KB accepts an 800-61r3 entry only if the PDF text cites that outcome. 106 cited outcomes were
  extracted with zlib; no PDF library was added.
* **Curated KB `nist_kb_v1.0`** (`data/frameworks/nist/aura_nist_kb_v1.0.json`) has 34 entries. Each
  entry's `official_text` is copied verbatim from the pinned source at build time. Each SP 800-53 entry
  must exist and must not be withdrawn; for example, MP-7(1) is withdrawn and refused. The KB is rebuilt
  from the sources and refuses any source whose hash differs.
* Source URLs in every recommendation are the official DOIs (`https://doi.org/10.6028/NIST.SP.800-53r5`,
  `…/NIST.CSWP.29`, `…/NIST.SP.800-61r3`).
* No unofficial descriptions are used as definitions. AURA's own wording is kept in separate
  `explanation` and `organizational_action` fields.

## 3. Validation tests (all offline)

| Suite | Pass | Fail | What it covers |
|---|---|---|---|
| `test_attack_mapping.py` | 18 | 0 | Pinned hash, version and counts; revoked/deprecated refusal; a tampered bundle is refused; official names; each §9 rule (T1052.001 without asserting an unauthorized transfer; T1074.001 needs staging; T1567.002 visits alone give context or nothing; T1048 attachments alone are not enough; T1078 hours or PCs alone are not enough); ordinary activity gives no finding; no inputs from scores, agents or labels; mapping phase semantics; CERT BDV0168 and CCL0068 |
| `test_nist_recommendations.py` | 11 | 0 | 34 entries verbatim from sources; 800-61r3 citations; withdrawn, unknown or uncited identifiers refused; modified source refused; triggers; required fields; DOI URLs; forbidden-language detection; no side effects |
| `test_phase8_review.py` | 14 | 0 | Raw-file integrity; post-assessment completion (mapping `after`, no strengthening by later evidence, P5 from pre-assessment sessions); equal timestamps (no invented order, boundary copies ambiguous, grounding refuses order claims); ambiguous USB pairing capped at `limited`; four coverage states; authorization of the local evidence path |
| `test_framework_narrative.py` | 10 | 0 | Payload privacy; template grounded; zero network when the policy is off; gemini → groq → template routing; rejection of invented techniques or controls, candidate overstatement, unsupported numbers, unknown handles, intent language, employment actions, leaks, unsupported gaps, wrong sequence order, bad JSON or extra fields; prompt injection blocked; a tampered payload is blocked before any call; bulk FakeProvider run with zero network |

Defects found and fixed during testing:
* `framework_grounding_v1.0` → v1.1: the "candidate" overstatement check accepted any negation anywhere
  in the text. The template phrase "…not causes." could therefore excuse "T1074.001 is a candidate." in
  another sentence. The check now runs per sentence.
* v1.1 → **v1.2**: an order claim ("S1 before S2") between patterns with equal start times was accepted;
  any order claim between equal times is now refused.
* `attack_mapping_table_v1.0` → **v1.1**: post-assessment-completed matches could label a mapping
  `assessed_day`, and ambiguous USB pairing could raise strength to `moderate`. Both are fixed.

None of these versions was ever persisted.

## 4. Supported and rejected mappings on the CERT subset (detection-time, 671 employee-days, mapping table v1.1)

| Technique | candidate_mapping | context_only | no_mapping (rows) |
|---|---|---|---|
| T1052.001 Exfiltration over USB | 77 | 0 | 21 (USB without copies) |
| T1074.001 Local Data Staging | 0 | 0 | 77 (copies, no staging records) |
| T1567.002 Exfiltration to Cloud Storage | 0 | 6 | 219 (cloud-category visits alone) |
| T1048 Exfiltration Over Alternative Protocol | 0 | 28 | 340 (external attachments alone) |
| T1078 Valid Accounts | 0 | 0 | 129 (after-hours sessions or several PCs) |

Only T1052.001 ever reaches `candidate_mapping`, because P1 is the only pattern where the source records
a transfer-like event (a copy to removable media). Even then, authorisation, device ownership, file
sensitivity and whether data left the organisation are listed as unobserved. Its strength is `limited`
or `moderate`, never higher.

**CCL0068 2010-11-29 (the risk engine's critical false positive):** the detection-time view has no
pattern and no candidate. The only row is a T1052.001 `no_mapping` for USB use without copies. Its email
volume change produces **no** exfiltration mapping. The retrospective view does show a T1052.001
candidate and a T1048 context row, but both come only from activity **after** the assessed day. They are
labelled `phase = after` / `post_assessment_context = true` and cannot change the original assessment.

Post-run description only (offline ground truth joined after all results were computed; not a
performance claim): 18 of the 28 labelled insider days in the subset have a T1052.001 candidate, as do
59 of the 643 other days. Copies to removable media are common in ordinary work, which is why the
mapping stays a candidate for analyst review.

## 5. Limitations

* The mappings and recommendations describe recorded events against official framework definitions.
  They are decision support, not findings about a person, and not proof of intent.
* CERT r4.2 is synthetic and shares provenance with the training data. It has no device identifiers,
  file paths, upload records, DLP data or authorisation records. Several ATT&CK behaviours are therefore
  structurally unobservable, and the corresponding rules return `no_mapping` with the missing evidence
  listed.
* The KB is curated (34 entries), not a complete control catalogue. Adding an entry requires a new KB
  version.
