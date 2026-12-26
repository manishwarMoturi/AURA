# Adaptive Risk Scoring Engine: phase preparation

Status: **preparation only.** No scoring code, schema change, model retraining or threshold change has been made. The decisions in §6 are needed before implementation starts.

## 1. Requirements this phase must satisfy (from `project/Aura srs.docx`)

| ID | Requirement | Implication |
|---|---|---|
| FR-11 | Calculate or receive risk contributions from configured behavioural signals and detection components | A pluggable *contribution* interface. Today's sources are deterministic adapters; the planned agents plug into the same interface later. |
| FR-12 | Overall risk assessment from documented, configurable scoring logic | Versioned, declarative configuration rather than hard-coded weights. |
| FR-13 | Retain contributing signals, applicable thresholds and scoring version | A new persisted `risk_assessments` record per employee-day. |
| FR-14 | Authorised administrators can configure risk bands and thresholds | A configuration table writable only by `admin` (RLS) and audited. |
| FR-15 | A high score alone is not conclusive evidence of intent | Wording in every output; no automated action. |
| FR-20 | Each agent returns identity, status, finding, contribution, evidence refs and confidence | The contribution contract below. |
| NFR-17 | Failures are never silently shown as normal or low risk | Explicit `incomplete` / `not_assessed` status; a missing source never counts as zero. |
| NFR-20 | Expose contributing signals, findings, evidence and scoring version | Contribution breakdown stored and returned. |
| BR-02 / BR-03 | A contribution is a signal, not a determination; a failed agent is not a negative finding | Status-aware aggregation. |
| BR-04 | Feedback changes scoring only through a documented, version-controlled process | **No automatic online learning from analyst feedback.** "Adaptive" means personal baselines, temporal accumulation and admin-configurable bands (§3). |
| TBD-06 | Consensus method, weights, confidence handling and bands need evaluation | Decisions in §6 plus the evaluation protocol in §5. |

## 2. Signals already available (stored per employee-day in Supabase)

| Signal | Source | Nature | Caveats to preserve |
|---|---|---|---|
| XGBoost score | `detection_results.xgboost_score` | Supervised, uncalibrated; threshold 0.9271 (validation, ~1% FPR) | Not a probability. 3 HTTP features are imperfectly mapped. Shares provenance with the training data. |
| Isolation Forest score | `detection_results.isolation_forest_score` | Unsupervised, experimental | Weak precision (test PR-AUC 0.007). Default weight should be low or zero. |
| UEBA deviations | `detection_results.behavioral_deviations` | Personal robust z / novelty per metric, capped at 10 | Unavailable on cold start. Sparse metrics handled by scale floors. |
| Email / file evidence | `daily_activity_features.email_evidence`, `file_evidence` | Context counts | Not model inputs. External recipients and removable-media copies feed UEBA only. |
| Semantic similarity to reviewed incidents | RPC `reviewed_incidents` | Similarity to *earlier, already reviewed* days | 0 analyst reviews exist, so this is currently always empty. Must respect the feedback cutoff. |
| Data completeness | `data_completeness`, `completeness_status` | Per stream | Drives `incomplete` status. |

Observed on the 16-employee CERT subset (labels used offline only):
- Some insider days are caught by UEBA but missed by XGBoost. Example: BDV0168 on 2010-07-30 scored 0.043, yet had 5 notable personal deviations.
- The reverse also happens: XGBoost flags 42.9% of ground-truth suspicious days, while UEBA marks only 28.6% as notable.

This complementarity is the main argument for a combined assessment. It is also why the combination must be evaluated, not assumed.

## 3. Proposed design (for approval)

### 3.1 Contribution contract (FR-20; shared with future agents)
```
{ source: "xgboost" | "isolation_forest" | "ueba" | "semantic_reviewed" | <agent id>,
  source_version, status: "ok" | "not_available" | "insufficient_history" | "failed",
  contribution: 0..1 | null,       # null unless status == ok
  confidence: 0..1 | null,
  finding: str, evidence_refs: {...} }
```

### 3.2 Normalisation (no retraining, no threshold change)
- **XGBoost:** empirical percentile of the score among *validation-split normal* user-days, a monotone mapping stored as a versioned lookup table. The classification threshold 0.9271 stays as it is; the percentile is only a contribution.
- **Isolation Forest:** the same method, with a low default weight because it is experimental.
- **UEBA:** a bounded transform of notable increases, for example `1 − exp(−Σ wₘ·min(zₘ,10)/k)` over notable increases only. Decreases contribute nothing. Metric weights are configurable. Metrics for ordinary activities (job sites, after-hours work, USB) carry their existing caveats and cannot reach a high band on their own (§3.3).
- **Semantic:** maximum similarity to an earlier reviewed *true_positive* incident before the cutoff. Included only once real reviews exist; otherwise `not_available`.

### 3.3 Aggregation (FR-12; to be chosen in §6)
- **Default proposal: weighted mean of available contributions plus a corroboration rule.**
  - *Weighted mean:* `score = 100 · Σ wᵢcᵢ / Σ wᵢ` over sources with status `ok`.
  - *Corroboration:* the `high` band requires at least two independent sources above their own cut-offs, or one source at an extreme level.
- **Alternatives for comparison:** noisy-OR, or maximum with a corroboration bonus.
- **Confidence:** the share of configured weight actually available. Below a set fraction the status is `incomplete` and **no band is shown as low** (NFR-17).

### 3.4 Adaptive temporal component
- A per-employee *accumulated* score that decays exponentially (half-life configurable, e.g. 7 days). Repeated moderate days can then escalate, while a single noisy day fades.
- It is computed only from strictly earlier assessments, so there is no look-ahead.
- Daily and accumulated scores are both stored and shown; neither replaces the other.

### 3.5 Bands and configuration (FR-14)
- Bands are low / medium / high / critical, with cut-offs on 0–100 held in a versioned `risk_scoring_config` table. Only `admin` can write it (RLS), and every change is audited.
- Initial cut-offs come from the validation data only, chosen for analyst workload (for example "≤ N high-band alerts per 1,000 employee-days"). They are not tuned on test data.

### 3.6 Storage (requires a new migration `004_risk_scoring.sql`, since 001–003 are now deployed)
- `risk_scoring_config`: version, weights, normalisation tables, bands, half-life, created_by, created_at. Append-only versions.
- `risk_assessments`: one row per employee, day and scoring version. Holds daily score, accumulated score, band, confidence, status, contributions (jsonb), the detection link through a composite FK (same employee and date), and timestamps. The same RLS pattern applies.
- `alerts.risk_score` (already nullable) is populated **only** from a stored assessment, and only for the scoring version that produced it.

## 4. Data readiness
Live Supabase (2026-12-15) holds everything needed for a first evaluation:
- 16 employees and 960 daily records;
- 6,720 baselines and 960 embeddings;
- 671 detections with UEBA deviations;
- 21 open alerts.

The 16-employee subset is too small to set weights or bands credibly. It has only 4 insiders, and all 57 ground-truth suspicious days come from those 4 users.

## 5. Evaluation protocol (proposal)
1. **Enlarge the evaluation population before tuning.** Extract features for a larger r4.2 sample (for example all 70 r4.2 insiders plus about 300 normal users) with the existing pipeline. Keep its ground truth offline.
2. **Split by user** into tuning and held-out sets. Weights, normalisation tables and bands are fitted only on the tuning users, and their behaviour is reported on held-out users.
3. **Measure:**
   - user-level detection rate within N days of incident start;
   - time to first high-band day;
   - alerts per 1,000 employee-days (workload);
   - PR-AUC at the user-day level;
   - per-scenario results;
   - each component alone vs the combination (ablation).
4. **Report honestly:** shared provenance with the training data, the 3 imperfect HTTP features, and that the score is not a calibrated probability.

## 6. Decisions needed before implementation
1. **Aggregation:** weighted mean with corroboration (proposed), noisy-OR, or evaluating all three.
2. **Isolation Forest:** include it at a low weight, or leave it out of the score and display it only.
3. **Accumulation:** use temporal accumulation with a configurable half-life (proposed 7 days), or daily scores only.
4. **Evaluation population:** approve extracting a larger CERT r4.2 sample (needs about 3 GB peak RAM for the `http.csv` scan) before any weights are fixed.
5. **Migration `004_risk_scoring.sql`:** approve adding the two tables. You would run it in the SQL Editor, as with 001–003.

Out of scope for this phase, unless you decide otherwise: the LLM agents (Groq/Gemini/LangGraph), MITRE ATT&CK mapping, FastAPI routes and the React UI.
