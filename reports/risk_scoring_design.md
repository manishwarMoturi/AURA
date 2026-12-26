# AURA adaptive risk scoring engine: design (scoring version `risk_v1.0`)

Code: `backend/services/risk_scoring/`, which contains contracts, normalization, adapters, aggregation, temporal, configuration, engine and persistence.

Config: `models/risk_scoring/scoring_config_v1.json`, plus `normalization_tables.json`, which is pinned by sha256 in the config.

Schema: `backend/database/migrations/004_risk_scoring.sql`.

The combined score is a **review-priority signal**. It is not a probability of malicious intent, not evidence of wrongdoing, and never drives employment or disciplinary decisions.

## 1. Contribution contract
Each source returns a `Contribution` with these fields:
- source and source_version;
- status (`ok`, `not_available`, `insufficient_history` or `failed`);
- contribution: a value in [0, 1] only when the status is ok, otherwise null;
- confidence, left null because no source provides a meaningful one, so none is invented;
- finding, evidence references and evidence domains;
- data-quality warnings and details.

A missing or failed source is **never** converted to zero, and a valid 0.0 stays distinct from "not available". A source adapter that raises an exception is reported as `failed`. This contract is also the interface for future LangGraph agents.

## 2. Adapters

| Source | Transform | Default |
|---|---|---|
| XGBoost | Upper-tail empirical percentile among **normal tuning days**: `c = clip((p − 0.9)/0.1, 0, 1)`. Keeps the raw score, the classification at the **unchanged 0.9271 threshold**, SHAP top-5 and the feature-compatibility warnings. | required, weight 1 |
| UEBA | For each correlated group (USB total and USB after hours, emails and after-hours emails, external recipients and new domains), take the **max** of the notable personal increases, so nothing is double-counted. z is capped at 10, and a novel jump against constant history is measured in scale-floor units. `c = 1 − exp(−Σ w_g d_g / k)` with k = 2. **If only ordinary groups are elevated (after-hours logons, weekend, USB, job sites), c ≤ 0.5.** Email and file evidence enter only here. | required, weight 1 |
| Isolation Forest | Upper-tail percentile (experimental) | optional, **weight 0** |
| Semantic reviewed incidents | Only `true_positive` reviews available **before the cutoff** count. With no such review the status is `not_available`, which is not zero risk. | optional, weight 0.5 (no offline reviews) |

**Evidence domains:** logon, device, http, email, file.
- XGBoost: the domains holding at least 25% of the positive SHAP mass in its top-5 features.
- UEBA: the domains of its elevated groups.
- Isolation Forest: all of logon, device and http.

## 3. Aggregation (all three implemented and compared)
- **weighted_mean_corroboration**: Σ w·c / Σ w over the available weighted sources.
- **noisy_or** (selected): `1 − Π (1 − w′c)`, where w′ = w / max w. **This is not a probability**: the inputs are neither probabilities nor independent.
- **max_corroboration_bonus**: `t + b · best other · (1 − t)`, where t = max w′c. The bonus is soft, so it is bounded without clipping.

**Coverage** is the available *required* weight divided by the total required weight.
- Statuses: `complete` when coverage is 1, `incomplete` when it is ≥ 0.5, `not_assessed` otherwise (no score, no band).
- Optional sources, the zero-weight Isolation Forest and a semantic source with no reviews never make an assessment incomplete.

**Corroboration:** two weighted sources at or above their cut-off (0.5) whose evidence is not duplicated.
- Rule `each_unique`: each source must contribute a domain the other lacks. Agreement on shared evidence is recorded as `agreement_on_shared_evidence_only` and does not count.
- Ablation variants: `any_difference` and `ignore_overlap`.

**Bands:** low, medium, high, critical.
- **high** needs corroboration *or* an extreme single-source finding (contribution ≥ 0.99, i.e. review priority).
- **critical** needs corroboration; one source alone never reaches it.
- An `incomplete` assessment is never shown as low (its band is withheld). `not_assessed` has no band.

## 4. Temporal accumulation
```
a   = (A_prev/100) · 2^(−Δt/half_life)          Δt = real calendar days
e   = gain · max(0, D − floor)/(100 − floor)       floor = daily medium threshold
A_t = 100 · (1 − (1 − a)(1 − e))                    bounded in [0, 100], saturating
```
- Days without an assessment only decay; they are never counted as confirmed-normal days.
- Only strictly earlier stored assessments of the **same scoring version** are used. A later state raises an error, and a state from another version is reset and reported.
- The daily score and the accumulated score are stored separately.
- Selected settings: half-life 3 days, gain 0.5, band basis **accumulated**. A day is high when accumulated ≥ 58.65; critical still needs that day's own corroborated daily score ≥ 96.93.

## 5. Configuration (immutable, declarative, versioned)
The configuration holds:
- aggregation method;
- source weights, required/optional flags and cut-offs;
- normalisation artifact and its sha256, plus the tail starts;
- UEBA group weights, k, ordinary groups and cap;
- corroboration rules and coverage minimum;
- daily and accumulated bands, band basis and temporal parameters;
- provenance.

`derive()` creates a **new** version, and validation rejects inconsistent settings. The configuration never changes automatically from analyst feedback.

**Frozen `risk_v1.0`** (content sha256 `47cb176e7c66…`):
- noisy_or with weights XGBoost 1 / UEBA 1 / Isolation Forest 0 / semantic 0.5;
- daily bands: medium 81.47, high 94.99, critical 96.93;
- accumulated bands: medium 26.33, high 58.65.

## 6. Persistence and alerts (migration 004)
**`risk_scoring_config`** stores immutable versions:
- UPDATE, DELETE and TRUNCATE are blocked even for the table owner;
- only an admin or the service role can insert, enforced by RLS;
- `created_by` comes from the session, not the client;
- every insert is audited.

**`risk_assessments`** holds one row per employee, date, extraction version, model version and scoring version, inserted only if absent.
- CHECK constraints: scores between 0 and 100; `not_assessed` carries no score or band; `incomplete` is never low.
- A composite FK keeps employee, date, extraction version and model version consistent with the linked detection.
- RLS follows the existing dataset access, so analysts see only permitted datasets.
- The service role can insert and update but not delete; the analyst role is read-only. Inserts and updates are audited.

**`alerts`** gains `risk_assessment_id` and `risk_scoring_version`.
- `risk_score` must equal the linked assessment's daily score, the assessment must belong to the same employee, and a score from another version is never replaced.
- An alert from `alert_source = risk_engine` is opened when the engine bands a day high or critical that XGBoost did not flag (one per detection).
- Review status is never reset, and every score attachment is audited (`risk_score_set`).
