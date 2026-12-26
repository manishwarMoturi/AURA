# AURA Phase 7a: deterministic agent consensus

**Current version: `consensus_v1.1`** (live in Supabase for all 671 assessments; §5 explains the changes from v1.0, whose earlier results existed only in local files).

`backend/services/agents/consensus.py` combines the four validated agent results for one employee-day into a description for an analyst. It is deterministic code, not an LLM. It **makes no determination about the employee**, carries no signal strength, and never changes `risk_v1.0`.

## 1. What the consensus keeps

| Field | Meaning |
|---|---|
| `valid_findings` | Each agent with notable increases vs its own history: metrics, descriptive strength, evidence domain of each metric. |
| `agents_without_notable_deviation` | Agents that assessed the day and found nothing notable. This is a finding, not missing data. |
| `domains_with_findings`, `n_unique_finding_domains` | Evidence domains (logon, device, http, email, file) behind the findings, **each counted once**. Two USB metrics count as one device domain, not two findings. |
| `shared_domains` | Domains claimed by more than one agent. By design of disjoint ownership this is always empty; it is reported so that a future change cannot silently double-count. |
| `shared_event_refs` | Raw event ids cited by more than one agent, detected and listed. |
| `assessment_completeness` (v1.1) | `complete` (all four agents assessed), `incomplete` (some could not), `not_assessed` (none could: cold start or missing data), `failed` (all agents failed). |
| `disagreements` | Model-vs-agent divergence only: `model_flag_without_agent_finding`, `agent_finding_without_model_flag`, or `none`. |
| `variations` (v1.1) | `cross_domain_strength_variation` (spread ≥ 0.5 between agents). Informational: agents own disjoint domains, so different strengths are not a contradiction. |
| `risk_engine_evidence` (v1.1) | Read-only view of the stored assessment's sources above the 0.5 cutoff, their evidence domains, whether `risk_v1.0` treated the day as corroborated, and `engine_domains_without_agent_finding`. |
| `missing` / `failed_agents` | `not_available` and `insufficient_history` agents, and failed agents. Uncertainty, never zero. |
| `uncertainty` | Missing or failed agents, unscored days, the three partially verified HTTP features, experimental Isolation Forest, shared provenance with training data, temporal-cutoff exclusions. |
| `corroboration_note` | "Agent agreement is not counted as corroboration. risk_v1.0 corroboration is based on non-duplicated evidence domains and is reported in the assessment's contributions." |
| `risk_context` | Daily score, accumulated score, band, status, coverage and band basis, **copied read-only** from the stored assessment. |
| `no_verdict` | "The consensus makes no determination about the employee; a human analyst reviews the evidence." |

There is no majority vote. Consensus row status (v1.1): `failed` when every agent failed; `insufficient_history` or `not_available` when no agent could assess (completeness `not_assessed`); otherwise `ok`.

## 2. Results on the 16-employee CERT subset (671 assessed days, consensus_v1.1)

| Completeness | Days |
|---|---|
| complete | 592 |
| not_assessed (all four agents cold start) | 79 |

| Model/agent disagreement | Days |
|---|---|
| none | 612 |
| agent_finding_without_model_flag | 40 |
| model_flag_without_agent_finding | 19 |

- **Variation:** `cross_domain_strength_variation` appeared on 41 days. Under v1.0 this was counted as a disagreement.
- **Engine-only domains:** on 67 days the risk engine's corroborating domains include one where no agent found a personal-deviation change.

| Unique finding domains per day | Days |
|---|---|
| 0 | 630 |
| 1 | 38 |
| 2 | 2 |
| 3 | 1 |

**Notable observation for the analyst workflow:**
- 19 of the 21 XGBoost-flagged days have **no** personal-deviation finding from any agent; the 21st flagged day is a cold-start day, now `not_assessed` rather than a disagreement. On those 19 days the model's flag rests on population-level patterns, not on a change from the employee's own history.
- Conversely, 40 days carry agent findings that XGBoost did not flag.

The consensus surfaces both kinds instead of hiding them. Neither direction establishes who is right.

Ground truth was used only to describe results after the run. Agent findings appeared on 28.6 % of insider days vs 5.1 % of normal days. There are only 4 insiders in the subset, so this is descriptive, not a performance claim.

## 3. Examples

- **Normal (JCR0921, 2010-08-12):** "No agent reports activity notably above the employee's own history. risk_v1.0 context (unchanged): band low, status complete." Disagreements: none.
- **Insider day (BDV0168, 2010-07-30):** "3 agent(s) report activity above the employee's own history, in 3 evidence domain(s): device, file, logon. Disagreements: agent finding without model flag, agents differ in strength. risk_v1.0 context (unchanged): band medium, status complete."
- **Cold start (JCR0921, 2010-08-02), v1.1:** completeness `not_assessed`, consensus status `insufficient_history`. Finding: "No agent could assess this day (insufficient personal history or missing data); no finding is made either way. risk_v1.0 context (unchanged): band withheld, status incomplete." Under v1.0 this day read like an assessed day with no findings.
- **Combined-engine false positive (CCL0068, 2010-11-29; band critical, offline label normal):** the agents found one domain (email: external recipients 20 vs median 3.5). v1.1 adds: "The risk engine's corroborating evidence also cites device, logon, where no agent found a change from personal history." See §6.

**Case summary (template, grounded)** for the insider day: "Notable differences from personal history were found in: device, file, logon. Agent agreement on shared evidence is not independent corroboration. This is decision support for an analyst, not a finding about the employee."

## 4. Tests (`agent_consensus` suite: 19 pass)

The suite covers:
- normal day with no findings;
- domains counted rather than agents;
- multi-domain days;
- each disagreement code;
- missing and failed agents becoming uncertainty;
- all agents failed;
- shared event references detected;
- no majority-vote or corroboration claim;
- `risk_v1.0` context copied unchanged;
- withheld band never shown as low;
- v1.1 completeness: `not_assessed` vs complete-with-no-findings, `incomplete`, `failed`;
- strength variation kept out of disagreements;
- engine domains shown next to agent domains;
- four real CERT cases: the insider day, an XGBoost-flagged day with no agent finding, the CCL0068 false positive (engine domains device and logon lack agent findings), and a cold-start day (`not_assessed`).

## 5. Changes from consensus_v1.0 to v1.1 (why)

1. **Cold start vs no findings.** In v1.0 an all-cold-start day produced "No agent reports activity notably above the employee's own history", with consensus status `ok`. That reads like an assessed, unremarkable day. v1.1 adds `assessment_completeness`, gives `not_assessed` days a non-`ok` status, and says no finding is made either way. The case-summary template (`template_v1.2`, `sanitizer_v1.2` carries the typed completeness) now says the same.
2. **Strength variation is not contradiction.** The agents own disjoint evidence domains, so a 0.99 file finding next to a 0.0 email result is two different observations, not a disagreement. v1.1 moves it to `variations`. Genuine disagreement in this design is model-vs-agent divergence; two agents cannot contradict each other about the same evidence.
3. **Engine evidence made visible.** v1.1 shows which sources and domains drove `risk_v1.0`'s corroboration, read-only from the stored assessment, and names domains with no personal-deviation finding.

`risk_v1.0` is unchanged. v1.0 results were never written to Supabase. Supabase holds only v1.1 results, which are immutable, so any future change will be a new version alongside them.

## 6. Investigation: why CCL0068 2010-11-29 is critical with only an email agent finding

From the live stored assessment (read-only) and the frozen `risk_v1.0` configuration:

| Source | Raw | Contribution | Evidence domains | Above cutoff 0.5? |
|---|---|---|---|---|
| XGBoost | 0.903, below its 0.927 threshold, so classified normal | 0.819: the 98.2nd percentile among normal tuning days | device, logon (SHAP: usb_connect 2 → +1.43, logon_count 1 → +0.70, usb_disconnect 2) | yes |
| UEBA | external_email group deviation 3.71 (external recipients 20 vs personal median 3.5) | 0.844 | email | yes |
| Isolation Forest | 0.396 | 0 (weight 0, experimental) | none | none |
| Semantic reviewed | not available | n/a | none | none |

1. **Aggregation (noisy-OR):** 1 − (1 − 0.819)(1 − 0.844) = 0.9717, so the daily score is **97.17**. That is just above the daily critical cut of **96.93** (high 94.99).
2. **Corroboration:** two sources are above the cutoff with non-overlapping domains ({device, logon} vs {email}, rule `each_unique`), so `corroborated = true` and the critical band is allowed.
3. **Band basis `accumulated`:** the accumulated score is 52.98, which on its own would be medium (accumulated high is 58.65). `risk_v1.0` lets a corroborated **daily critical** override the accumulated band, so the final band is critical.

**Why the agents disagree with the engine's "corroboration":**
- XGBoost's domains come from population-level SHAP features. Two USB connections and one logon pushed the model's score up compared with the population.
- For CCL0068 those are ordinary values, so the device and behavior agents found **no change from personal history**.
- The engine counted XGBoost's device/logon evidence and UEBA's email evidence as independent corroboration. In fact only the email change is unusual for this person.
- The day reached critical by 0.24 points, from a classifier score that was below its own decision threshold.

**What this means:**
- It is a known property of the frozen `risk_v1.0` design. The percentile mapping gives a high contribution to below-threshold XGBoost scores, and "corroboration" means non-overlapping evidence domains, not agreement about this person's behaviour.
- It is not a bug in the persisted data. Per your instruction, `risk_v1.0` and its thresholds are not changed.
- v1.1 consensus makes the gap visible to the analyst on every such day: 67 of 671 days have engine domains without an agent finding.
- If a future `risk_v2.0` is ever evaluated, two candidates are worth testing on tuning users only: requiring a personal-deviation finding in a domain before it counts towards corroboration, and dampening XGBoost contributions below its own threshold.
