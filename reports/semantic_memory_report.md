# Semantic Behavioral Memory (MiniLM + pgvector): Report

Code: `backend/services/semantic_memory.py`, `backend/database/migrations/002_vector_memory.sql` (+ the permission-aware function in 003)
Tests: `scripts/test_semantic_memory.py` → `reports/test_results_semantic_memory.json` (**14/14 pass**: 4 synthetic, 10 on CERT records)

## 1. Model

- The existing local `models/all-MiniLM-L6-v2` is used, unchanged. It loads with `local_files_only=True` on CPU, and nothing was downloaded.
- It is loaded **once per process** (class-level cache). Load time is 0.7–1.5 s. A second instance reuses it in under 10 ms.
- Embeddings are 384-d and L2-normalised, verified on all 960 stored vectors.
- Throughput is ~92 summaries per second on CPU.

## 2. Summaries (template `summary_template_v1.2`, deterministic)

Each summary is a fixed template over **daily aggregates only**. Counts are mapped onto word bands (`no / one / a few / several / many`; web volume: `light → very heavy`), because MiniLM represents exact numbers poorly.

**Never included:** user IDs, names, e-mail addresses, recipient domains, URLs, PC names, file names, e-mail bodies, file contents, or any digits. A test over all 960 stored summaries confirms this.

**Missing data:** a stream that wasn't ingested is always stated ("Web activity not available."). Routine absences of rare activity (no USB, no file copies) are left out so they don't dominate the vector.

**Template revisions during this phase, driven by findings:**

- **v1.0 included the day name and every "No …" sentence.** Every pair of days scored about 0.93 similarity, and the nearest neighbours of an unusual day were simply other *Fridays*.
- **v1.2 drops the day name, omits routine absences and fixes grammar.** The unusual day below now scores 0.87 against its own history, while routine days still score ≥ 0.97.

Example (real CERT day, BDV0168 2010-07-30):
> Weekday activity. A few logons, one outside working hours. Several removable USB device connections, several after hours. Several files copied to removable media (archive, document, image), several after hours. Very heavy web browsing, many visits after hours. Includes several job-search site visits, one leak-related site visit. Several emails sent, many external recipients, a few attachments.

## 3. Retrieval

Retrieval uses `match_behavioral_memory` in Supabase, or an identical filter in the LocalRepository. Every query is restricted to:

- the same `source_dataset`;
- **`activity_date < evaluated day`**;
- the same embedding model version, **summary template version and feature extraction version** (revision 2);
- **analyst feedback only if `reviewed_at` < cutoff**, where the cutoff is at most the start (UTC) of the evaluated day. A replay of 2010-06-06 can see an outcome recorded on 2010-06-05 but never one recorded on 2010-06-06 or later. If an outcome was revised, the latest revision before the cutoff is used. A caller may pass an earlier cutoff; a later one is clamped.

| Scope | Returns | Who may use it |
|---|---|---|
| `same_employee` | That employee's earlier days | Any caller with access to the employee |
| `reviewed_incidents` | Days whose alert received analyst feedback | service_role, or senior analyst/admin with `can_view_reviewed_incidents` |
| `historical_patterns` | Earlier days of any employee in the same dataset | Same as above |

Similarity is reported on its own and is never used in classification, anomaly or UEBA scores.

## 4. Results (CERT r4.2 records)

| Test | Result |
|---|---|
| 960 summaries stored, none containing IDs, addresses, URLs, PCs or digits | pass |
| 960 vectors are 384-d with unit norm | pass |
| Same-employee retrieval across 80 queries: 0 results dated on or after the query day, 0 from other employees | pass |
| Date filter enforced *inside* the repository query, not only after it | pass |
| Identical vector planted under the same user ID in `cert_r5.2`: never returned for `cert_r4.2` queries | pass |
| Cross-employee scopes without permission are **refused** (`AccessDenied` in the backend, 42501 from the RPC); same-employee scope still works | see `test_results_semantic_memory.json` |
| Other template / extraction versions of the same day coexist and are never retrieved | see `test_results_semantic_memory.json` |
| Future analyst feedback never influences a historical replay (5 cutoff cases) | see `test_results_semantic_memory.json` |
| `reviewed_incidents`: 0 results before feedback, exactly the reviewed day after feedback | pass |
| Latency | **28 ms per query** (embed + search over 960 vectors) |

**Example retrieval** (`historical_patterns`, a query written in the v1.2 template wording):

> "Weekday activity. A few logons, one outside working hours. Several removable USB device connections, several after hours. Several files copied to removable media (document), several after hours."

| Rank | Employee | Date | Similarity | Ground truth (evaluation only) |
|---|---|---|---|---|
| 1 | BTL0226 | 2010-10-08 | 0.954 | suspicious (scenario 1) |
| 2–7 | CFM0767 (non-insider) | various | 0.937–0.952 | normal; daytime USB use with document copies |
| 8–10 | CCL0068 / CFM0767 | various | 0.936–0.939 | normal |

All 10 results involve removable-media use, so retrieval is semantically on target. The top hit is a real after-hours incident day. The others are a non-insider's routine **daytime** USB work, which shows that similar is not the same as suspicious.

**Descriptive novelty signal** (best match among the employee's own earlier days, active days after day 30):

| Days | n | Median top-1 similarity | 10th percentile |
|---|---|---|---|
| Ground-truth suspicious | 28 | 0.998 | **0.934** |
| Other | 298 | 1.000 | 0.995 |

Some suspicious days have no close precedent in the employee's own history. Most, though, look like routine days in summary form; scenario-2 job-search days are an example. This is not a detector and is not used as one.

## 5. Limitations

- **Coarse similarity.** Template summaries make many days near-identical (338 distinct summaries across 960 days), so similarity is coarse. It is useful as context ("has this employee done this before?"), not as a score.
- **Vector checks not run locally.** pgvector-specific SQL (extension, HNSW index, the `<=>` operator on `vector`) couldn't be run locally. It will be exercised by the live tests once the migrations are applied on Supabase.
- **Unsafeguarded exposure.** Cross-employee retrieval exposes other employees' behaviour summaries. It is permission-gated in SQL, but the policy for who gets `can_view_reviewed_incidents` is an organisational decision.
