# Phase 10A+: API performance (G1–G7)

Measured 2026-12-17 on the project laptop: Windows 11, Python 3.11.9, CPU only, Supabase over the internet. Two kinds of measurement are kept separate below:

- **Local processing:** in-memory backend, no network, synthetic data.
- **Supabase round trips:** live, read-only, **service key**. That is the same query plan as user-JWT requests but without RLS predicate cost, so it is a lower bound for real users. No real-user (JWT + RLS) timing exists yet; it is deferred to Phase 11 with the Auth test accounts.

## 1. Local processing (synthetic, in-memory)

| Case | Rows | Result |
|---|---|---|
| G1 cold (base scan + aggregation + page) | 6,127 agent rows, 1,276 assessments | **449 ms** (memory-backend filtering dominates; PostgREST does this in SQL) |
| G1 warm, filtered (cache hit) | same | **15.5 ms** median of 5 |
| G1 page bound | 4,326 matching findings | 50 items returned (default); maximum 200 |

## 2. Supabase (live subset: 16 employees, 671 assessments, 3,355 agent rows, 12 timelines)

| Operation | Round trips | Median | Max (5 runs) |
|---|---|---|---|
| G1/G2 shared base (employees, assessments, agent rows; keyset pages of 1,000) | 6 | **1,892 ms** | 5,444 ms |
| G5 (scope, 12 timelines, 33 mappings, 187 recommendations) | 4 | **837 ms** | 1,484 ms |
| G4 | 1 scope lookup + 1 COUNT per visible queue, concurrent (4 or 7) | Not separately timed | n/a |
| G3, G7 | 3–4 and 2 | Not separately timed | n/a |

**Interpretation:**
- **Network latency dominates.** 1,892 ms over 6 sequential round trips is about 300 ms per round trip (derived, not separately measured). Aggregation in Python is in the low milliseconds at this size, judging by the warm in-memory figure.
- **The 5.4 s maximum** was a single outlier among the 5 runs, most likely connection set-up on a new HTTP pool (not separately verified).
- **Mitigations in place:**
  - 60 s server cache shared by G1 and G2, so one scan serves the bubbles, the multi-agent overview and the trend;
  - keyset pagination of 1,000;
  - narrow column lists;
  - hard scan caps, which return 422 `window_too_large` instead of truncating aggregates.
- **Mitigation proposed (not applied):** the read-only `security_invoker` view in `phase10a_plus_backend_implementation.md` §6 would reduce G1 to about 2 round trips and move counting into SQL.

## 3. Dashboard request budget

| Group | Requests |
|---|---|
| Shell | `/me`, `/health/ready` (shared, cached client-side) |
| Dashboard | `/dashboard/summary`, G1, G2, `/alerts?limit=6`, G4, G3 (`limit=4`), G5 |
| Total first load | **9 requests**. Server-side these are about 6 (G1, shared with G2 through the cache) + 4 (G5) + 5–8 (G4) + 3 (G3) + 1 (alerts) + about 20 concurrent COUNTs (summary) |

**Expected first paint:** under 2.5 s with a cold server cache, because the panels load in parallel and G1 is the slowest. Warm loads are expected under 1 s. These are estimates from the measured components; they become measurements in Phase 10B against the running app.

## 4. Error and timeout behaviour

- Reads retry once on a connection-level error (existing `PostgrestBackend._run`); timeouts are not retried.
- G4 reports `unavailable` (count `null`) if a COUNT fails. It never reports 0.
- Scan caps raise 422 `window_too_large`. G2 window caps are 92 days for the day bucket and 728 for the week bucket.
