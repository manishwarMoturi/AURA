# Phase 9 performance report: AURA API

Measured 2026-12-17 on the development laptop (Windows 11, Python 3.11.9, 16 GB RAM, CPU only), with one
Uvicorn worker. Raw data: `reports/phase9_performance.json` (local), `reports/phase9_live_latency.json`
(live Supabase), `reports/phase9_live_latency_before_pool.json` (live, before connection reuse).
Scripts: `scripts/benchmark_api.py`, `scripts/test_api_live.py`.

Local and network time are reported separately:

- **Local processing** uses the in-memory backend and synthetic ES256 tokens: the API's own cost (JWT
  verification, authorization, validation, serialisation) with no network.
- **Live** runs the same code against the real Supabase project. Those numbers are mostly network round
  trips. In the live tests the token check and permission lookup are stubbed and the secret key stands in
  for a user token, so real user requests add the permission lookup at most once per 30 s.

## 1. Startup and memory

| Measure | Value |
|---|---|
| Uvicorn start to `/health/live` ready (1 worker) | **3.3 s** |
| Idle memory of the server process (Uvicorn + app) | **65.7 MB** |
| App construction (`create_app`) | 0.009 s |
| Investigation service, loaded lazily on first use (event index, ATT&CK and NIST knowledge bases) | 2.5 s, paid once |
| First investigation including that load | 3.1 s |
| Peak memory during the benchmark (including 2 concurrent CERT investigations) | **673 MB** |

ML models are not loaded by the API: detections, SHAP and agent results are read from Supabase, where
earlier phases stored them. The investigation service is the only heavy component and loads once per process.

## 2. Local processing latency (no network, n = 40 each)

| Endpoint | Median | p95 |
|---|---|---|
| `GET /me` | 18.4 ms | 23.5 ms |
| `GET /employees` (50 rows) | 22.2 ms | 27.6 ms |
| `GET /employees/{id}` | 20.1 ms | 27.0 ms |
| `GET /employees/{id}/risk-history` | 15.7 ms | 25.8 ms |
| `GET /risk-assessments/{id}` | 11.2 ms | 15.0 ms |
| `GET /alerts` | 14.6 ms | 19.3 ms |
| `GET /alerts/{id}` | 14.1 ms | 17.3 ms |
| `GET /dashboard/summary` (uncached) | 15.7 ms | 18.5 ms |
| `GET /health/live` through real Uvicorn + HTTP | 2.9 ms | 4.7 ms |

The API's own overhead is about 10–25 ms per request; the rest of a live request is database round trips.

## 3. Live Supabase latency (n = 5 per endpoint)

The first live run showed 1–2 s per request. The cause was a new TLS connection for every database call:
one query took **1,120 ms with a new connection and 208 ms on a reused one** (median of 6). The API now
shares one HTTP/1.1 connection pool. The pool holds no credentials or cookies, and each request still uses
its own client with its own token (see the security review §6).

| Endpoint | DB round trips | Before reuse (median) | **After reuse (median)** | After, p95 |
|---|---|---|---|---|
| `GET /dashboard/summary`, uncached | 25 (6 in parallel) | 6,919 ms | **1,770 ms** | — |
| `GET /dashboard/summary`, cached (60 s) | 0 | 14 ms | **11 ms** | 12 ms |
| `GET /employees` | 2 | 1,253 ms | **622 ms** | 715 ms |
| `GET /employees/{id}/risk-history` | 2 | 1,146 ms | **445 ms** | 487 ms |
| `GET /risk-assessments/{id}` | 5 | 2,040 ms | **1,036 ms** | 1,106 ms |
| `GET /detections/{id}` | 2 | 1,348 ms | **410 ms** | 454 ms |
| `GET /risk-assessments/{id}/agents` | 3 | 1,643 ms | **618 ms** | 712 ms |
| `GET /alerts` | 2 | 1,050 ms | **408 ms** | 512 ms |
| `GET /alerts/{id}` | 2 | 981 ms | **409 ms** | 411 ms |
| `GET /investigations/{id}` (stored) | — | 1,605 ms | **1,024 ms** | 1,027 ms |
| `GET /investigations/{id}/attack-mappings` | — | 1,432 ms | **818 ms** | 819 ms |
| `GET /investigations/{id}/recommendations` | — | 1,381 ms | **819 ms** | 821 ms |
| `GET /audit-logs` | — | 820 ms | **205 ms** | 210 ms |
| framework lookups (local knowledge bases) | 0 | 9–11 ms | **9–10 ms** | 11 ms |
| `POST /investigations` (live, CERT, cold / warm) | 1–2 + local | 1,849 / 1,600 ms | **1,025 / 871 ms** | — |

Live latency is now about **200 ms × the number of round trips**. Round trips were counted per endpoint;
most reads take two (scope check and data). The remaining cost could be reduced by combining queries into
database functions; this is not needed for an academic prototype and was not done, so authorization
checks are not merged into a single opaque call.

## 4. On-demand investigations (CERT r4.2 local index)

| Scenario | Result |
|---|---|
| Sequential, cold cache, 3 cases × 2 modes × 3 repeats (n = 18) | median **350 ms**, p95 397 ms, max 411 ms |
| Warm cache (same investigation again, n = 10) | median **68 ms**, p95 98 ms |
| 3 users at once, 4 rounds (12 requests) | **8 × 200, 4 × 429** `investigation_capacity`; median 513 ms, p95 566 ms; **peak running = 2** |

The 2-worker limit and the per-user limit work as designed: extra requests are refused immediately with
`Retry-After` instead of queuing, so memory stays bounded. Timeouts were tested separately: a slot stays
held until the worker really finishes, so timed-out work cannot pile up. The 30-day maximum window was
benchmarked in Phase 8 (`reports/benchmark_30day.json`).

## 5. Errors and timeouts

| Behaviour | Observed |
|---|---|
| No token through real Uvicorn | 401 `application/problem+json` |
| Investigation over the deadline | 504 `investigation_timeout` (synthetic test) |
| Capacity reached | 429 with `Retry-After` |
| Dropped database connection | reads retried once on a new connection; writes not retried (they surface as 503 so the client can re-read); timeouts not retried |
| HTTP/2 burst failure | found during this measurement: on a fresh shared HTTP/2 connection, Supabase intermittently closed concurrent streams (503 on the first uncached dashboard). Fixed by using HTTP/1.1 for the pool plus the read retry; three cold starts afterwards all returned 200 |

## 6. Limits of these measurements

- One laptop and one network. Supabase latency depends on the region and connection; the ~200 ms round trip
  here is the dominant term.
- Five samples per live endpoint: indicative, not a load test.
- Live numbers were taken with the secret-key path (permission lookup stubbed). Real user tokens add one
  lookup per 30 s per user and are otherwise the same calls.
- Single worker: rate limits, caches and investigation slots are per process.
