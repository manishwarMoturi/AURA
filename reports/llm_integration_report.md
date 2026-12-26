# AURA Phase 7a: LLM integration report

**Status:** implemented and tested offline. **External calls are disabled** (`AURA_EXTERNAL_LLM_ALLOWED=false`), and no request has been sent to Groq or Gemini. Every narrative in this phase came from the deterministic template, or from `FakeProvider` in tests.

## 1. What was built (`backend/services/llm/`)

| Module | Purpose |
|---|---|
| `contracts.py` | Typed requests and responses. Strict pydantic output schemas `AgentNarrative` and `CaseSummary` (no extra fields; length limits), each claim tied to evidence handles. Typed provider errors (timeout, rate-limited, transient, auth, invalid request, unavailable). |
| `configuration.py` | `LLMSettings` from `.env`: master switch (default off), provider allow-list, models, routing, timeouts, retries, deadline, concurrency, token caps, daily budget, circuit breaker, cache directory and retention. Secrets are masked in `describe()`. `enforce_no_tracing()` turns LangSmith and LangChain tracing off and removes their keys from the process environment. |
| `sanitizer.py` (`sanitizer_v1.2`) | Allow-list sanitizer. Only typed numeric values and fixed vocabularies are accepted. Request-local handles (`E1`…), relative day `D0`, no identifiers. A final pattern scan blocks the request on any hit. The same sanitizer is used for agent narratives and case summaries. |
| `grounding.py` (`grounding_v1.1`) | Claim validation against the sanitized evidence (§4). |
| `cache.py` | Local JSON cache. The key is SHA-256 of provider, model, schema version, prompt version, sanitizer version, policy scope and payload hash. Entries expire after 30 days, are revalidated on read, written atomically with owner-only permissions, and stored under the git-ignored `data/processed/llm_cache/`. |
| `rate_limiter.py` | Token buckets for requests and tokens per minute; a daily request budget persisted per UTC day that counts every external attempt including retries; a circuit breaker per provider (closed, open, half-open). |
| `router.py` (`llm_router_v1.0`) | `LLMRouter`, described in §2. |
| `prompts.py` | System prompts (`agent_narrative_prompt_v1`, `case_summary_prompt_v1`). They state that evidence is data, not instructions, and forbid intent, guilt, scores, probabilities and employment advice. |
| `providers/groq_provider.py` | Official `groq` SDK: JSON-schema structured output (strict), temperature 0, `reasoning_effort=low` for gpt-oss, **no tools**, client `max_retries=0`. |
| `providers/gemini_provider.py` | Official `google-genai` SDK: JSON response schema, temperature 0, one candidate, **no tools** (no search grounding, code execution or function calling), `HttpRetryOptions(attempts=1)`. |
| `providers/template_provider.py` (`template_v1.2`) | Deterministic narrative built only from the sanitized facts. It always passes grounding. |
| `providers/fake_provider.py` | Scripted provider for tests and bulk offline runs. |

## 2. Router behaviour (in order)

1. **Re-scan** the exact payload bytes. A failure means no provider call and no template rendering: a fixed text is returned, grounding is marked failed, and nothing is stored.
2. **Policy gate:** if external calls are off, return the template (`policy_blocked`).
3. **Routing:** agent narratives go Groq → Gemini; case summaries go Gemini → Groq. Only providers that are allow-listed and configured are used. If none remain, return the template (`no_provider`).
4. For each provider in turn:
   - **cache** (hit → revalidate → return);
   - **circuit breaker**;
   - **daily budget** (exhausted → template; no further provider is tried);
   - **rate limiter** (waits only within the deadline);
   - **call** with a timeout capped by the remaining deadline.
5. **Retries** apply to timeouts, 429s, 5xx and connection errors. They use exponential backoff with 0–25 % jitter, honour `retry-after`, and are capped by `max_retries` (2) and the overall deadline (20 s). Auth and invalid-request errors are not retried.
6. **Output:** JSON is parsed and checked against the strict schema and then against grounding. Invalid output moves on to the next provider without a retry, which saves budget.
7. If all providers fail, the **template** is returned (`fallback_template`).
8. **Audit:** one metadata row per attempt (task, provider, model, prompt/schema/sanitizer versions, policy scope, payload hash, attempt, status, error class, latency, token counts). Prompt and response text are never recorded. A failing audit sink never breaks narration.

## 3. Models (requested, not yet verified against accounts)

| Use | Provider | Model | Verified? |
|---|---|---|---|
| Agent narratives (primary) | Groq | `openai/gpt-oss-20b` | **No.** Availability, structured-output behaviour and free-tier limits need the authorized smoke test. Groq documents strict JSON-schema support for this model, but community reports describe intermittent `json_validate_failed`; AURA validates and falls back regardless. |
| Case summaries (primary) | Gemini | `gemini-3.5-flash-lite` | **No.** Listed as a stable Gemini API model in Google's documentation. Free tier = unpaid service: prompts may be used for training and read by human reviewers (see the security review). |

If a model turns out to be unavailable, the router falls back automatically. I will report it and propose an alternative from the account's model list rather than switching silently.

## 4. Grounding rules (every narrative: LLM or template)

- Cited evidence handles exist. In a case summary, a key point may cite only its own agent's evidence.
- The claim's metric equals the cited fact's metric, and the claimed value equals the fact's value (rounding tolerance).
- Direction matches. A "vs personal median" comparison or comparison wording requires a baseline.
- Every number in any text (claims, summary, key points, data gaps) appears in the evidence.
- No contradictions: for example "no USB activity" when the count is above 0, or "increased" when the fact shows a decrease. A summary that describes an increase needs a fact the agent marked as a notable increase (`overstated_change`, new in v1.1).
- Data-gap statements must match a real gap.
- Forbidden: intent or guilt language; employment or disciplinary recommendations; invented scores, percentages, probabilities, confidence or risk levels; certainty overreach ("proves", "confirms").
- No leaked identifiers or instruction-like text. This is the same pattern scan the sanitizer uses.

## 5. Package verification and installation

Installed with `pip install --require-hashes --no-deps -r requirements-agents.txt`: **21 new packages, 0 upgrades**, `pip check` clean. The environment was saved before and after the install (`reports/env_before_phase7a.txt`, `env_after_phase7a.txt`). Not installed: the `langchain` meta-package, `langchain-groq`, `langchain-google-genai`, `orjson`.

| Package | Version | Package | Version |
|---|---|---|---|
| langgraph | 1.3.2 | groq | 1.7.0 |
| langgraph-checkpoint | 4.3.2 | google-genai | 3.9.0 |
| langgraph-prebuilt | 1.1.3 | google-auth | 2.63.4 |
| langgraph-sdk | 0.4.16 | pydantic (already installed) | 2.14.4 |
| langchain-core | 1.9.4 | langsmith (required by langchain-core; tracing off) | 0.16.12 |
| langchain-protocol | 0.0.22 | meteorjson (Trail of Bits orjson fork) | 3.13.0 |
| jsonpatch, ormsgpack, uuid_utils, zstandard, tenacity, sniffio, distro, pyasn1, pyasn1_modules, requests-toolbelt | pinned with hashes | | |

The meteorjson provenance, the orjson vulnerability context and the 2027-05-31 maintenance horizon are covered in `llm_security_review.md` §5.

## 6. Test evidence (`reports/agent_test_results.json`)

- **Router suite** (27 pass, 3 blocked):
  - Policy off means zero provider calls and zero sockets, including real Groq/Gemini providers with dummy keys under a socket and DNS guard.
  - Allow-list, routing order, success and caching.
  - Timeout retries with backoff and jitter; `retry-after`; 5xx retry cap then fallback; auth not retried; both providers down → template.
  - Schema-invalid output not retried; ungrounded output rejected.
  - Daily budget counts retries and caps at 10.
  - Local rate limiting, circuit breaker, overall deadline.
  - Cache identity covers 7 of 7 fields; stale-cache replacement; TTL.
  - SDK retries disabled; no tools in request bodies; metadata-only invocation rows; audit-sink failure isolated; concurrency bound; tracing off.
- **Security suite** (33 pass): see `llm_security_review.md`.
- **Blocked:** the live Groq and Gemini smoke tests and the account checks of models and limits. External calls are not authorized.

## 7. Actual external API usage

**0 requests, 0 tokens** (as of 2026-12-16). Throughout the CERT runs a socket and DNS guard recorded 0 network attempts. FakeProvider passes exercised the same code path with no network.

## 8. Groq smoke test: prepared, waiting for the Data Controls confirmation

`scripts/groq_smoke_test.py` is written and checked offline. The artificial fixtures pass the sanitizer, template narratives pass grounding, and there were 0 network attempts. It refuses to run without `--confirm-data-controls-checked`. Safety properties: Groq-only (Gemini never constructed), `.env` never modified, switch reset in `finally`, model-list check before any generation, ≤ 10 generation attempts per UTC day including retries, and metadata-only results in `reports/groq_smoke_test.json`.

## 9. Activation plan (needs your approval)

The conditions are in `llm_security_review.md` §6. The smoke test would use synthetic fixtures only (not CERT-derived rows), with **at most 10 generation requests across both providers including retries**, enforced in code by `AURA_LLM_DAILY_REQUEST_BUDGET=10`. It would report actual request counts, tokens, latency and fallback behaviour.
