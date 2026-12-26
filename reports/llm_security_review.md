# AURA Phase 7a: external LLM security review

**Status: review complete for offline operation; external activation NOT authorized.**
`AURA_EXTERNAL_LLM_ALLOWED` defaults to `false`. The application runs on deterministic templates, and the code path that would contact Groq or Gemini is unreachable unless the switch and a provider allow-list are both set *and* the sanitizer passes. No call to any LLM provider has been made in this phase.

Date of review: 2026-12-16. Facts about providers come from public documentation (sources at the end) and must be re-checked against the configured accounts before activation (§6).

---

## 1. Scope of what could be sent (if later authorized)

The scope you named is: **sanitized aggregate evidence from the synthetic CERT r4.2 dataset only.**

Allowed in a request (allow-list, typed, enforced in `backend/services/llm/sanitizer.py`):
- the 15 daily feature counts and day type (weekday/weekend), as numbers;
- UEBA metric values per metric: current value, historical median, window length, observation count, z-score, direction, method name (fixed vocabulary);
- SHAP feature names (fixed vocabulary of the 15 model features) and rounded values;
- email/file **counts** (emails sent, external recipients, attachment count, new-external-domain **count**, after-hours counts, removable-media copies) and file-extension **classes** (`document`, `image`, `archive`, `spreadsheet`, `executable`, `other`);
- relative day offsets (`D0`, `D-5`), never calendar dates;
- request-local evidence handles (`E1`, `E2`, ...) and an agent name.

Never sent (removed or never read):
- employee identifiers of any kind (CERT user id, internal UUID, pseudonym): **not needed** for narration and therefore omitted entirely;
- role, department, LDAP attributes, names, email addresses, recipient domains, hostnames/PC names, URLs, file names, file paths, raw extensions, email subjects/bodies, original CERT event ids, Supabase row ids, risk-assessment ids;
- the risk score, risk band, XGBoost score and Isolation Forest score (scores are context the model is not asked to restate; the deterministic layer reports them);
- any model-generated text from an earlier call (case-summary requests are built from validated deterministic findings, not from another provider's narrative).

A final pattern scan (emails, URLs, Windows/Unix paths, hostnames, UUIDs, CERT ids `AAA0000`, CERT event ids `{XXXX-...}`, long hex, key-like strings, instruction-like phrases) runs on the serialized payload. **Any hit blocks the request before any network code runs** and records `sanitizer_blocked`. The router re-scans the exact bytes it would send on every call, including when external calls are off; a blocked payload is not rendered by the local template either. A fixed text is returned, no narrative is stored, and the agent's deterministic finding stands alone (`sanitizer_v1.1`).

## 2. Dataset licence: a constraint on activation

`datasets/r4.2/license.txt` (ExactData End User Agreement, provided via SEI agreement #12-00121-EXP-000):
- (a) prohibits "making available to any unauthorized party the Licensed Products, or a copy or portion of Licensed Products";
- (c) permits derivative works "based on use of the Licensed Products ... provided such derivative works only incorporate the Licensed Products to the minimal extent necessary", and asks users to "refer to the general qualities of the data rather than reproduce the actual Licensed Products".

Assessment:
- Raw logs, records, event ids, user ids, file names, URLs or email content sent to a third-party API would be "a portion of Licensed Products" made available to a party outside the agreement. **The sanitizer design excludes all of these.**
- Per-day aggregate counts and statistical deviations, with no identifiers, are derived statistics rather than reproduced records. This is the closest fit to (c), but it is an interpretation, not legal advice.
- A provider that **uses inputs for training or lets human reviewers read them** (Gemini free tier, §3.2) increases the exposure of even derived data.
- **Recommendation:** before activation, confirm with your supervisor/institution that sending identifier-free aggregate statistics derived from CERT r4.2 to Groq (and, if used, Gemini free tier) is acceptable under this agreement. Until then the switch stays off. This licence point is the main reason I recommend Groq-first and a very small, synthetic-fixture-only smoke test (§6).

## 3. Provider data handling (public documentation, to be re-verified)

### 3.1 Groq (`openai/gpt-oss-20b`)
- Groq's "Your Data" documentation states that by default Groq does not retain customer data for inference requests, and that customers can enable Zero Data Retention in Data Controls. Third-party summaries disagree on whether the self-serve ZDR toggle exists for all plans and mention a 30-day retention figure in older metadata.
- Groq's services agreement / DPA, as summarized by several sources, prohibits using customer inputs and outputs to train models unless the customer permits it.
- Free plan limits are per organization and per model; exceeding them returns HTTP 429, not a charge. Exact per-model numbers for `gpt-oss-20b` were not available from an official public page and must be read from the account's Limits page.
- Structured output: Groq documents `openai/gpt-oss-20b` as supporting Structured Outputs (`response_format: json_schema`, strict mode). Community reports describe intermittent `json_validate_failed` errors in strict mode, so AURA validates every response itself and falls back on failure.
- **Action before activation:** open console.groq.com → Settings → Data Controls and confirm retention/ZDR; record the limits for `openai/gpt-oss-20b`.

### 3.2 Gemini (`gemini-3.5-flash-lite`)
- Google lists `gemini-3.5-flash-lite` as a stable, generally available Gemini API model.
- Gemini API Additional Terms: on **unpaid services (the free tier)**, Google uses submitted prompts and responses to improve its products and machine learning, and **human reviewers may read, annotate and process** API input and output. Google advises not to submit sensitive, confidential or personal information to unpaid services. On paid services, prompts are not used to improve products (limited logging for abuse detection). Activating a Cloud Billing account makes all Gemini API use a paid service for data purposes.
- In the EEA, Switzerland and the UK only paid services may be used when making API clients available to users; India-based development use is not covered by that clause, but check the live terms.
- You asked not to enable paid billing, so **Gemini would run on the free tier, where data can be used for training and reviewed by humans.** Combined with §2, Gemini is the higher-exposure provider.
- **Action before activation:** read the live Gemini API terms and the account's rate limits for `gemini-3.5-flash-lite`; confirm the project has no billing account attached (so no charges), accepting the unpaid-service data terms above.

### 3.3 Routing consequence
Approved routing is Groq → Gemini → template for agent narratives and Gemini → Groq → template for case summaries. Given §2 and §3.2, I recommend that, if you authorize activation, you **start with `AURA_LLM_ALLOWED_PROVIDERS=groq`** and add Gemini only after confirming the licence position. The router honours the allow-list, so a Gemini-first case summary then simply starts at Groq. This is a configuration choice, not a code change.

## 4. Controls implemented in code (verified by tests; see `reports/agent_test_results.json`)

| Control | Where | Test evidence |
|---|---|---|
| Master switch, default off; provider allow-list | `llm/configuration.py`, `llm/router.py` | zero transport calls when off or not allowed |
| Sanitizer: allow-list of typed fields, no identifiers, relative days, local handles | `llm/sanitizer.py` | planted emails, paths, URLs, hostnames, UUIDs, CERT ids, secrets, injection strings |
| Sanitizer failure blocks **all** network calls | router | fake transport asserts no call |
| No tools / web search / code execution / function calling sent to providers | providers build plain JSON-mode requests only | request-shape tests |
| SDK automatic retries disabled (Groq client `max_retries=0`; google-genai `HttpRetryOptions(attempts=1)`); our own bounded retries | providers, router | client-option and retry-count tests |
| Timeouts, overall deadline, exponential backoff with jitter, `retry-after` honoured within deadline | router | timeout / 429 tests |
| Token-bucket rate limits (requests and tokens per minute), daily request budget, bounded concurrency | `llm/rate_limiter.py` | rate-limit tests |
| Circuit breaker per provider | router | breaker open/half-open tests |
| Cache keyed by provider, model, schema version, prompt version, sanitizer version, policy scope, canonical payload hash; revalidated on read; retention limit; stored under the git-ignored `data/` tree | `llm/cache.py` | cache tests |
| Grounding: evidence handles exist, numbers and units match, metric identity, direction, baseline availability, contradictions, data-gap statements, forbidden intent/guilt/employment language, leakage | `llm/grounding.py` | grounding tests |
| Invocation audit rows contain metadata only (no prompt or response text) | `llm/router.py` → `llm_invocations` (migration 005) | audit-shape tests |
| LangSmith tracing off: `LANGSMITH_TRACING=false`, no LangSmith key; no callbacks configured | `.env.example`, orchestrator | env test |
| Secrets masked in `LLMSettings.describe()` / `Settings.describe()`; never logged | `llm/configuration.py`, `core/config.py` | secret-scan test |

## 4a. Defects found by testing and fixed before this review was closed

1. **Tampered payload echoed locally.** A payload altered after sanitizing was correctly kept away from every provider, but the offline template still rendered from it, so a planted value (e.g. an email address) could have reached a stored narrative. Fixed: the router re-validates first, on every path, and returns a fixed text with grounding marked failed. Tests: "tampered payload … zero provider calls" and "tampered payload with external calls OFF is not echoed".
2. **Template overstated non-notable changes.** On days whose deterministic finding was "no notable deviation", the template summary said "Some measures differ from this employee's own history" (it counted any small change). Fixed: the sanitizer now carries the agent's typed `notable` flag, the template counts notable increases only (same rule as the agents), and grounding rejects increase wording in a summary that no notable increase supports (`overstated_change`). Versions bumped (`sanitizer_v1.1`, `template_v1.1`, `grounding_v1.1`) so cached outputs from the old versions can never be reused.

## 5. Dependency verification (supply chain)

Installed only after verification, exactly as pinned in `requirements-agents.txt` with `--require-hashes --no-deps`. The environment before installation is saved in `reports/env_before_phase7a.txt`.

- **21 new packages, 0 upgrades** of already-installed packages (checked with `pip install --dry-run --report` against the venv). Not installed: the `langchain` meta-package, `langchain-groq`, `langchain-google-genai`.
- For every package: PyPI JSON metadata read for the exact version; the wheel's SHA-256 recomputed locally and matched to PyPI; project URLs point to the expected upstream organization (langchain-ai, groq, googleapis, ...).
- PyPI trusted-publishing attestations were found for google-genai and google-auth (Google), tenacity, jsonpatch, langsmith (`langchain-ai/langsmith-python`), **meteorjson (`trailofbits/meteorjson`, workflow `artifact.yaml`)**, ormsgpack and uuid_utils. The others publish without attestations (normal for many projects); their hashes and upstream links were checked.
- **meteorjson 3.13.0** (the package you asked me to check):
  - one release, uploaded 2026-12-09; compiled extension; no author field on PyPI. These were the warning signs.
  - Resolved: it is Trail of Bits' fork of `orjson` (verified GitHub organization `trailofbits`, Apache-2.0, repository created 2026-09-30); the wheel is attested as built by GitHub Actions in that repository; upstream LangChain adopted it deliberately (langgraph PR #10101 "replace orjson with meteorjson", and `langsmith-python`'s own `pyproject.toml` declares `meteorjson>=3.13.0`).
  - Reason for the fork: Trail of Bits disclosed **unpatched critical vulnerabilities in `orjson`** on 2026-12-10. Trail of Bits commits to security maintenance only **until 2027-05-31**, so this dependency needs revisiting before then.
- **Version choice:** the newest releases were only days old (langsmith 0.17.0 was uploaded on the day of review). An older "7-day cooldown" set would have pulled in the vulnerable `orjson`. The pinned set is therefore the first releases containing the `meteorjson` fix (2026-12-10): langgraph 1.3.2, langgraph-sdk 0.4.16, langsmith 0.16.12, langchain-core 1.9.4, langgraph-checkpoint 4.3.2, langgraph-prebuilt 1.1.3, google-genai 3.9.0, google-auth 2.63.4, groq 1.7.0. `orjson` is not installed.
- `langsmith` is installed only because `langchain-core` requires it. Tracing is off and no LangSmith key exists, so it sends nothing.

## 6. Conditions for activation (your decision)

1. Licence position (§2) confirmed acceptable.
2. Groq Data Controls (retention/ZDR) checked; Gemini terms accepted for the free tier, or Gemini left out of the allow-list.
3. Keys added to `.env` by you (`GROQ_API_KEY`, `GEMINI_API_KEY`); never pasted into chat or reports.
4. Model availability, structured-output support and free-tier limits checked against the configured accounts (a models-list call is itself an external call, so it is part of the authorized smoke test, not done now).
5. Smoke test limited to **≤ 10 generation requests in total across both providers, including retries**, on synthetic fixtures only (not CERT-derived rows), with `AURA_LLM_DAILY_REQUEST_BUDGET=10` enforcing the cap in code.

## Sources
- Groq, "Your Data": https://console.groq.com/docs/your-data
- Groq, Structured Outputs: https://console.groq.com/docs/structured-outputs
- Groq, Rate limits: https://console.groq.com/docs/rate-limits
- Groq community, gpt-oss structured output reports: https://community.groq.com/t/i-am-receiving-400-gpt-oss-20b-structured-output/941
- Google, Gemini API Additional Terms (current and archive): https://ai.google.dev/gemini-api/terms , https://ai.google.dev/gemini-api/terms-archive/terms_10_07_25
- Google, Gemini 3.5 Flash-Lite model page: https://ai.google.dev/gemini-api/docs/models/gemini-3.5-flash-lite
- Trail of Bits, orjson disclosure: https://blog.trailofbits.com/2026/12/10/unpatched-critical-vulnerabilities-in-orjson/
- meteorjson repository: https://github.com/trailofbits/meteorjson ; langgraph PR: https://github.com/langchain-ai/langgraph/pull/10101
- CMU SEI / KiltHub, Insider Threat Test Dataset: https://kilthub.cmu.edu/articles/dataset/Insider_Threat_Test_Dataset/12841247 ; local `datasets/r4.2/license.txt`
