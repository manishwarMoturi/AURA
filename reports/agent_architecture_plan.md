# AURA Phase 7 (proposed): Groq / Gemini integration and the four LangGraph agents

**Status: design for review.** Nothing is installed or implemented, no LLM provider has been contacted, and no database records were written for this plan.

This plan follows the SRS:
- FR-16 to FR-23: the agents, their shared contract, orchestration and consensus.
- FR-33: references to MITRE ATT&CK and NIST.
- NFR-03, NFR-18 to NFR-20: parallelism, modularity, scalability and explainability.
- BR-02 and BR-03: agent outputs are signals, and failed agents are never negative findings.
- The external-LLM rule: "Sensitive data shall not be sent to an external LLM provider unless the deployment policy explicitly permits it." Any external LLM endpoint needs a separate authorization and security review.

---

## 0. Review of the first draft, and what changed
The first draft fixed the core principles, and they remain:
- LLMs never set scores.
- Agents use the Phase 6 `Contribution` contract.
- Corroboration takes evidence-domain overlap into account.
- External calls are off by default.

This version adds what was missing: exact dependency versions, environment variables, a concrete provider interface, typed agent I/O contracts, a reuse map for each agent, the sanitisation pipeline and a duplicate-counting analysis.

Two corrections to the draft:
- **The four agents must not become four extra scoring sources on top of XGBoost and UEBA.** That would count the same evidence twice (§9).
- **Behavioral memory (MiniLM similarity) is context only.** It is never a score input, in line with the Phase 6 rule.

## 1. Installed vs required packages (checked 2026-12-16, nothing installed)

| Package | Installed in `venv` | Resolver choice (`pip install --dry-run`, Python 3.11.9) | Needed for |
|---|---|---|---|
| langgraph | no | 1.3.3 (requires Python ≥ 3.11) | orchestration |
| langchain-core | no | 1.9.5 (pulled in by langgraph) | LangGraph runtime types |
| langchain (meta), langchain-groq, langchain-google-genai | no | **not needed**: we call the provider SDKs directly through our own interface | – |
| groq | no | 1.7.0 | Groq API |
| google-genai | no | 3.9.0 (the current Google GenAI SDK; *not* the older `google-generativeai`) | Gemini API |
| pydantic | **2.14.4** | unchanged | contracts and structured output |
| httpx | **0.28.1** | unchanged | used by both SDKs |
| python-dotenv | **1.2.4** | unchanged | keys from `.env` |
| tenacity | no | 9.1.4 (transitive) | not relied on; retry logic is our own (§3) |

**Resolution:**
- The three top-level installs (`langgraph groq google-genai`) add 21 packages and **upgrade nothing already installed**. pydantic, httpx and anyio stay compatible, so no conflict is expected with supabase 2.34.2, torch, xgboost or sentence-transformers.
- **Transitive packages to note before installing:**
  - `langsmith` (0.16.12) is LangChain's telemetry client. Tracing stays **disabled**: `LANGSMITH_TRACING=false` and no `LANGSMITH_API_KEY`, so no evidence leaves through tracing.
  - `meteorjson` (3.13.0) is required by `langgraph-sdk` and `langsmith`. Its metadata points to a Trail of Bits GitHub project; that is unverified, so check it before installing.
  - `google-auth`.
- **Recommendation:** pin the exact versions with hashes in a `requirements-agents.txt`, install only after approval, and run the existing test suites afterwards to confirm nothing regressed.

## 2. Environment variables (names only; values go in the git-ignored `.env`)

| Variable | Purpose | Default |
|---|---|---|
| `AURA_EXTERNAL_LLM_ALLOWED` | Master policy gate for any external call | `false` |
| `AURA_LLM_ALLOWED_PROVIDERS` | Comma list, e.g. `groq,gemini` | empty |
| `GROQ_API_KEY` | Groq secret | – |
| `GROQ_MODEL` | e.g. a Llama-family model chosen by you | – |
| `GEMINI_API_KEY` | Gemini secret (Google AI Studio key) | – |
| `GEMINI_MODEL` | e.g. a Flash-tier model chosen by you | – |
| `AURA_LLM_ROUTING` | Task → provider order, e.g. `agent_narrative=groq,gemini;case_summary=gemini,groq` | as shown |
| `AURA_LLM_TIMEOUT_SEC` | Per-call timeout | `8` |
| `AURA_LLM_MAX_RETRIES` | Retries per provider (transient errors only) | `2` |
| `AURA_LLM_RPM_GROQ`, `AURA_LLM_RPM_GEMINI` | Client-side requests per minute | `20` / `10` |
| `AURA_LLM_MAX_INPUT_TOKENS`, `AURA_LLM_MAX_OUTPUT_TOKENS` | Token budget per call | `2000` / `400` |
| `AURA_LLM_CACHE_DIR` | Local response cache (hash-keyed) | `data/processed/llm_cache` |
| `LANGSMITH_TRACING` | Must stay off | `false` |

`.env.example` gets these names with empty values. `Settings.describe()` masks both keys in the same way as the Supabase secrets, and the existing secret scan in `test_supabase.py` is extended to the new key patterns.

## 3. Common LLM provider interface
```python
class LLMTask(StrEnum): AGENT_NARRATIVE = "agent_narrative"; CASE_SUMMARY = "case_summary"

class LLMRequest(BaseModel):              # built ONLY from SanitizedEvidence (§7)
    task: LLMTask
    prompt_version: str                   # e.g. "behavior_narrative_v1"
    system: str                           # fixed, versioned text
    payload: dict                         # sanitized JSON; never raw records
    response_schema: type[BaseModel]      # structured output contract
    input_sha256: str                     # hash of (prompt_version, payload)

class LLMResult(BaseModel):
    status: Literal["ok", "fallback_template", "policy_blocked", "failed"]
    provider: str | None; model: str | None
    output: BaseModel | None              # validated against response_schema
    latency_ms: float; attempts: int; cached: bool
    error_class: str | None               # e.g. "timeout", "rate_limited", "schema_invalid"

class LLMProvider(Protocol):
    name: str
    def generate(self, req: LLMRequest, timeout: float) -> BaseModel: ...   # raises typed errors

class LLMRouter:                          # the only object agents talk to
    def run(self, req: LLMRequest) -> LLMResult: ...
```
**Implementations:** `GroqProvider` (groq SDK, JSON mode), `GeminiProvider` (google-genai, response schema), `TemplateProvider` (deterministic text, never fails) and `FakeProvider` (tests).

**`LLMRouter.run` steps:**
1. **Policy gate.** If `AURA_EXTERNAL_LLM_ALLOWED` is false, or the provider is not in the allow-list, return `policy_blocked` and use the template. No network I/O.
2. **Cache.** Look up by `input_sha256 + provider + model`. A hit returns immediately, which keeps re-runs deterministic.
3. **Providers in routing order.** For each one:
   - wait on a token-bucket **rate limiter** for that provider;
   - call with a **timeout**;
   - on `timeout`, HTTP 429 or 5xx, or a connection error, **retry** up to N times with exponential backoff and jitter (1 s, 2 s, …). A 429 `retry-after` header is honoured, capped by the timeout budget;
   - on 4xx auth or invalid-request errors there is no retry: move to the next provider and record `error_class`.
4. **Validate the output** against `response_schema`, then run the **grounding check** (§5). Failure means `schema_invalid` or `ungrounded`, and the router moves to the next provider.
5. **All failed:** use `TemplateProvider`, status `fallback_template`. The agent result is still valid and only the narrative changes. **No path changes a score.**
6. **Log one `llm_invocations` audit row per attempt:** provider, model, task, prompt version, input hash, tokens, latency, status and error class. **No prompt or response text is logged.**

Temperature 0, a fixed `max_output_tokens` and versioned prompts keep the output reproducible as far as the providers allow, and the cache makes re-runs exact.

## 4. Agent input/output contracts
```python
class AgentInput(BaseModel):              # assembled once per employee-day by load_context
    employee_ref: str                     # pseudonymous (CERT id or internal UUID), never a name
    source_dataset: str
    activity_date: date
    feature_extraction_version: str; model_version: str; scoring_version: str
    features: dict[str, int]              # the 15 model features (validated, existing schema)
    xgboost: XgbView | None               # score, classification @0.9271, threshold_version, shap_top
    ueba: UebaView | None                 # per-metric current/median/z/delta/direction/status (+ summary)
    email_evidence: EmailEvidence | None  # counts only (sent, external, attachments, new domains COUNT)
    file_evidence: FileEvidence | None    # counts + extension CLASSES only
    history: HistoryView                  # n_prior_days, baseline windows available, cold-start flags
    memory: list[MemoryRef]               # similar past days: date, similarity, summary_template_version
    assessment: AssessmentView | None     # risk_v1.0 daily/accumulated/band/coverage/contributions
    evidence_index: dict[str, EvidenceItem]   # id -> sanitized item (what claims may cite)
    completeness: dict[str, bool]         # per stream: observed vs missing (missing != zero)

class AgentClaim(BaseModel):
    text: str                             # one sentence
    evidence_ids: list[str]               # must all exist in evidence_index
    numbers: list[float] = []             # every number quoted, checked against the cited evidence

class AgentNarrative(BaseModel):          # LLM structured output (response_schema)
    summary: str                          # <= 3 sentences, no intent language
    claims: list[AgentClaim]
    data_gaps: list[str]

class AgentResult(BaseModel):             # = Phase 6 Contribution + agent metadata (FR-20)
    agent: Literal["behavior", "device", "communication", "file"]
    agent_version: str
    status: Literal["ok", "not_available", "insufficient_history", "failed"]
    domains: list[Literal["logon", "http", "device", "email", "file"]]
    signal_strength: float | None         # 0..1 deterministic, DESCRIPTIVE ONLY in 7a (see §9)
    finding: str                          # deterministic template text (always present)
    narrative: AgentNarrative | None      # LLM output if allowed + grounded, else None
    evidence_ids: list[str]
    data_quality_warnings: list[str]
    llm: LLMResult | None                 # provenance of the narrative
    disclaimer: str = FIXED_DISCLAIMER    # never generated by a model
```
`status` follows the existing rules: missing or failed never becomes 0, and a cold start is `insufficient_history`. `signal_strength` is null whenever the status isn't `ok`.

## 5. Grounding and output guards (for every narrative)
- **Evidence citations.** Every `evidence_id` must exist in `AgentInput.evidence_index`, and every number in `numbers` must equal a value in the cited items, within rounding.
- **No forbidden language.** Text implying intent or guilt is rejected, for example "malicious", "stole" or "will exfiltrate". So is anything that could read as an employment recommendation, and any name, email address, URL or file path.
- **Length and schema limits** are enforced, and a failed check means falling back to the template.
- **Contradiction check.** A claim must not contradict the deterministic finding, e.g. "no USB activity" when `usb_connect > 0`. This is verified by re-checking the cited numbers.

## 6. What each agent reuses (no new model; no recomputation)

| Agent (FR) | Deterministic finding / signal_strength from | XGBoost / SHAP | UEBA (existing service) | Evidence | Behavioral memory (context) | Risk assessment |
|---|---|---|---|---|---|---|
| **Behavior** (FR-16) | UEBA groups logon_volume, after_hours_logon, weekend_activity, distinct_pcs, web_volume, job_sites; transform `1−exp(−Σw·d/k)` with risk_v1.0 weights, ordinary-only cap | SHAP features in logon/http (incl. the 3 imperfect HTTP features, flagged) | yes | logon/http event-id refs | similar same-employee days (dates, similarity) | shows the risk_v1.0 band; does not change it |
| **Device** (FR-17) | UEBA `usb` group (usb_connect + after-hours, counted once) | SHAP on usb_* | yes | device event ids | yes | same |
| **Communication** (FR-18) | UEBA email_volume and external_email groups | none (no email features in XGBoost) | yes | email counts and event ids; **new domains as a count only** | yes | same |
| **File** (FR-19) | UEBA removable_media group; file evidence | none (no file features in XGBoost) | yes | file counts, extension classes, file event ids | yes | same |

- **Source of inputs.** Everything comes from `BehavioralAnalysisService.analyze()`, which already calls XGBoost, Isolation Forest, SHAP, the baselines with UEBA, and semantic memory. It also comes from the stored `risk_assessments` row.
- **Isolation Forest** stays a separate experimental number with weight 0 in a "model context" block. No agent owns it.
- **Semantic reviewed incidents** stay gated (`activated: false` in risk_v1.0).
- **Cold start, missing streams and an unscored XGBoost day** carry through unchanged as agent `status` and warnings.

## 7. Evidence sanitisation (before any external call)
The pipeline is `AgentInput → Sanitizer → SanitizedEvidence → LLMRequest`, deny-by-default and built on an allow-list.
1. **Allow-list fields only:** the 15 numeric features, UEBA metric numbers, SHAP feature names and values, email/file *counts*, extension *classes* (e.g. `document`, `archive`), dates and pseudonymous references. Anything not on the list is dropped.
2. **Always removed:** email bodies and subjects, recipient and sender addresses, recipient domains (only `new_external_domain_count` stays), file names and paths, raw URLs (only the category counts stay), PC hostnames, LDAP names, departments and roles, raw event content.
3. **Pseudonymisation:** `employee_ref` is an HMAC of the internal UUID with a local key (`AURA_PSEUDONYM_KEY`). Raw CERT IDs and UUIDs never leave the machine, and the mapping stays local.
4. **Evidence IDs:** replaced by short local handles (`E1`, `E2`, …) mapped back after the response. Original CERT event IDs never leave the machine.
5. **Dates:** sent as given (synthetic CERT dates). A real deployment could switch to relative day offsets with a configuration flag.
6. **Final scan:** regexes for emails, URLs, paths, hostnames and long hex or UUID strings. Any match blocks the call, records `sanitizer_blocked`, and the template is used.
7. **Size cap:** at most `AURA_LLM_MAX_INPUT_TOKENS`. Lower-priority context (memory references) is trimmed first.
8. **Unit tests:** fixtures planted with PII and URLs must come out clean, or the call must be blocked.

## 8. Orchestration (LangGraph)
```
load_context ─┬─> behavior_agent ──┐   parallel fan-out (NFR-03), per-node timeout,
              ├─> device_agent ────┤   exceptions -> status "failed" (BR-03)
              ├─> comms_agent ─────┤
              └─> file_agent ──────┤
                                   v
                     validate (AgentResult schema, grounding)
                                   v
                     consensus view (FR-22/23; §9: risk_v1.0 stays the score in 7a)
                                   v
                     case_summary (optional Gemini/Groq narrative over agent results)
                                   v
                     persist (agent_results) -> audit
```
- **Deterministic first.** Agent nodes compute the finding and signal strength synchronously, then ask the router for a narrative.
- **Concurrency is bounded** by the rate limiters. A LangGraph checkpointer is not needed, because runs are short and idempotent through the result keys.

## 9. Duplicate scoring and evidence-counting risks

| Risk | Where | Mitigation |
|---|---|---|
| **Agents re-score evidence already in risk_v1.0** | XGBoost (logon/device/http) and UEBA (all domains) are already the two scored sources | **7a: agent `signal_strength` is descriptive and never enters the score.** risk_v1.0 stays the only score. Agents as scoring sources need a new, separately evaluated version (`risk_v2.0`) that *replaces* XGBoost and UEBA with agents rather than adding them |
| Correlated metrics inside an agent | usb_connect vs usb_connect_after_hours; emails_sent vs after-hours emails; external recipients vs new domains | Reuse the UEBA group-max rule (one value per group) |
| One event in two agents | an after-hours USB connect feeds both Behavior (after-hours) and Device (USB) | Each UEBA group belongs to exactly **one** agent (§6 table). Event IDs are tagged with their owning agent, and consensus counts unique domains, not agents |
| Agents corroborating each other | two agents agreeing on overlapping domains | Phase 6 rule: corroboration only from non-duplicated evidence domains, and agent agreement alone is not corroboration |
| LLM restating scores as new evidence | narrative cites the risk score or the XGBoost score | Scores sit in a separate "context" block. Claims about them are not evidence, and the guard rejects claims that cite only the context block |
| Semantic memory double counting | a similar past day is the *same* evidence again | Memory is context only; semantic reviewed incidents stay gated (`activated:false`) |
| Isolation Forest | sees all 15 features, so it overlaps everything | Weight 0, shown as experimental context only |
| Re-runs creating duplicates | repeated pipeline runs | `agent_results` unique on (assessment, agent, agent_version, prompt_version); insert-if-absent, like risk_assessments |
| Historical leakage | memory or reviews from after the evaluated day | Same cutoffs as Phase 5/6: history strictly before the day, feedback before the cutoff |

## 10. Persistence (proposed migration 005, same security pattern as 001–004)
- **`agent_results`:** composite FK to `risk_assessments` (same employee), unique key as above, RLS through `aura_can_access_employee`, service role insert-only, audited.
- **`llm_invocations`:** append-only audit as described in §3. No prompt or response text containing evidence.

## 11. Test plan
- Agent contract tests: normal, unusual, cold start, missing stream and failed inputs.
- Router tests with `FakeProvider`: timeout, 429 with retry-after, 5xx retry, auth error with no retry, provider failover, both providers down leading to the template, cache hit, and policy gate off meaning zero network calls (fake transport assert).
- Grounding, sanitizer, forbidden-language and contradiction tests.
- Duplicate-counting tests: one event, one owning agent; agent agreement is not corroboration; 7a scores are identical to risk_v1.0.
- LangGraph integration on the 16 CERT employees with `FakeProvider`. Live Groq and Gemini calls only after authorization.

## 12. Decisions needed before implementation
1. **Authorize external LLM use:** may *sanitised, pseudonymous aggregate evidence* (§7) be sent to Groq and Gemini? The SRS requires this decision and a security review.
2. **Models** for `GROQ_MODEL` and `GEMINI_MODEL`, and the routing order.
3. **Scope:** 7a (agents as explanation layer, risk_v1.0 stays the score), as recommended, or 7a followed by an evaluated `risk_v2.0`.
4. **Approval to install** the pinned packages in `venv`, after checking `meteorjson`. Then add the keys to `.env` yourself.
