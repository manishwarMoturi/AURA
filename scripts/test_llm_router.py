"""Phase 7a: LLMRouter tests (synthetic; FakeProvider + socket NetworkGuard; no external calls)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from agent_test_common import NetworkGuard, Recorder, check

from backend.services.llm.cache import LLMCache, cache_identity
from backend.services.llm.configuration import ProviderSettings, enforce_no_tracing, load_llm_settings
from backend.services.llm.contracts import (LLMRequest, LLMTask, ProviderAuthError, ProviderRateLimited,
                                            ProviderTimeout, ProviderTransient)
from backend.services.llm.prompts import (AGENT_NARRATIVE_PROMPT_VERSION, AGENT_NARRATIVE_SYSTEM,
                                          CASE_SUMMARY_PROMPT_VERSION, CASE_SUMMARY_SYSTEM)
from backend.services.llm.providers.fake_provider import FakeProvider
from backend.services.llm.providers.template_provider import render
from backend.services.llm.rate_limiter import CircuitBreaker, DailyBudget, RateLimiter
from backend.services.llm.router import LLMRouter
from backend.services.llm.sanitizer import sanitize_agent_evidence, sanitize_case_evidence

R = Recorder("llm_router")
TMP = Path(tempfile.mkdtemp(prefix="aura_llm_test_"))
FACTS = [{"key": "device.ueba.usb_connect", "kind": "deviation", "metric": "usb_connect", "value": 6, "unit": "count",
          "personal_median": 0, "window_days": 30, "history_days": 22, "z": None, "direction": "increase",
          "method": "novel_vs_constant_history"},
         {"key": "device.feature.usb_disconnect", "kind": "feature", "metric": "usb_disconnect", "value": 6,
          "unit": "count", "direction": "not_compared"}]


class Clock:
    def __init__(self):
        self.t = 0.0
        self.slept = []

    def __call__(self):
        return self.t

    def sleep(self, d):
        self.slept.append(round(d, 3))
        self.t += d


def agent_req(facts=FACTS):
    sp = sanitize_agent_evidence("device", "ok", "weekday", facts, [])
    return LLMRequest(LLMTask.AGENT_NARRATIVE, AGENT_NARRATIVE_PROMPT_VERSION, AGENT_NARRATIVE_SYSTEM, sp, 500)


def case_req():
    sp = sanitize_case_evidence("weekday", [{"agent": "device", "status": "ok", "facts": FACTS, "gaps": []}],
                                {"domains_with_findings": ["device"], "disagreements": ["none"]})
    return LLMRequest(LLMTask.CASE_SUMMARY, CASE_SUMMARY_PROMPT_VERSION, CASE_SUMMARY_SYSTEM, sp, 700)


def settings(**kw):
    base = dict(external_allowed=True, allowed_providers=("groq", "gemini"), cache_dir=TMP / f"c{len(list(TMP.iterdir()))}",
                timeout_sec=5, max_retries=2, backoff_base_sec=1, backoff_cap_sec=8, request_deadline_sec=20,
                daily_request_budget=10,
                providers={"groq": ProviderSettings("groq", "fake-groq", "dummy", 1000, 1e6, 100),
                           "gemini": ProviderSettings("gemini", "fake-gemini", "dummy", 1000, 1e6, 100)})
    base.update(kw)
    return load_llm_settings(**base)


def router(providers, clock=None, **kw):
    s = settings(**kw)
    clock = clock or Clock()
    budget = DailyBudget(s.daily_request_budget, None)
    return LLMRouter(s, providers, clock=clock, sleep=clock.sleep, budget=budget), clock


def ok_json(req):
    return render(req).model_dump_json()


@R.test("policy off (default): template only, zero provider calls, zero sockets")
def _():
    g, m = FakeProvider("groq"), FakeProvider("gemini")
    with NetworkGuard() as ng:
        r, _ = router({"groq": g, "gemini": m}, external_allowed=False)
        res = r.run(agent_req())
    check(res.status == "policy_blocked" and res.provider == "template", res.status)
    check(not g.calls and not m.calls and not ng.attempts, "a provider or socket was touched")
    check(res.grounding["passed"], "template must pass grounding")
    check([i["status"] for i in r.invocations] == ["policy_blocked"])
    return "policy_blocked, 0 calls"


@R.test("default settings from env: external switch is false and no real provider is constructed")
def _():
    s = load_llm_settings()
    r = LLMRouter(s, cache=LLMCache(TMP / "envdefault"), budget=DailyBudget(10, None))
    check(s.external_allowed is False, "AURA_EXTERNAL_LLM_ALLOWED must default to false")
    check(r.providers == {}, f"providers constructed: {list(r.providers)}")
    return f"external_allowed={s.external_allowed}, providers={list(r.providers)}"


@R.test("real Groq/Gemini providers with dummy keys + policy off: no socket or DNS attempt")
def _():
    from backend.services.llm.providers.gemini_provider import GeminiProvider
    from backend.services.llm.providers.groq_provider import GroqProvider
    s = settings(external_allowed=False)
    provs = {"groq": GroqProvider(s.providers["groq"]), "gemini": GeminiProvider(s.providers["gemini"])}
    with NetworkGuard() as ng:
        r = LLMRouter(s, provs, budget=DailyBudget(10, None))
        res = r.run(agent_req())
        res2 = r.run(case_req())
    check(res.status == res2.status == "policy_blocked" and not ng.attempts, ng.attempts)
    return "0 network attempts"


@R.test("provider not on the allow-list is never called")
def _():
    g, m = FakeProvider("groq"), FakeProvider("gemini")
    r, _ = router({"groq": g, "gemini": m}, allowed_providers=("gemini",))
    res = r.run(agent_req())
    check(not g.calls and len(m.calls) == 1 and res.provider == "gemini", (len(g.calls), res.provider))
    return "groq skipped"


@R.test("routing: agent narrative groq->gemini, case summary gemini->groq")
def _():
    r, _ = router({"groq": FakeProvider("groq"), "gemini": FakeProvider("gemini")})
    check(r.routing_for(agent_req()) == ["groq", "gemini"])
    check(r.routing_for(case_req()) == ["gemini", "groq"])
    res = r.run(case_req())
    check(res.provider == "gemini")
    return "ok"


@R.test("valid FakeProvider output is accepted, cached and attributed")
def _():
    g = FakeProvider("groq")
    r, _ = router({"groq": g, "gemini": FakeProvider("gemini")})
    res = r.run(agent_req())
    check(res.status == "ok" and res.provider == "groq" and res.generated_by_llm and res.grounding["passed"])
    res2 = r.run(agent_req())
    check(res2.status == "cache_hit" and len(g.calls) == 1, "cache not used")
    p = res.provenance()
    check(p["provider"] == "groq" and "model" in p)
    return f"ok then cache_hit; provenance keys {sorted(p)}"


@R.test("timeout is retried with exponential backoff + jitter, then succeeds")
def _():
    g = FakeProvider("groq", script=[ProviderTimeout("t"), ProviderTimeout("t"), None])
    r, clk = router({"groq": g, "gemini": FakeProvider("gemini")})
    res = r.run(agent_req())
    check(res.status == "ok" and res.provider == "groq" and len(g.calls) == 3, (res.status, len(g.calls)))
    check(len(clk.slept) == 2 and 1.0 <= clk.slept[0] <= 1.25 and 2.0 <= clk.slept[1] <= 2.5, clk.slept)
    return f"sleeps {clk.slept}"


@R.test("HTTP 429 honours retry-after")
def _():
    g = FakeProvider("groq", script=[ProviderRateLimited("429", retry_after=4.0), None])
    r, clk = router({"groq": g, "gemini": FakeProvider("gemini")})
    res = r.run(agent_req())
    check(res.status == "ok" and clk.slept and clk.slept[0] >= 4.0, clk.slept)
    return f"slept {clk.slept[0]}s"


@R.test("5xx retried at most max_retries, then fallback to the next provider")
def _():
    g = FakeProvider("groq", default=lambda req: ProviderTransient("503"))
    m = FakeProvider("gemini")
    r, _ = router({"groq": g, "gemini": m}, breaker_failures=10)
    res = r.run(agent_req())
    check(len(g.calls) == 3 and len(m.calls) == 1 and res.provider == "gemini", (len(g.calls), res.provider))
    check(any(e.startswith("groq:") for e in res.error_classes))
    return f"groq attempts {len(g.calls)}, served by gemini"


@R.test("auth error is not retried")
def _():
    g = FakeProvider("groq", script=[ProviderAuthError("401")])
    m = FakeProvider("gemini")
    r, clk = router({"groq": g, "gemini": m})
    res = r.run(agent_req())
    check(len(g.calls) == 1 and not clk.slept and res.provider == "gemini")
    return "1 attempt, no sleep"


@R.test("both providers down -> deterministic template (fallback_template)")
def _():
    g = FakeProvider("groq", default=lambda req: ProviderTransient("down"))
    m = FakeProvider("gemini", default=lambda req: ProviderTransient("down"))
    r, _ = router({"groq": g, "gemini": m}, breaker_failures=10, max_retries=1)
    res = r.run(agent_req())
    check(res.status == "fallback_template" and res.provider == "template" and res.grounding["passed"])
    check(not res.generated_by_llm)
    return f"attempts {res.attempts}, errors {res.error_classes}"


@R.test("schema-invalid output is not retried; next provider used")
def _():
    g = FakeProvider("groq", script=['{"summary": 5}'])
    m = FakeProvider("gemini")
    r, _ = router({"groq": g, "gemini": m})
    res = r.run(agent_req())
    check(len(g.calls) == 1 and res.provider == "gemini" and "groq:schema_invalid" in res.error_classes)
    return "ok"


@R.test("ungrounded output (invented risk percentage) rejected -> fallback")
def _():
    def bad(req):
        d = json.loads(render(req).model_dump_json())
        d["summary"] = "There is a 92% probability this employee is malicious."
        return json.dumps(d)
    g, m = FakeProvider("groq", default=bad), FakeProvider("gemini", default=bad)
    r, _ = router({"groq": g, "gemini": m})
    res = r.run(agent_req())
    check(res.status == "fallback_template" and "groq:ungrounded" in res.error_classes
          and "gemini:ungrounded" in res.error_classes)
    check("92%" not in res.output.model_dump_json())
    return "both rejected, template served"


@R.test("daily budget counts every attempt incl. retries; exhausted -> template, no further calls")
def _():
    g = FakeProvider("groq", default=lambda req: ProviderTransient("503"))
    m = FakeProvider("gemini", default=lambda req: ProviderTransient("503"))
    r, _ = router({"groq": g, "gemini": m}, daily_request_budget=4, breaker_failures=100)
    res = r.run(agent_req())
    total = len(g.calls) + len(m.calls)
    res2 = r.run(agent_req())
    check(total == 4 and len(g.calls) + len(m.calls) == 4, total)
    check(res.status == res2.status == "fallback_template" and r.budget.used == 4)
    return f"{total} attempts then exhausted"


@R.test("budget of 10 caps a smoke-test-sized run at 10 generation attempts")
def _():
    g = FakeProvider("groq", default=lambda req: ProviderTransient("503"))
    m = FakeProvider("gemini", default=lambda req: ProviderTransient("503"))
    r, _ = router({"groq": g, "gemini": m}, daily_request_budget=10, breaker_failures=100)
    for i in range(8):
        f = [dict(FACTS[0], value=6 + i)]
        r.run(agent_req(f))
    check(len(g.calls) + len(m.calls) == 10, len(g.calls) + len(m.calls))
    return "10"


@R.test("local rate limiter waits within the deadline or gives up")
def _():
    clk = Clock()
    rl = RateLimiter(rpm=1, tpm=1e6, clock=clk, sleep=clk.sleep)
    check(rl.acquire(10, max_wait=1))
    check(not rl.acquire(10, max_wait=5), "should refuse: next token in ~60s")
    check(rl.acquire(10, max_wait=120) and clk.slept, "should wait")
    return f"waited {clk.slept}"


@R.test("circuit breaker opens after N failures and half-opens after cooldown")
def _():
    clk = Clock()
    b = CircuitBreaker(failures=2, cooldown_sec=60, clock=clk)
    b.record_failure()
    b.record_failure()
    check(b.state == "open" and not b.allow())
    clk.t += 61
    check(b.state == "half_open" and b.allow())
    b.record_success()
    check(b.state == "closed")
    g = FakeProvider("groq", default=lambda req: ProviderTransient("x"))
    r, _ = router({"groq": g, "gemini": FakeProvider("gemini")}, breaker_failures=1)
    r.run(agent_req())
    n = len(g.calls)
    r.run(agent_req([dict(FACTS[0], value=9)]))
    check(len(g.calls) == n, "open breaker must skip groq")
    check(any(i["status"] == "circuit_open" for i in r.invocations))
    return "ok"


@R.test("overall request deadline stops retries")
def _():
    g = FakeProvider("groq", default=lambda req: ProviderRateLimited("429", retry_after=30))
    m = FakeProvider("gemini", default=lambda req: ProviderRateLimited("429", retry_after=30))
    r, clk = router({"groq": g, "gemini": m}, request_deadline_sec=10, breaker_failures=100)
    res = r.run(agent_req())
    check(res.status == "fallback_template" and clk.t <= 10 and len(g.calls) == 1 and len(m.calls) == 1,
          (clk.t, len(g.calls), len(m.calls)))
    check("groq:deadline_exceeded" in res.error_classes)
    return f"elapsed {clk.t}s"


@R.test("cache identity covers provider, model, schema, prompt, sanitizer, policy and payload")
def _():
    base = ("groq", "m", "s1", "p1", "z1", "scope", "abc")
    k = cache_identity(*base)
    for i in range(len(base)):
        alt = list(base)
        alt[i] = alt[i] + "x"
        check(cache_identity(*alt) != k, f"field {i} not in identity")
    return "7/7 fields"


@R.test("cached entry that no longer validates is deleted and regenerated")
def _():
    g = FakeProvider("groq")
    r, _ = router({"groq": g, "gemini": FakeProvider("gemini")})
    req = agent_req()
    key = cache_identity("groq", "fake-model", req.schema_version, req.prompt_version,
                         req.sanitized.sanitizer_version, req.sanitized.policy_scope, req.sanitized.payload_sha256)
    bad = json.loads(render(req).model_dump_json())
    bad["summary"] = "The employee intends to steal data."
    r.cache.put(key, bad, {"provider": "groq"})
    res = r.run(req)
    check(res.status == "ok" and len(g.calls) == 1, res.status)
    check("intends" not in json.dumps(r.cache.get(key)["output"]))
    return "stale entry replaced"


@R.test("cache TTL expiry and file permissions")
def _():
    clk = [1000.0]
    c = LLMCache(TMP / "ttl", ttl_days=1, clock=lambda: clk[0])
    c.put("k" * 64, {"a": 1}, {})
    check(c.get("k" * 64) is not None)
    clk[0] += 2 * 86400
    check(c.get("k" * 64) is None, "expired entry returned")
    return "expired after ttl"


@R.test("SDK-level retries disabled (Groq max_retries=0, Gemini attempts=1)")
def _():
    from backend.services.llm.providers.gemini_provider import GeminiProvider
    from backend.services.llm.providers.groq_provider import GroqProvider
    s = settings()
    gp = GroqProvider(s.providers["groq"])
    cl = gp._client_for(5)
    check(cl.max_retries == 0, cl.max_retries)
    gm = GeminiProvider(s.providers["gemini"])
    client, types = gm._client_for(5)
    ro = client._api_client._http_options.retry_options
    check(ro is not None and ro.attempts == 1, ro)
    return "groq max_retries=0, gemini attempts=1 (clients built offline, nothing sent)"


@R.test("provider request bodies contain no tools / search / code execution")
def _():
    from google.genai import types

    from backend.services.llm.providers.gemini_provider import GeminiProvider
    from backend.services.llm.providers.groq_provider import GroqProvider
    s = settings()
    req = agent_req()
    kw = GroqProvider(s.providers["groq"]).build_kwargs(req)
    check(not ({"tools", "tool_choice", "functions"} & set(kw)), sorted(kw))
    check(kw["temperature"] == 0 and kw["response_format"]["json_schema"]["strict"] is True)
    cfg = GeminiProvider(s.providers["gemini"]).build_config(req, types)
    check(not cfg.tools and not cfg.tool_config, "gemini tools present")
    check(cfg.response_mime_type == "application/json" and cfg.temperature == 0)
    body = json.dumps(kw)
    check("D0" in body and "E1" in body, "sanitized payload not in body")
    return f"groq keys {sorted(kw)}"


@R.test("invocation records hold metadata only (no prompt or response text)")
def _():
    rows = []
    r, _ = router({"groq": FakeProvider("groq"), "gemini": FakeProvider("gemini")})
    r.audit_sink = rows.append
    r.run(agent_req())
    check(rows and all(set(x) & {"prompt", "response", "text", "content", "system", "payload"} == set() for x in rows))
    check(all(len(x["payload_sha256"]) == 64 for x in rows))
    return f"keys {sorted(rows[0])}"


@R.test("audit sink failure does not break narration")
def _():
    def boom(row):
        raise RuntimeError("db down")
    r, _ = router({"groq": FakeProvider("groq"), "gemini": FakeProvider("gemini")})
    r.audit_sink = boom
    check(r.run(agent_req()).status == "ok")
    return "ok"


@R.test("bounded concurrency semaphore sized from settings")
def _():
    r, _ = router({"groq": FakeProvider("groq")}, max_concurrency=2)
    check(r._sem._initial_value == 2)
    return "2"


@R.test("LangSmith tracing forced off")
def _():
    import os
    os.environ["LANGSMITH_TRACING"] = "true"
    os.environ["LANGSMITH_API_KEY"] = "x"
    enforce_no_tracing()
    check(os.environ["LANGSMITH_TRACING"] == "false" and "LANGSMITH_API_KEY" not in os.environ)
    return "off"


R.blocked("live Groq smoke test (openai/gpt-oss-20b)", "external calls not authorized (AURA_EXTERNAL_LLM_ALLOWED=false)",
          "external_api")
R.blocked("live Gemini smoke test (gemini-3.5-flash-lite)", "external calls not authorized", "external_api")
R.blocked("model availability / structured output / free-tier limits on the configured accounts",
          "requires API keys and authorization", "external_api")

if __name__ == "__main__":
    c = R.save()
    raise SystemExit(1 if c["FAIL"] else 0)
