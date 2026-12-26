"""
LLMRouter: the only object agents talk to.

run(request) steps
  1. Policy gate: external calls off, or no allowed + configured provider in the
     task's routing => deterministic template, NO network I/O.
  2. Sanitizer re-check of the exact bytes that would be sent; failure => template,
     NO network I/O.
  3. For each provider in routing order (allow-listed and configured):
       cache (re-validated) -> circuit breaker -> daily budget -> rate limit ->
       call with timeout; transient errors (timeout, 429, 5xx, connection) are
       retried with exponential backoff + jitter (429 retry-after honoured), all
       inside one overall deadline; auth / invalid-request errors are not retried.
       Output must parse, match the strict schema and pass grounding, else the
       next provider is tried.
  4. Nothing valid => template (status fallback_template).
Every attempt writes one metadata-only invocation record (never prompt or
response text). No path changes a score.
"""

from __future__ import annotations

import json
import random
import threading
import time
from typing import Callable

from pydantic import ValidationError

from backend.services.llm import grounding
from backend.services.llm.cache import LLMCache, cache_identity
from backend.services.llm.configuration import LLMSettings, load_llm_settings
from backend.services.llm.contracts import (AgentNarrative, CaseSummary, LLMRequest, LLMResult, LLMTask, ProviderError,
                                            ProviderUnavailable)
from backend.services.llm.providers.template_provider import TEMPLATE_VERSION, render
from backend.services.llm.rate_limiter import CircuitBreaker, DailyBudget, RateLimiter
from backend.services.llm.sanitizer import SanitizerBlocked, revalidate

ROUTER_VERSION = "llm_router_v1.0"


BLOCKED_TEXT = ("No explanation was generated because the evidence did not pass the sanitizer; "
                "see the deterministic finding.")


class LLMRouter:
    def __init__(self, settings: LLMSettings | None = None, providers: dict | None = None,
                 audit: Callable[[dict], None] | None = None, cache: LLMCache | None = None,
                 clock=time.monotonic, sleep=time.sleep, rng: random.Random | None = None,
                 budget: DailyBudget | None = None):
        self.settings = settings or load_llm_settings()
        self.clock, self.sleep = clock, sleep
        self.rng = rng or random.Random(0)
        self.providers = providers if providers is not None else self._default_providers()
        self.audit_sink = audit
        self.cache = cache if cache is not None else LLMCache(self.settings.cache_dir, self.settings.cache_ttl_days)
        self.budget = budget or DailyBudget(self.settings.daily_request_budget,
                                            self.settings.cache_dir / "_daily_budget.json")
        self.limiters = {n: RateLimiter(self._pset(n).rpm, self._pset(n).tpm, clock=clock, sleep=sleep)
                         for n in self.providers}
        self.breakers = {n: CircuitBreaker(self.settings.breaker_failures, self.settings.breaker_cooldown_sec, clock)
                         for n in self.providers}
        self._sem = threading.BoundedSemaphore(self.settings.max_concurrency)
        self.invocations: list[dict] = []

    # ------------------------------------------------------------------
    def _pset(self, name):
        from backend.services.llm.configuration import ProviderSettings
        return self.settings.providers.get(name) or ProviderSettings(name, None)

    def _default_providers(self) -> dict:
        """Real providers are constructed only for allow-listed, configured providers
        while the master switch is on; otherwise the router has none."""
        out = {}
        if not self.settings.external_allowed:
            return out
        for name in self.settings.allowed_providers:
            ps = self.settings.providers.get(name)
            if not (ps and ps.configured):
                continue
            if name == "groq":
                from backend.services.llm.providers.groq_provider import GroqProvider
                out[name] = GroqProvider(ps)
            elif name == "gemini":
                from backend.services.llm.providers.gemini_provider import GeminiProvider
                out[name] = GeminiProvider(ps)
        return out

    def _record(self, req: LLMRequest, provider: str, model, attempt: int, status: str, error_class=None,
                latency_ms=None, in_tok=None, out_tok=None):
        row = {"task": req.task.value, "provider": provider, "model": model, "prompt_version": req.prompt_version,
               "schema_version": req.schema_version, "sanitizer_version": req.sanitized.sanitizer_version,
               "policy_scope": req.sanitized.policy_scope, "payload_sha256": req.sanitized.payload_sha256,
               "attempt": attempt, "status": status, "error_class": error_class,
               "latency_ms": None if latency_ms is None else round(latency_ms, 2),
               "input_tokens": in_tok, "output_tokens": out_tok, "agent_result_id": req.agent_result_ref}
        self.invocations.append(row)
        if self.audit_sink:
            try:
                self.audit_sink(row)
            except Exception:  # noqa: BLE001 - auditing must not break narration; counted in tests
                pass

    def _template(self, req: LLMRequest, status: str, t0: float, attempts: int, errors: list[str],
                  in_tok=0, out_tok=0) -> LLMResult:
        out = render(req)
        g = grounding.validate(out, req.sanitized.payload)
        self._record(req, "template", TEMPLATE_VERSION, 0, status)
        return LLMResult(status=status, output=out, provider="template", model=TEMPLATE_VERSION,
                         latency_ms=(self.clock() - t0) * 1000, attempts=attempts, cached=False,
                         error_classes=errors, grounding=g, input_tokens=in_tok, output_tokens=out_tok)

    def _blocked(self, req: LLMRequest, t0: float, error: str) -> LLMResult:
        """Sanitizer failure: no provider call and no rendering from the rejected payload.
        A fixed text is returned with grounding marked failed, so no narrative is stored and
        the agent's deterministic finding stands alone."""
        if req.task == LLMTask.CASE_SUMMARY:
            out = CaseSummary(summary=BLOCKED_TEXT, key_points=[], data_gaps=[])
        elif req.task == LLMTask.INVESTIGATION_SUMMARY:
            out = req.schema(summary=BLOCKED_TEXT, key_points=[], data_gaps=[])
        else:
            out = AgentNarrative(summary=BLOCKED_TEXT, claims=[], data_gaps=[])
        self._record(req, "template", TEMPLATE_VERSION, 0, "sanitizer_blocked")
        return LLMResult(status="sanitizer_blocked", output=out, provider="template", model=TEMPLATE_VERSION,
                         latency_ms=(self.clock() - t0) * 1000, attempts=0, cached=False, error_classes=[error],
                         grounding={"passed": False, "violations": [{"rule": "sanitizer_blocked"}],
                                    "version": grounding.GROUNDING_VERSION})

    def _parse_and_validate(self, req: LLMRequest, text: str):
        try:
            obj = req.schema.model_validate(json.loads(text))
        except (ValueError, ValidationError):
            return None, {"passed": False, "violations": [{"rule": "schema_invalid"}]}, "schema_invalid"
        g = grounding.validate(obj, req.sanitized.payload)
        return (obj, g, None) if g["passed"] else (None, g, "ungrounded")

    def routing_for(self, req: LLMRequest) -> list[str]:
        order = self.settings.routing.get(req.task.value, ())
        return [p for p in order if self.settings.provider_allowed(p) and p in self.providers]

    # ------------------------------------------------------------------
    def run(self, req: LLMRequest) -> LLMResult:
        t0 = self.clock()
        deadline = t0 + self.settings.request_deadline_sec
        # the payload is re-scanned before anything else (also when external calls are off), so a
        # payload altered after sanitizing never reaches a provider OR the local template
        try:
            revalidate(req.sanitized)
        except SanitizerBlocked as exc:
            return self._blocked(req, t0, f"sanitizer_blocked:{exc.reason}")
        if not self.settings.external_allowed:
            return self._template(req, "policy_blocked", t0, 0, [])
        order = self.routing_for(req)
        if not order:
            return self._template(req, "no_provider", t0, 0, [])

        attempts, errors, tok_in, tok_out = 0, [], 0, 0
        est_tokens = len(req.user_message()) // 4 + len(req.system) // 4 + req.max_output_tokens
        with self._sem:
            for name in order:
                prov = self.providers[name]
                model = getattr(prov, "model", None)
                key = cache_identity(name, model, req.schema_version, req.prompt_version,
                                     req.sanitized.sanitizer_version, req.sanitized.policy_scope,
                                     req.sanitized.payload_sha256)
                hit = self.cache.get(key)
                if hit:
                    obj, g, err = self._parse_and_validate(req, json.dumps(hit["output"]))
                    if obj is not None:
                        self._record(req, name, model, 0, "cache_hit")
                        return LLMResult("cache_hit", obj, name, model, (self.clock() - t0) * 1000, 0, True,
                                         errors, g)
                    self.cache.delete(key)          # stale / no longer valid against current payload
                breaker = self.breakers[name]
                if not breaker.allow():
                    self._record(req, name, model, 0, "circuit_open")
                    errors.append(f"{name}:circuit_open")
                    continue
                for attempt in range(1, self.settings.max_retries + 2):
                    remaining = deadline - self.clock()
                    if remaining <= 0:
                        self._record(req, name, model, attempt, "deadline_exceeded")
                        errors.append(f"{name}:deadline_exceeded")
                        break
                    if not self.budget.try_consume(name):
                        self._record(req, name, model, attempt, "budget_exhausted")
                        errors.append(f"{name}:budget_exhausted")
                        return self._template(req, "fallback_template", t0, attempts, errors, tok_in, tok_out)
                    if not self.limiters[name].acquire(est_tokens, max_wait=remaining):
                        self._record(req, name, model, attempt, "rate_limited_local")
                        errors.append(f"{name}:rate_limited_local")
                        break
                    timeout = max(0.1, min(self.settings.timeout_sec, deadline - self.clock()))
                    attempts += 1
                    t_call = self.clock()
                    try:
                        resp = prov.generate(req, timeout)
                    except ProviderUnavailable as exc:
                        self._record(req, name, model, attempt, "no_provider", exc.error_class)
                        errors.append(f"{name}:no_provider")
                        break
                    except ProviderError as exc:
                        lat = (self.clock() - t_call) * 1000
                        self._record(req, name, model, attempt, exc.error_class, exc.error_class, lat)
                        errors.append(f"{name}:{exc.error_class}")
                        breaker.record_failure()
                        if not exc.transient or attempt > self.settings.max_retries or not breaker.allow():
                            break
                        delay = min(self.settings.backoff_cap_sec, self.settings.backoff_base_sec * 2 ** (attempt - 1))
                        delay *= 1 + self.rng.uniform(0, 0.25)
                        if exc.retry_after is not None:
                            delay = max(delay, float(exc.retry_after))
                        if self.clock() + delay >= deadline:
                            self._record(req, name, model, attempt, "deadline_exceeded")
                            errors.append(f"{name}:deadline_exceeded")
                            break
                        self.sleep(delay)
                        continue
                    lat = (self.clock() - t_call) * 1000
                    tok_in += resp.input_tokens or 0
                    tok_out += resp.output_tokens or 0
                    obj, g, err = self._parse_and_validate(req, resp.text)
                    if obj is None:
                        self._record(req, name, model, attempt, err, err, lat, resp.input_tokens, resp.output_tokens)
                        errors.append(f"{name}:{err}")
                        breaker.record_failure()
                        break                        # invalid output: next provider, no retry (saves budget)
                    breaker.record_success()
                    self._record(req, name, resp.model or model, attempt, "ok", None, lat, resp.input_tokens,
                                 resp.output_tokens)
                    self.cache.put(key, obj.model_dump(mode="json"),
                                   {"provider": name, "model": resp.model or model, "router": ROUTER_VERSION})
                    return LLMResult("ok", obj, name, resp.model or model, (self.clock() - t0) * 1000, attempts,
                                     False, errors, g, tok_in, tok_out)
        return self._template(req, "fallback_template", t0, attempts, errors, tok_in, tok_out)
