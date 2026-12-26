"""
LLM settings, read from the project `.env` / process environment.

External calls are OFF unless AURA_EXTERNAL_LLM_ALLOWED is exactly "true"
AND the provider is in AURA_LLM_ALLOWED_PROVIDERS AND it has a key and a
model. Secrets are never printed: describe()/repr mask them.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

from backend.core.config import DATA_PROCESSED, PROJECT_ROOT

POLICY_SCOPE = "synthetic_cert_r4.2_sanitized_aggregates_v1"
EXTERNAL_PROVIDERS = ("groq", "gemini")
DEFAULT_ROUTING = {"agent_narrative": ("groq", "gemini"), "case_summary": ("gemini", "groq"),
                   "investigation_summary": ("gemini", "groq")}
DEFAULT_MODELS = {"groq": "openai/gpt-oss-20b", "gemini": "gemini-3.5-flash-lite"}


def _mask(v):
    return "<missing>" if not v else f"<set, {len(v)} chars>"


def _f(name, default):
    try:
        return float(os.getenv(name, default))
    except ValueError:
        return float(default)


def _i(name, default):
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return int(default)


def parse_routing(text: str | None) -> dict[str, tuple[str, ...]]:
    routing = dict(DEFAULT_ROUTING)
    for part in (text or "").split(";"):
        if "=" in part:
            task, order = part.split("=", 1)
            provs = tuple(p.strip().lower() for p in order.split(",") if p.strip().lower() in EXTERNAL_PROVIDERS)
            if task.strip() in routing:
                routing[task.strip()] = provs
    return routing


@dataclass(frozen=True)
class ProviderSettings:
    name: str
    model: str | None
    api_key: str | None = field(default=None, repr=False)
    rpm: float = 10
    tpm: float = 6000
    daily_requests: int = 50

    @property
    def configured(self) -> bool:
        return bool(self.api_key and self.model)


@dataclass(frozen=True)
class LLMSettings:
    external_allowed: bool = False
    allowed_providers: tuple[str, ...] = ()
    routing: dict = field(default_factory=lambda: dict(DEFAULT_ROUTING))
    providers: dict = field(default_factory=dict)          # name -> ProviderSettings
    timeout_sec: float = 8.0
    max_retries: int = 2
    backoff_base_sec: float = 1.0
    backoff_cap_sec: float = 8.0
    request_deadline_sec: float = 20.0
    max_concurrency: int = 2
    max_input_tokens: int = 2000
    max_output_tokens: int = 500
    daily_request_budget: int = 10                         # all external attempts, all providers, incl. retries
    breaker_failures: int = 3
    breaker_cooldown_sec: float = 120.0
    cache_dir: Path = DATA_PROCESSED / "llm_cache"
    cache_ttl_days: int = 30
    policy_scope: str = POLICY_SCOPE
    langsmith_tracing: bool = False

    def provider_allowed(self, name: str) -> bool:
        return self.external_allowed and name in self.allowed_providers

    def describe(self) -> dict:
        return {
            "external_allowed": self.external_allowed, "allowed_providers": list(self.allowed_providers),
            "routing": {k: list(v) for k, v in self.routing.items()},
            "providers": {n: {"model": p.model, "api_key": _mask(p.api_key), "rpm": p.rpm, "tpm": p.tpm,
                              "daily_requests": p.daily_requests} for n, p in self.providers.items()},
            "timeout_sec": self.timeout_sec, "max_retries": self.max_retries,
            "request_deadline_sec": self.request_deadline_sec, "max_concurrency": self.max_concurrency,
            "daily_request_budget": self.daily_request_budget, "cache_dir": str(self.cache_dir),
            "cache_ttl_days": self.cache_ttl_days, "policy_scope": self.policy_scope,
            "langsmith_tracing": self.langsmith_tracing,
        }

    def __repr__(self):
        return f"LLMSettings({self.describe()})"


def load_llm_settings(env_file: Path | None = None, **overrides) -> LLMSettings:
    load_dotenv(env_file or PROJECT_ROOT / ".env", override=False)
    allowed = (os.getenv("AURA_EXTERNAL_LLM_ALLOWED") or "false").strip().lower() == "true"
    provs = tuple(p.strip().lower() for p in (os.getenv("AURA_LLM_ALLOWED_PROVIDERS") or "").split(",")
                  if p.strip().lower() in EXTERNAL_PROVIDERS)
    providers = {
        "groq": ProviderSettings("groq", (os.getenv("GROQ_MODEL") or DEFAULT_MODELS["groq"]).strip(),
                                 (os.getenv("GROQ_API_KEY") or "").strip() or None,
                                 _f("AURA_LLM_RPM_GROQ", 20), _f("AURA_LLM_TPM_GROQ", 6000),
                                 _i("AURA_LLM_DAILY_REQUESTS_GROQ", 50)),
        "gemini": ProviderSettings("gemini", (os.getenv("GEMINI_MODEL") or DEFAULT_MODELS["gemini"]).strip(),
                                   (os.getenv("GEMINI_API_KEY") or "").strip() or None,
                                   _f("AURA_LLM_RPM_GEMINI", 10), _f("AURA_LLM_TPM_GEMINI", 6000),
                                   _i("AURA_LLM_DAILY_REQUESTS_GEMINI", 50)),
    }
    cache_dir = os.getenv("AURA_LLM_CACHE_DIR")
    kw = dict(
        external_allowed=allowed, allowed_providers=provs, routing=parse_routing(os.getenv("AURA_LLM_ROUTING")),
        providers=providers, timeout_sec=_f("AURA_LLM_TIMEOUT_SEC", 8), max_retries=_i("AURA_LLM_MAX_RETRIES", 2),
        request_deadline_sec=_f("AURA_LLM_REQUEST_DEADLINE_SEC", 20),
        max_concurrency=max(1, _i("AURA_LLM_MAX_CONCURRENCY", 2)),
        max_input_tokens=_i("AURA_LLM_MAX_INPUT_TOKENS", 2000), max_output_tokens=_i("AURA_LLM_MAX_OUTPUT_TOKENS", 500),
        daily_request_budget=_i("AURA_LLM_DAILY_REQUEST_BUDGET", 10),
        breaker_failures=_i("AURA_LLM_BREAKER_FAILURES", 3), breaker_cooldown_sec=_f("AURA_LLM_BREAKER_COOLDOWN_SEC", 120),
        cache_dir=Path(cache_dir) if cache_dir else DATA_PROCESSED / "llm_cache",
        cache_ttl_days=_i("AURA_LLM_CACHE_TTL_DAYS", 30),
        langsmith_tracing=(os.getenv("LANGSMITH_TRACING") or "false").strip().lower() == "true",
    )
    kw.update(overrides)
    return LLMSettings(**kw)


def enforce_no_tracing() -> None:
    """LangSmith / LangChain tracing must stay off (no evidence leaves via telemetry)."""
    for k in ("LANGSMITH_TRACING", "LANGCHAIN_TRACING_V2", "LANGCHAIN_TRACING"):
        os.environ[k] = "false"
    for k in ("LANGSMITH_API_KEY", "LANGCHAIN_API_KEY"):
        os.environ.pop(k, None)
