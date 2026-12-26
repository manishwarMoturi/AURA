"""Typed API settings. Secrets come only from the environment / .env via backend.core.config and are never
included in repr(), logs or responses."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from backend.core.config import load_settings

API_VERSION = "phase9_api_v1.0"


class UnsafeConfiguration(RuntimeError):
    pass


def _bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    return default if v is None else v.strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    v = os.environ.get(name)
    return default if v is None or not v.strip() else int(v)


@dataclass(frozen=True)
class ApiSettings:
    environment: str = "development"
    supabase_url: str | None = field(default=None, repr=False)
    publishable_key: str | None = field(default=None, repr=False)
    secret_key: str | None = field(default=None, repr=False)
    jwks_url: str | None = None
    issuer: str | None = None
    audience: str = "authenticated"
    algorithms: tuple = ("ES256",)          # the project's JWKS publishes one ES256 key (verified 2026-12-16)
    leeway_sec: int = 30
    jwks_timeout_sec: float = 5.0
    jwks_cache_ttl_sec: int = 600
    jwks_min_refresh_sec: int = 60          # bounded refresh on unknown kid
    permission_ttl_sec: int = 30            # max permission-revocation delay for reads
    cors_origins: tuple = ("http://localhost:5173", "http://127.0.0.1:5173")
    docs_enabled: bool = True
    max_body_bytes: int = 65536
    rate_per_minute: int = 120
    investigation_rate_per_minute: int = 30
    investigation_workers: int = 2
    investigation_per_user: int = 1
    investigation_deadline_sec: float = 10.0
    request_db_timeout_sec: float = 8.0
    max_investigation_span_days: int = 30
    dashboard_cache_ttl_sec: int = 60
    trends_max_days: int = 92
    current_scoring_version: str = "risk_v1.0"

    def public_summary(self) -> dict:
        return {"environment": self.environment, "issuer": self.issuer, "audience": self.audience,
                "algorithms": list(self.algorithms), "docs_enabled": self.docs_enabled,
                "cors_origins": list(self.cors_origins), "permission_ttl_sec": self.permission_ttl_sec}


def load_api_settings() -> ApiSettings:
    s = load_settings()
    env = os.environ.get("AURA_API_ENV", "development").strip().lower()
    url = (s.supabase_url or "").rstrip("/") or None
    origins = tuple(o.strip() for o in os.environ.get("AURA_API_CORS_ORIGINS", "").split(",") if o.strip()) \
        or ApiSettings.cors_origins
    if any(o == "*" for o in origins):
        raise UnsafeConfiguration("wildcard CORS origins are not allowed for the authenticated API")
    if _bool("AURA_EXTERNAL_LLM_ALLOWED", False):
        raise UnsafeConfiguration("AURA_EXTERNAL_LLM_ALLOWED must stay false for the API (Phase 9 policy)")
    return ApiSettings(
        environment=env, supabase_url=url, publishable_key=s.supabase_publishable_key,
        secret_key=s.supabase_secret_key, jwks_url=os.environ.get("SUPABASE_JWKS_URL") or
        (f"{url}/auth/v1/.well-known/jwks.json" if url else None),
        issuer=f"{url}/auth/v1" if url else None, cors_origins=origins,
        docs_enabled=_bool("AURA_API_DOCS", env == "development"),
        permission_ttl_sec=_int("AURA_API_PERMISSION_TTL", 30),
        dashboard_cache_ttl_sec=_int("AURA_API_DASHBOARD_CACHE_TTL", 60),
        rate_per_minute=_int("AURA_API_RATE_PER_MINUTE", 120),
    )
