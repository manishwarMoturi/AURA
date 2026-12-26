"""Per-process runtime: settings, token verifier, permission resolver, backend factories, limits and the
lazily-loaded intelligence services. Created once by the app factory; never per request."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from backend.api.data.backend import MemoryBackend, PostgrestBackend
from backend.api.limits import InvestigationSlots, RateLimits
from backend.api.security.jwt import JwksProvider, JwtVerifier
from backend.api.security.principal import PermissionStore, Principal, PrincipalResolver
from backend.api.settings import ApiSettings
from backend.core.config import PROJECT_ROOT


class SupabaseFactories:
    """A NEW client per call. User clients carry the caller's token + publishable key (RLS applies);
    service clients carry the secret and are only used for explicitly privileged operations."""

    def __init__(self, s: ApiSettings):
        if not (s.supabase_url and s.publishable_key and s.secret_key):
            raise RuntimeError("Supabase URL / publishable key / secret key missing in .env")
        self.s = s

    def user(self, p: Principal):
        return PostgrestBackend(self.s.supabase_url, self.s.publishable_key, p.token,
                                timeout=self.s.request_db_timeout_sec)

    def service(self, actor: str):
        return PostgrestBackend(self.s.supabase_url, self.s.secret_key, self.s.secret_key, actor_header=actor,
                                timeout=self.s.request_db_timeout_sec)


class MemoryFactories:
    """Synthetic tests: shared in-memory tables; user backends simulate RLS."""

    def __init__(self, tables: dict):
        self.tables = tables

    def user(self, p: Principal):
        return MemoryBackend(self.tables, "user", principal=p)

    def service(self, actor: str):
        return MemoryBackend(self.tables, "service", actor=actor)


@dataclass
class Runtime:
    settings: ApiSettings
    verifier: JwtVerifier
    resolver: PrincipalResolver
    factories: object
    rate: RateLimits
    slots: InvestigationSlots
    started_at: float = field(default_factory=time.time)
    _investigations: object = None
    _attack_kb: object = None
    _nist_kb: object = None
    _lock: threading.Lock = field(default_factory=threading.Lock)
    dashboard_cache: dict = field(default_factory=dict)
    load_times: dict = field(default_factory=dict)
    _schema: tuple = (0.0, None)                       # (checked_at monotonic, result dict)
    schema_ttl_sec: float = 60.0

    # -- migration 009 compatibility (fail closed; never fall back to a legacy write path) ---------
    def schema_009(self, force: bool = False) -> dict:
        """Cached result of the service-only `aura_feedback_schema_report()`; see schema_check.evaluate."""
        from backend.api.schema_check import evaluate
        now = time.monotonic()
        with self._lock:
            at, res = self._schema
            if res is not None and not force and now - at <= self.schema_ttl_sec:
                return res
        b = self.factories.service("schema-check")
        try:
            report = b.rpc("aura_feedback_schema_report", {}, read_only=True)
            # the local SQL harness declares itself; everything else is checked as a deployed database
            res = evaluate(report, environment=getattr(self.factories, "schema_environment", "deployed"))
        except Exception as e:  # noqa: BLE001 - BackendError or network: report missing/unknown, never details
            code = getattr(e, "sqlstate", None)
            res = {"status": "missing" if code in ("PGRST202", "42883") else "unknown", "problems": [str(code)]}
        finally:
            b.close()
        with self._lock:
            self._schema = (now, res)
        return res

    # -- lazily loaded, once per process ----------------------------------------------------------
    def investigations(self):
        with self._lock:
            if self._investigations is None:
                t = time.perf_counter()
                from backend.services.timeline.investigation_service import InvestigationService
                audit = PROJECT_ROOT / "data" / "processed" / "investigation_audit" / "api_audit.jsonl"
                self._investigations = InvestigationService(audit_path=audit, cache_size=64)
                self.load_times["investigation_service_sec"] = round(time.perf_counter() - t, 2)
            return self._investigations

    def attack_kb(self):
        with self._lock:
            if self._attack_kb is None:
                from backend.services.frameworks.attack_knowledge_base import load_attack_kb
                self._attack_kb = load_attack_kb()
            return self._attack_kb

    def nist_kb(self):
        with self._lock:
            if self._nist_kb is None:
                from backend.services.frameworks.nist_knowledge_base import load_nist_kb
                self._nist_kb = load_nist_kb()
            return self._nist_kb


def build_runtime(s: ApiSettings, factories=None, jwks_fetch=None, clock=time.monotonic) -> Runtime:
    factories = factories or SupabaseFactories(s)
    jwks = JwksProvider(s.jwks_url, s.jwks_timeout_sec, s.jwks_cache_ttl_sec, s.jwks_min_refresh_sec,
                        fetch=jwks_fetch, clock=clock)
    verifier = JwtVerifier(jwks, s.issuer, s.audience, s.algorithms, s.leeway_sec)
    resolver = PrincipalResolver(PermissionStore(factories.service), s.permission_ttl_sec, clock=clock)
    return Runtime(s, verifier, resolver, factories, RateLimits(s.rate_per_minute),
                   InvestigationSlots(s.investigation_workers, s.investigation_per_user))
