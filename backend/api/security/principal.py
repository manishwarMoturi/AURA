"""Verified token -> Principal -> AccessContext.

Authorisation source of truth: `public.aura_user_access` (role, datasets, cross-employee flag). JWT
`user_metadata` / `app_metadata` are never read. Migration 003 grants authenticated users no privileges
on that table, so the lookup is an explicitly privileged, read-only, single-row operation keyed by the
VERIFIED `sub`.

Revocation: reads use a cached row for at most `ttl_sec` (default 30 s): that is the maximum delay before
a removed or downgraded user loses read access. Writes and sensitive operations (status changes,
feedback, evidence resolution, persistence, admin) call `resolve(..., fresh=True)`, which bypasses the
cache, so revocation applies to them immediately. In addition, user-JWT requests are filtered by RLS on
every query, and RLS reads `aura_user_access` live.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from backend.core.access import AccessContext

APP_ROLES = ("analyst", "senior_analyst", "auditor", "admin")


class NotAuthorised(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Principal:
    user_id: str
    role: str
    datasets: frozenset
    can_view_reviewed_incidents: bool
    token: str = field(repr=False, compare=False)
    resolved_at: float = 0.0
    fresh: bool = False

    @property
    def actor(self) -> str:
        return f"api:{self.user_id}"

    def access_context(self) -> AccessContext:
        return AccessContext.user(self.actor, self.role, self.datasets, self.can_view_reviewed_incidents)

    def public(self) -> dict:
        return {"user_id": self.user_id, "role": self.role, "datasets": sorted(self.datasets),
                "can_view_reviewed_incidents": self.can_view_reviewed_incidents}


class PermissionStore:
    """Reads one aura_user_access row with a privileged backend (factory returns a fresh backend)."""

    def __init__(self, service_backend_factory):
        self.factory = service_backend_factory

    def fetch(self, user_id: str) -> dict | None:
        from backend.api.data.backend import Query
        b = self.factory("authz-lookup")
        try:
            rows = b.select(Query("aura_user_access", ("user_id", "app_role", "allowed_source_datasets",
                                                       "can_view_reviewed_incidents"),
                                  [("user_id", "eq", user_id)], limit=1))
        finally:
            b.close()
        return rows[0] if rows else None


class PrincipalResolver:
    def __init__(self, store: PermissionStore, ttl_sec: int = 30, clock=time.monotonic):
        self.store, self.ttl, self.clock = store, ttl_sec, clock
        self._cache: dict[str, tuple[float, dict | None]] = {}
        self._lock = threading.Lock()
        self.stats = {"lookups": 0, "cache_hits": 0}

    def invalidate(self, user_id: str | None = None):
        with self._lock:
            if user_id is None:
                self._cache.clear()
            else:
                self._cache.pop(user_id, None)

    def resolve(self, user_id: str, token: str, fresh: bool = False) -> Principal:
        now = self.clock()
        row = None
        with self._lock:
            hit = self._cache.get(user_id)
            if hit and not fresh and now - hit[0] <= self.ttl:
                row = hit[1]
                self.stats["cache_hits"] += 1
                cached = True
            else:
                cached = False
        if not cached:
            self.stats["lookups"] += 1
            row = self.store.fetch(user_id)
            with self._lock:
                self._cache[user_id] = (now, row)
        if row is None:
            raise NotAuthorised("no_aura_access")
        role = row.get("app_role")
        if role not in APP_ROLES:
            raise NotAuthorised("invalid_role")
        datasets = frozenset(d for d in (row.get("allowed_source_datasets") or []) if isinstance(d, str))
        cross = bool(row.get("can_view_reviewed_incidents")) and role in ("senior_analyst", "admin")
        return Principal(user_id, role, datasets, cross, token, now, fresh or not cached)
