"""
Supabase client construction, connection verification and error mapping.

* The secret key is read from settings and passed straight to the SDK; it
  is never logged, printed, or included in exception messages.
* Network failures are retried with exponential backoff and then raised as
  DatabaseUnavailable. Authentication failures raise InvalidCredentials.
  Missing schema raises SchemaNotReady (migrations not applied yet).
"""

from __future__ import annotations

import logging
import time
from typing import Any, Callable

import httpx

from backend.core.config import Settings, load_settings

log = logging.getLogger("aura.database")

CORE_TABLES = (
    "employees", "daily_activity_features", "behavioral_baselines", "behavioral_memory",
    "detection_results", "alerts", "analyst_feedback", "audit_logs", "aura_user_access",
)
_PROBE_COLUMN = {"aura_user_access": "user_id"}


class DatabaseError(RuntimeError):
    """Base class for database-layer failures (messages never contain secrets)."""


class MissingCredentials(DatabaseError):
    pass


class InvalidCredentials(DatabaseError):
    pass


class DatabaseUnavailable(DatabaseError):
    pass


class SchemaNotReady(DatabaseError):
    pass


class ConstraintViolation(DatabaseError):
    pass


class PermissionDenied(DatabaseError):
    """The database refused the operation for the calling role (SQLSTATE 42501)."""


def _scrub(text: str, settings: Settings | None) -> str:
    if settings:
        for secret in (settings.supabase_secret_key, settings.supabase_publishable_key, settings.database_url):
            if secret:
                text = text.replace(secret, "<redacted>")
    return text


def classify_exception(exc: Exception, settings: Settings | None = None) -> DatabaseError:
    """Map SDK / transport exceptions onto the AURA error hierarchy."""
    if isinstance(exc, DatabaseError):
        return exc
    msg = _scrub(str(exc), settings)[:400]

    if isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout,
                        httpx.WriteTimeout, httpx.PoolTimeout, httpx.RemoteProtocolError,
                        httpx.NetworkError, ConnectionError, TimeoutError)):
        return DatabaseUnavailable(f"network failure: {type(exc).__name__}: {msg}")

    code = str(getattr(exc, "code", "") or "")
    status = getattr(exc, "status_code", None) or getattr(getattr(exc, "response", None), "status_code", None)
    low = msg.lower()
    if code == "42501":  # checked first: PostgREST may send it with HTTP 401/403
        return PermissionDenied(f"permission denied (42501): {msg}")
    if code in ("PGRST301", "PGRST302", "401", "403") or status in (401, 403) or "invalid api key" in low \
            or "jwt" in low or "unauthorized" in low or "no api key" in low:
        return InvalidCredentials(f"authentication rejected by Supabase ({code or status}).")
    if code in ("PGRST205", "42P01", "PGRST202", "42883"):
        return SchemaNotReady(f"schema object missing ({code}): apply backend/database/migrations first. {msg}")
    if code in ("23505", "23503", "23514", "23502", "22P02"):
        return ConstraintViolation(f"constraint violation ({code}): {msg}")
    if status is not None and int(status) >= 500:
        return DatabaseUnavailable(f"server error {status}: {msg}")
    return DatabaseError(f"{type(exc).__name__}: {msg}")


def with_retry(fn: Callable[[], Any], *, settings: Settings | None = None, attempts: int = 3,
               base_delay: float = 0.5) -> Any:
    """Run fn(); retry only transient (network/5xx) failures."""
    last: DatabaseError | None = None
    for i in range(attempts):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 - mapped below
            err = classify_exception(exc, settings)
            if not isinstance(err, DatabaseUnavailable):
                raise err from None
            last = err
            if i < attempts - 1:
                delay = base_delay * (2 ** i)
                log.warning("transient database failure (attempt %d/%d), retrying in %.1fs: %s",
                            i + 1, attempts, delay, err)
                time.sleep(delay)
    raise last  # type: ignore[misc]


def create_supabase_client(settings: Settings | None = None, timeout_sec: float = 20.0,
                           headers: dict | None = None, use_publishable_key: bool = False):
    """Create a supabase-py client.

    The secret key is server-side only. `headers` can carry `x-aura-actor`
    (the end user the backend is acting for), which the DB audit trigger
    records only when the caller is service_role. `use_publishable_key`
    builds an anon-role client, used only by the live anonymous-access tests."""
    settings = settings or load_settings()
    key = settings.supabase_publishable_key if use_publishable_key else settings.supabase_secret_key
    if not settings.supabase_url or not key:
        raise MissingCredentials("SUPABASE_URL and/or the requested Supabase key are not set in .env")
    from supabase import ClientOptions, create_client

    try:
        options = ClientOptions(postgrest_client_timeout=timeout_sec, auto_refresh_token=False,
                                persist_session=False, headers=dict(headers or {}))
        return create_client(settings.supabase_url, key, options=options)
    except Exception as exc:  # e.g. malformed URL / key format
        raise classify_exception(exc, settings) from None


def verify_connection(client, settings: Settings | None = None) -> dict:
    """Check authentication and which AURA tables are reachable."""
    t0 = time.perf_counter()
    status = {"authenticated": False, "tables": {}, "schema_ready": False, "error": None}
    for table in CORE_TABLES:
        try:
            with_retry(lambda t=table: client.table(t).select(_PROBE_COLUMN.get(t, "id")).limit(1).execute(), settings=settings)
            status["tables"][table] = "ok"
            status["authenticated"] = True
        except SchemaNotReady:
            status["tables"][table] = "missing"
            status["authenticated"] = True  # PostgREST answered with a schema error, so the key was accepted
        except InvalidCredentials as exc:
            status["error"] = str(exc)
            break
        except DatabaseError as exc:
            status["error"] = str(exc)
            break
    status["schema_ready"] = bool(status["tables"]) and all(v == "ok" for v in status["tables"].values()) \
        and len(status["tables"]) == len(CORE_TABLES)
    status["latency_sec"] = round(time.perf_counter() - t0, 3)
    return status
