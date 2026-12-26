"""Map SDK exceptions to AURA's typed, sanitized provider errors (class + status only)."""

from __future__ import annotations

from backend.services.llm.contracts import (ProviderAuthError, ProviderError, ProviderInvalidRequest,
                                            ProviderRateLimited, ProviderTimeout, ProviderTransient)


def _retry_after(headers) -> float | None:
    try:
        v = headers.get("retry-after") if headers is not None else None
        return float(v) if v is not None else None
    except (TypeError, ValueError):
        return None


def map_status(status: int | None, headers=None, provider: str = "") -> ProviderError:
    if status == 429:
        return ProviderRateLimited(f"{provider} http 429", retry_after=_retry_after(headers))
    if status in (401, 403):
        return ProviderAuthError(f"{provider} http {status}")
    if status is not None and status >= 500:
        return ProviderTransient(f"{provider} http {status}")
    if status in (408, 409):
        return ProviderTransient(f"{provider} http {status}")
    return ProviderInvalidRequest(f"{provider} http {status}")


def map_exception(exc: BaseException, provider: str) -> ProviderError:
    if isinstance(exc, ProviderError):
        return exc
    name = type(exc).__name__.lower()
    status = getattr(exc, "status_code", None) or getattr(exc, "code", None)
    if not isinstance(status, int):
        status = None
    if "timeout" in name:
        return ProviderTimeout(f"{provider} timeout")
    if status is not None:
        resp = getattr(exc, "response", None)
        return map_status(status, getattr(resp, "headers", None), provider)
    if "connect" in name or "network" in name or "remoteprotocol" in name:
        return ProviderTransient(f"{provider} connection error")
    return ProviderTransient(f"{provider} {type(exc).__name__}")
