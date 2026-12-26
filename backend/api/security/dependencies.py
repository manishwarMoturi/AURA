"""FastAPI dependencies: authentication, role and dataset checks, per-request data access.

There is NO service-role fallback for user reads: if the token, the access row or RLS refuses, the request
fails. The service backend is obtained only through `privileged()` by endpoints that need it, after a
fresh permission check, and it always carries the human actor for the DB audit trigger.
"""

from __future__ import annotations

import logging
from contextlib import contextmanager

from fastapi import Depends, Request

from backend.api.errors import ApiError
from backend.api.security.jwt import TokenError
from backend.api.security.principal import NotAuthorised, Principal

log = logging.getLogger("aura.api.security")
DATA_ROLES = ("analyst", "senior_analyst", "admin")


def runtime(request: Request):
    return request.app.state.runtime


def _bearer(request: Request) -> str:
    h = request.headers.get("authorization", "")
    scheme, _, token = h.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise ApiError(401, "missing_token", "A bearer access token is required.",
                       headers={"WWW-Authenticate": 'Bearer realm="aura"'})
    return token.strip()


def _authenticate(request: Request, fresh: bool) -> Principal:
    rt = runtime(request)
    token = _bearer(request)
    try:
        claims = rt.verifier.verify(token)
    except TokenError as e:
        log.info("token rejected code=%s rid=%s", e.code, getattr(request.state, "request_id", None))
        raise ApiError(401, "invalid_token", "The access token is not valid.",
                       headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
                       extra={"reason": e.code}) from None
    try:
        p = rt.resolver.resolve(claims.sub, token, fresh=fresh)
    except NotAuthorised as e:
        raise ApiError(403, "not_authorised", "This account has no AURA access.", extra={"reason": e.code}) from None
    rt.rate.check(p.user_id)
    request.state.principal = p
    return p


def current_principal(request: Request) -> Principal:
    return _authenticate(request, fresh=False)


def fresh_principal(request: Request) -> Principal:
    """For writes and sensitive operations: bypasses the permission cache."""
    return _authenticate(request, fresh=True)


def require_roles(*roles: str, fresh: bool = False):
    dep = fresh_principal if fresh else current_principal

    def checker(p: Principal = Depends(dep)) -> Principal:
        if p.role not in roles:
            raise ApiError(403, "role_not_permitted", "Your role does not permit this operation.")
        return p
    return checker


def data_reader(p: Principal = Depends(require_roles(*DATA_ROLES))) -> Principal:
    if not p.datasets:
        raise ApiError(403, "no_datasets", "No source datasets are assigned to this account.")
    return p


@contextmanager
def user_db(request: Request, p: Principal):
    b = runtime(request).factories.user(p)
    try:
        yield b
    finally:
        rt = runtime(request)
        request.state.round_trips = getattr(request.state, "round_trips", 0) + getattr(b, "round_trips", 0)
        b.close()


@contextmanager
def privileged(request: Request, p: Principal, purpose: str):
    """Service backend for an explicitly privileged operation, attributed to the human actor."""
    b = runtime(request).factories.service(f"{p.actor}:{purpose}"[:120])
    try:
        yield b
    finally:
        request.state.round_trips = getattr(request.state, "round_trips", 0) + getattr(b, "round_trips", 0)
        b.close()


def require_schema_009(request: Request) -> dict:
    """Phase 9b endpoints run only when migration 009 is deployed and matches the reviewed facts
    (see backend/api/schema_check.py). Otherwise 503 schema_not_ready; there is no legacy fallback."""
    res = runtime(request).schema_009()
    if res.get("status") != "ok":
        raise ApiError(503, "schema_not_ready", "The human-centered review schema (migration 009) is not available "
                       "or does not match the reviewed version.", headers={"Retry-After": "60"})
    return res
