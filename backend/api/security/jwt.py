"""Supabase access-token verification (fail closed).

* keys from the project's JWKS endpoint, cached with a TTL; an unknown `kid` triggers at most one refresh
  per `min_refresh_sec`; network timeouts are bounded; any failure means the token is rejected;
* explicit algorithm allow-list (the header alg must be allowed AND match the key's own alg);
* signature, issuer, audience, exp, iat and (when present) nbf are verified; sub must be a UUID;
* only `role=authenticated` user sessions are accepted: anon, service_role and anonymous sign-ins are not;
* `user_metadata` / `app_metadata` are never used for authorisation (see principal.py).
"""

from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field

import httpx
import jwt
from jwt import PyJWK

REQUIRED_CLAIMS = ("exp", "iat", "sub", "aud", "iss", "role")


class TokenError(Exception):
    """Authentication failure. `code` is safe to return; details are never sent to the client."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class VerifiedClaims:
    sub: str
    session_id: str | None
    exp: int
    iat: int
    raw: dict = field(repr=False, compare=False)


class JwksProvider:
    def __init__(self, url: str | None, timeout_sec: float = 5.0, ttl_sec: int = 600, min_refresh_sec: int = 60,
                 fetch=None, clock=time.monotonic):
        self.url, self.timeout, self.ttl, self.min_refresh = url, timeout_sec, ttl_sec, min_refresh_sec
        self._fetch = fetch or self._http_fetch
        self.clock = clock
        self._keys: dict[str, dict] = {}
        self._loaded_at = None
        self._last_attempt = None
        self._lock = threading.Lock()
        self.stats = {"fetches": 0, "fetch_errors": 0}

    def _http_fetch(self) -> dict:
        if not self.url:
            raise TokenError("jwks_not_configured")
        r = httpx.get(self.url, timeout=self.timeout, follow_redirects=False)
        r.raise_for_status()
        return r.json()

    def _refresh(self) -> None:
        self._last_attempt = self.clock()
        self.stats["fetches"] += 1
        try:
            data = self._fetch()
            keys = {k["kid"]: k for k in data.get("keys", []) if isinstance(k, dict) and k.get("kid")
                    and k.get("use", "sig") == "sig"}
        except TokenError:
            self.stats["fetch_errors"] += 1
            raise
        except Exception:  # noqa: BLE001 - network / JSON errors: fail closed
            self.stats["fetch_errors"] += 1
            raise TokenError("jwks_unavailable") from None
        self._keys, self._loaded_at = keys, self.clock()

    def get(self, kid: str) -> dict:
        with self._lock:
            now = self.clock()
            fresh = self._loaded_at is not None and now - self._loaded_at <= self.ttl
            may_fetch = self._last_attempt is None or now - self._last_attempt >= self.min_refresh
            if (not fresh or kid not in self._keys) and may_fetch:
                try:
                    self._refresh()
                except TokenError:
                    if not fresh:          # nothing valid cached: fail closed
                        self._keys = {}
                        raise
            elif not fresh:                # expired and a refresh was attempted too recently: fail closed
                raise TokenError("jwks_unavailable")
            key = self._keys.get(kid)
            if key is None:
                raise TokenError("unknown_signing_key")
            return key


class JwtVerifier:
    def __init__(self, jwks: JwksProvider, issuer: str | None, audience: str, algorithms=("ES256",),
                 leeway_sec: int = 30):
        if not issuer:
            raise ValueError("issuer is required")
        bad = {a for a in algorithms if a.upper().startswith(("HS", "NONE"))}
        if bad:
            raise ValueError(f"symmetric/none algorithms are not allowed: {sorted(bad)}")
        self.jwks, self.issuer, self.audience = jwks, issuer, audience
        self.algorithms = tuple(algorithms)
        self.leeway = leeway_sec

    def verify(self, token: str) -> VerifiedClaims:
        if not isinstance(token, str) or token.count(".") != 2 or len(token) > 8192:
            raise TokenError("malformed_token")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise TokenError("malformed_token") from None
        alg, kid = header.get("alg"), header.get("kid")
        if alg not in self.algorithms:
            raise TokenError("algorithm_not_allowed")
        if not isinstance(kid, str) or not kid:
            raise TokenError("missing_key_id")
        jwk = self.jwks.get(kid)
        if jwk.get("alg") and jwk["alg"] != alg:
            raise TokenError("algorithm_key_mismatch")
        try:
            key = PyJWK(jwk, algorithm=alg).key
            claims = jwt.decode(token, key=key, algorithms=[alg], audience=self.audience, issuer=self.issuer,
                                leeway=self.leeway,
                                options={"require": list(REQUIRED_CLAIMS), "verify_signature": True,
                                         "verify_exp": True, "verify_nbf": True, "verify_iat": True,
                                         "verify_aud": True, "verify_iss": True})
        except jwt.ExpiredSignatureError:
            raise TokenError("token_expired") from None
        except jwt.ImmatureSignatureError:
            raise TokenError("token_not_yet_valid") from None
        except jwt.InvalidAudienceError:
            raise TokenError("invalid_audience") from None
        except jwt.InvalidIssuerError:
            raise TokenError("invalid_issuer") from None
        except jwt.MissingRequiredClaimError:
            raise TokenError("missing_claim") from None
        except jwt.InvalidSignatureError:
            raise TokenError("invalid_signature") from None
        except (jwt.PyJWTError, ValueError, TypeError):
            raise TokenError("invalid_token") from None
        if claims.get("role") != "authenticated":
            raise TokenError("not_a_user_session")       # anon / service_role tokens are refused
        if claims.get("is_anonymous") is True:
            raise TokenError("anonymous_session")
        try:
            sub = str(uuid.UUID(str(claims["sub"])))
        except ValueError:
            raise TokenError("invalid_subject") from None
        if sub != str(claims["sub"]).lower():
            raise TokenError("invalid_subject")
        return VerifiedClaims(sub=sub, session_id=claims.get("session_id"), exp=int(claims["exp"]),
                              iat=int(claims["iat"]), raw=claims)
