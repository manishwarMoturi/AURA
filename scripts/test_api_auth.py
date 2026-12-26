"""Phase 9: token verification and principal resolution (synthetic ES256 keys; no network)."""

from __future__ import annotations

import time

from api_test_common import (ISS, JWK, KID, U, JwksStub, Recorder, _OTHER, auth, check, make_client, mint,
                             settings)

from backend.api.security.jwt import JwksProvider, JwtVerifier, TokenError

R = Recorder("api_auth")
C, TBL, RT, JW = make_client()
ME = "/api/v1/me"


def status(headers):
    r = C.get(ME, headers=headers)
    return r.status_code, r.json()


@R.test("valid ES256 user token -> 200; role comes from aura_user_access, not user_metadata")
def _():
    code, body = status(auth("analyst_a"))      # token user_metadata claims app_role=admin
    check(code == 200 and body["role"] == "analyst", body)
    check(body["datasets"] == ["cert_r4.2"], body)
    return body


CASES = {
    "expired": ({"exp_in": -120}, "token_expired"),
    "not yet valid (nbf)": ({"nbf_in": 600}, "token_not_yet_valid"),
    "wrong issuer": ({"iss": "https://evil.example/auth/v1"}, "invalid_issuer"),
    "wrong audience": ({"aud": "other"}, "invalid_audience"),
    "anon role token": ({"role": "anon"}, "not_a_user_session"),
    "service_role token": ({"role": "service_role"}, "not_a_user_session"),
    "anonymous sign-in": ({"extra": {"is_anonymous": True}}, "anonymous_session"),
    "missing exp": ({"drop": ("exp",)}, "missing_claim"),
    "missing sub": ({"drop": ("sub",)}, "missing_claim"),
    "unknown kid": ({"kid": "nope"}, "unknown_signing_key"),
    "missing kid": ({"kid": None}, "missing_key_id"),
    "signed by another key": ({"key": _OTHER}, "invalid_signature"),
    "HS256 (symmetric) token": ({"alg": "HS256"}, "algorithm_not_allowed"),
}
for name, (kw, reason) in CASES.items():
    @R.test(f"rejected: {name} -> 401 ({reason})")
    def _(kw=kw, reason=reason):
        code, body = status(auth("analyst_a", **kw))
        check(code == 401 and body.get("reason") == reason and body["code"] == "invalid_token", body)
        return body["reason"]


@R.test("rejected: non-UUID subject, tampered payload, alg=none, malformed and missing tokens")
def _():
    out = {}
    code, b = status({"Authorization": "Bearer " + mint("not-a-uuid")})
    out["sub"] = (code, b.get("reason"))
    tok = mint(U["analyst_a"])
    h, p, s = tok.split(".")
    import base64
    import json
    pl = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    pl["sub"] = U["admin"]
    forged = ".".join([h, base64.urlsafe_b64encode(json.dumps(pl).encode()).decode().rstrip("="), s])
    out["tampered"] = status({"Authorization": f"Bearer {forged}"})[1].get("reason")
    none_tok = base64.urlsafe_b64encode(b'{"alg":"none","kid":"test-kid-1"}').decode().rstrip("=") + "." + p + "."
    out["none"] = status({"Authorization": f"Bearer {none_tok}"})[1].get("reason")
    out["malformed"] = status({"Authorization": "Bearer abc.def"})[1].get("reason")
    out["missing"] = C.get(ME).json()["code"]
    out["basic"] = C.get(ME, headers={"Authorization": "Basic Zm9vOmJhcg=="}).json()["code"]
    check(out == {"sub": (401, "invalid_subject"), "tampered": "invalid_signature", "none": "algorithm_not_allowed",
                  "malformed": "malformed_token", "missing": "missing_token", "basic": "missing_token"}, out)
    return out


@R.test("401 responses carry WWW-Authenticate and never echo the token")
def _():
    tok = mint(U["analyst_a"], exp_in=-100)
    r = C.get(ME, headers={"Authorization": f"Bearer {tok}"})
    check(r.status_code == 401 and "invalid_token" in r.headers.get("www-authenticate", ""), r.headers)
    check(tok not in r.text and tok.split(".")[1] not in r.text, "token echoed")


@R.test("verified user without an aura_user_access row -> 403 no_aura_access")
def _():
    code, body = status(auth("outsider"))
    check(code == 403 and body["reason"] == "no_aura_access", body)


@R.test("JWKS: unknown kid triggers at most one refresh per min_refresh window (bounded)")
def _():
    t = [0.0]
    stub = JwksStub()
    p = JwksProvider("x", ttl_sec=600, min_refresh_sec=60, fetch=stub, clock=lambda: t[0])
    v = JwtVerifier(p, ISS, "authenticated")
    v.verify(mint(U["analyst_a"]))
    for _ in range(20):
        try:
            v.verify(mint(U["analyst_a"], kid="rotated"))
        except TokenError:
            pass
    calls_burst = stub.calls
    t[0] = 61
    stub.keys = [JWK, {**JWK, "kid": "rotated"}]
    v.verify(mint(U["analyst_a"], kid="rotated"))      # after the window, the new key is picked up
    check(calls_burst == 1 and stub.calls == 2, (calls_burst, stub.calls))   # initial load only; refresh after window
    return {"fetches_during_burst": calls_burst, "after_rotation": stub.calls}


@R.test("JWKS unavailable: fail closed (no keys cached -> 401); cached keys valid only within TTL")
def _():
    t = [0.0]
    stub = JwksStub()
    stub.fail = True
    p = JwksProvider("x", ttl_sec=600, min_refresh_sec=60, fetch=stub, clock=lambda: t[0])
    v = JwtVerifier(p, ISS, "authenticated")
    try:
        v.verify(mint(U["analyst_a"]))
        check(False, "accepted without keys")
    except TokenError as e:
        check(e.code == "jwks_unavailable", e.code)
    stub.fail = False
    t[0] = 61
    v.verify(mint(U["analyst_a"]))                   # recovered
    stub.fail = True
    t[0] = 61 + 601                                  # TTL expired and refresh fails -> reject
    try:
        v.verify(mint(U["analyst_a"]))
        check(False, "stale keys accepted")
    except TokenError as e:
        check(e.code == "jwks_unavailable", e.code)


@R.test("verifier refuses to be configured with HS*/none algorithms or without an issuer")
def _():
    for kw in ({"algorithms": ("HS256",)}, {"algorithms": ("none",)}):
        try:
            JwtVerifier(JwksProvider("x"), ISS, "authenticated", **kw)
            check(False, kw)
        except ValueError:
            pass
    try:
        JwtVerifier(JwksProvider("x"), None, "authenticated")
        check(False, "no issuer")
    except ValueError:
        pass


@R.test("permission revocation: reads see removal within TTL; writes (fresh check) immediately")
def _():
    t = [0.0]
    c, tbl, rt, _ = make_client(clock=lambda: t[0])
    h = auth("analyst_a")
    check(c.get(ME, headers=h).status_code == 200)
    tbl["aura_user_access"] = [r for r in tbl["aura_user_access"] if r["user_id"] != U["analyst_a"]]
    read_cached = c.get(ME, headers=h).status_code              # within TTL -> still cached
    # a write-class route with a fresh permission check (the legacy feedback route is retired in Phase 9b)
    w = c.post("/api/v1/investigations/persist", headers=h,
               json={"employee_code": "SYN0001", "activity_date": "2010-06-01"})
    t[0] = 31
    read_after = c.get(ME, headers=h).status_code
    check(read_cached == 200 and w.status_code == 403 and read_after == 403, (read_cached, w.status_code, read_after))
    return {"read_within_ttl": read_cached, "write_immediately": w.status_code, "read_after_ttl": read_after,
            "max_read_revocation_delay_sec": 30}


@R.test("rate limit per principal: 429 with Retry-After")
def _():
    c, _, _, _ = make_client(s=settings(rate_per_minute=5))
    h = auth("analyst_a")
    codes = [c.get(ME, headers=h).status_code for _ in range(8)]
    r = c.get(ME, headers=h)
    check(codes[:5] == [200] * 5 and 429 in codes and r.headers.get("retry-after"), codes)
    other = c.get(ME, headers=auth("senior_a")).status_code
    check(other == 200, "other principal throttled")
    return codes


R.save()
