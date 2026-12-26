"""Pure-ASGI middleware: request id, body-size limit, security headers, no-store, access log.

Access log lines hold method, route path, status, latency and request id only: never bodies, tokens or
query strings (which may contain filter values)."""

from __future__ import annotations

import json
import logging
import re
import time
import uuid

log = logging.getLogger("aura.api.access")
RID_RX = re.compile(r"^[A-Za-z0-9-]{8,64}$")
SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
    (b"cross-origin-resource-policy", b"same-origin"),
]
DOCS_CSP = (b"default-src 'self'; script-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
            b"style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; img-src 'self' data: https://fastapi.tiangolo.com")
API_CSP = b"default-src 'none'; frame-ancestors 'none'"


def _problem(status: int, code: str, detail: str, rid: str) -> tuple[dict, bytes]:
    body = json.dumps({"type": f"https://aura.local/problems/{code}", "title": detail, "status": status,
                       "code": code, "detail": detail, "request_id": rid}).encode()
    return {"status": status, "body": body}, body


class AuraMiddleware:
    def __init__(self, app, max_body_bytes: int = 65536):
        self.app, self.max_body = app, max_body_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = {k.decode().lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        rid = headers.get("x-request-id", "")
        rid = rid if RID_RX.match(rid) else uuid.uuid4().hex
        scope.setdefault("state", {})["request_id"] = rid
        t0 = time.perf_counter()
        status_holder = {"status": 500}
        path = scope.get("path", "")
        is_docs = path in ("/docs", "/redoc", "/openapi.json") or path.startswith("/docs/")

        async def send_reject(status, code, detail):
            _, body = _problem(status, code, detail, rid)
            await send({"type": "http.response.start", "status": status,
                        "headers": [(b"content-type", b"application/problem+json"), (b"cache-control", b"no-store"),
                                    (b"x-request-id", rid.encode()), *SECURITY_HEADERS]})
            await send({"type": "http.response.body", "body": body})
            status_holder["status"] = status

        cl = headers.get("content-length")
        if cl is not None and (not cl.isdigit() or int(cl) > self.max_body):
            await send_reject(413, "payload_too_large", "Request body too large.")
            return self._log(scope, status_holder, rid, t0)
        if scope.get("method") in ("POST", "PUT", "PATCH") and cl not in (None, "0"):
            ctype = headers.get("content-type", "").split(";")[0].strip().lower()
            if ctype != "application/json":
                await send_reject(415, "unsupported_media_type", "Only application/json is accepted.")
                return self._log(scope, status_holder, rid, t0)

        received = {"n": 0}

        async def limited_receive():
            msg = await receive()
            if msg["type"] == "http.request":
                received["n"] += len(msg.get("body", b""))
                if received["n"] > self.max_body:
                    raise _BodyTooLarge()
            return msg

        async def wrapped_send(msg):
            if msg["type"] == "http.response.start":
                status_holder["status"] = msg["status"]
                hs = [(k, v) for k, v in msg.get("headers", []) if k.lower() not in (b"server",)]
                names = {k.lower() for k, _ in hs}
                hs.append((b"x-request-id", rid.encode()))
                hs += [h for h in SECURITY_HEADERS if h[0] not in names]
                if b"cache-control" not in names:
                    hs.append((b"cache-control", b"no-store"))
                hs.append((b"content-security-policy", DOCS_CSP if is_docs else API_CSP))
                msg = {**msg, "headers": hs}
            await send(msg)

        try:
            await self.app(scope, limited_receive, wrapped_send)
        except _BodyTooLarge:
            await send_reject(413, "payload_too_large", "Request body too large.")
        self._log(scope, status_holder, rid, t0)

    @staticmethod
    def _log(scope, status_holder, rid, t0):
        route = scope.get("route")
        path = getattr(route, "path", None) or scope.get("path", "")
        log.info("%s %s %s %.1fms rid=%s", scope.get("method"), path, status_holder["status"],
                 (time.perf_counter() - t0) * 1000, rid)


class _BodyTooLarge(Exception):
    pass
