"""RFC 9457 problem+json errors. Responses never carry stack traces, SQL, tokens or keys."""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from backend.api.data.backend import BackendError

log = logging.getLogger("aura.api")
PROBLEM = "application/problem+json"
TITLES = {400: "Bad request", 401: "Authentication required", 403: "Forbidden", 404: "Not found",
          405: "Method not allowed", 409: "Conflict", 412: "Precondition failed", 413: "Payload too large",
          415: "Unsupported media type", 422: "Validation failed", 428: "Precondition required",
          429: "Too many requests", 500: "Internal error", 503: "Service unavailable", 504: "Timeout"}
# sqlstate -> (HTTP status, problem code). Database messages are NEVER returned (they can name tables,
# constraints, roles or values); the client gets the code and a generic title, the server logs the sqlstate.
SQLSTATE_MAP = {
    "23505": (409, "conflict"), "23503": (422, "constraint_violation"), "23514": (422, "constraint_violation"),
    "22P02": (422, "constraint_violation"), "22023": (422, "constraint_violation"),
    "42501": (403, "forbidden_by_database"), "PGRST116": (404, "not_found"),
    "PGRST301": (401, "database_rejected_token"), "PGRST302": (401, "database_rejected_token"),
    "network": (503, "database_unavailable"),
    # migration 009 workflow errors
    "AU409": (409, "workflow_conflict"),          # state does not allow it / duplicate / key reused
    "AU412": (412, "precondition_failed"),        # stale ETag, changed decision content or evidence
    "AU428": (428, "if_match_required"),
    "40001": (409, "retry_conflict"), "40P01": (409, "retry_conflict"), "55P03": (409, "retry_conflict"),
    # schema not deployed (function / table / column missing): fail closed, never fall back to a legacy path
    "PGRST202": (503, "schema_not_ready"), "PGRST205": (503, "schema_not_ready"), "42883": (503, "schema_not_ready"),
    "42P01": (503, "schema_not_ready"), "PGRST204": (503, "schema_not_ready"), "42703": (503, "schema_not_ready"),
}
SQLSTATE_HTTP = {k: v[0] for k, v in SQLSTATE_MAP.items()}      # kept for existing imports


class ApiError(Exception):
    def __init__(self, status: int, code: str, detail: str | None = None, headers: dict | None = None,
                 extra: dict | None = None):
        super().__init__(code)
        self.status, self.code, self.detail, self.headers, self.extra = status, code, detail, headers or {}, extra


def problem(request: Request, status: int, code: str, detail: str | None = None, headers: dict | None = None,
            errors: list | None = None, extra: dict | None = None) -> JSONResponse:
    rid = getattr(request.state, "request_id", None)
    body = {"type": f"https://aura.local/problems/{code}", "title": TITLES.get(status, "Error"), "status": status,
            "code": code, "detail": detail or TITLES.get(status, "Error"), "instance": request.url.path,
            "request_id": rid}
    if errors:
        body["errors"] = errors
    if extra:
        body.update(extra)
    h = {"Cache-Control": "no-store", **(headers or {})}
    return JSONResponse(body, status_code=status, media_type=PROBLEM, headers=h)


def install(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api(request: Request, exc: ApiError):
        return problem(request, exc.status, exc.code, exc.detail, exc.headers, extra=exc.extra)

    @app.exception_handler(BackendError)
    async def _db(request: Request, exc: BackendError):
        status, code = SQLSTATE_MAP.get(exc.sqlstate or "", (500, "internal_error"))
        log.warning("db error sqlstate=%s path=%s rid=%s", exc.sqlstate, request.url.path,
                    getattr(request.state, "request_id", None))
        detail = {"schema_not_ready": "Required database objects are not available (migration not deployed).",
                  "precondition_failed": "The resource, its decision content or its evidence changed; read it again.",
                  "workflow_conflict": "The current workflow state does not allow this operation.",
                  "if_match_required": "Send If-Match with the current ETag."}.get(code)
        return problem(request, status, code, detail)

    @app.exception_handler(RequestValidationError)
    async def _val(request: Request, exc: RequestValidationError):
        errs = [{"loc": [str(x) for x in e.get("loc", ())], "msg": e.get("msg", ""), "type": e.get("type", "")}
                for e in exc.errors()][:20]
        return problem(request, 422, "validation_failed", "The request is not valid.", errors=errs)

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException):
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
        return problem(request, exc.status_code, code)

    @app.exception_handler(Exception)
    async def _any(request: Request, exc: Exception):
        log.error("unhandled %s path=%s rid=%s", type(exc).__name__, request.url.path,
                  getattr(request.state, "request_id", None))
        return problem(request, 500, "internal_error")
