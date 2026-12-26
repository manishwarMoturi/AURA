"""AURA API application factory.

Run (one worker, local):  venv/Scripts/python.exe -m uvicorn backend.api.main:app --workers 1 --port 8000
"""

from __future__ import annotations

import logging
import os
import time
from contextlib import asynccontextmanager

os.environ.setdefault("OTEL_SDK_DISABLED", "true")        # opentelemetry-api is a no-op without an SDK
os.environ.setdefault("LANGSMITH_TRACING", "false")

from fastapi import FastAPI  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402

from backend.api import errors  # noqa: E402
from backend.api.middleware import AuraMiddleware  # noqa: E402
from backend.api.routers import alerts, core, dashboard_ext, governance, investigations, review  # noqa: E402
from backend.api.runtime import Runtime, build_runtime  # noqa: E402
from backend.api.settings import API_VERSION, ApiSettings, load_api_settings  # noqa: E402

DESCRIPTION = """AURA insider-risk decision-support API (academic prototype).

* Authentication: Supabase Auth access token (`Authorization: Bearer …`), ES256 verified against the
  project's JWKS. Roles and dataset scope come from `aura_user_access`, never from token metadata.
* Every assessment is **decision support only**: risk scores and bands prioritise human review; they
  are not probabilities of malicious intent. XGBoost, Isolation Forest (experimental), UEBA deviations,
  semantic similarity and risk scores are reported separately and never combined here.
* ATT&CK `candidate_mapping` = behavioural context, not a finding of technique use. Items and mappings
  with `post_assessment_context=true` / `phase=after` were not available at detection time.
* Errors: RFC 9457 `application/problem+json`.
"""


def create_app(settings: ApiSettings | None = None, runtime: Runtime | None = None) -> FastAPI:
    t0 = time.perf_counter()
    settings = settings or load_api_settings()
    runtime = runtime or build_runtime(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.runtime.load_times["startup_sec"] = round(time.perf_counter() - t0, 3)
        yield
        pool = getattr(app.state.runtime, "_inv_pool", None)
        if pool is not None:
            pool.shutdown(wait=False, cancel_futures=True)
        from backend.api.data.backend import close_shared_pools
        close_shared_pools()

    docs = settings.docs_enabled
    app = FastAPI(title="AURA API", version=API_VERSION, description=DESCRIPTION, lifespan=lifespan,
                  docs_url="/docs" if docs else None, redoc_url=None, openapi_url="/openapi.json" if docs else None,
                  responses={401: {"description": "Unauthenticated (problem+json)"},
                             422: {"description": "Validation failed (problem+json)"},
                             429: {"description": "Rate limited (problem+json)"}})
    app.state.runtime = runtime
    errors.install(app)
    for r in (core.router, dashboard_ext.router, alerts.router, review.router, investigations.router, governance.router):
        app.include_router(r, prefix="/api/v1")
    app.add_middleware(CORSMiddleware, allow_origins=list(settings.cors_origins), allow_credentials=False,
                       allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE"],
                       allow_headers=["Authorization", "Content-Type", "If-Match", "Idempotency-Key", "X-Request-ID"],
                       expose_headers=["ETag", "X-Request-ID", "Retry-After"], max_age=600)
    app.add_middleware(AuraMiddleware, max_body_bytes=settings.max_body_bytes)

    from fastapi.openapi.utils import get_openapi

    def openapi():
        if app.openapi_schema:
            return app.openapi_schema
        schema = get_openapi(title=app.title, version=app.version, description=app.description, routes=app.routes)
        schema.setdefault("components", {}).setdefault("securitySchemes", {})["SupabaseBearer"] = {
            "type": "http", "scheme": "bearer", "bearerFormat": "JWT (Supabase Auth, ES256)"}
        for path, ops in schema.get("paths", {}).items():
            for op in ops.values():
                if not path.startswith("/api/v1/health"):
                    op["security"] = [{"SupabaseBearer": []}]
        app.openapi_schema = schema
        return schema
    app.openapi = openapi
    return app


def _default_app():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    return create_app()


app = _default_app() if os.environ.get("AURA_API_AUTOLOAD", "1") == "1" else None
