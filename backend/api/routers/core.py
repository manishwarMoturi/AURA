"""Health, current user, dashboard, employees, risk, detections, agents."""

from __future__ import annotations

import time
from collections import defaultdict
from datetime import date, timedelta
from uuid import UUID

from fastapi import APIRouter, Depends, Query as Q, Request

from backend.api.data.gateway import ASSESSMENT_STATUSES, BANDS, FEATURES, Gateway
from backend.api.errors import ApiError
from backend.api.pagination import make_page, paged, parse_sort
from backend.api.schemas import models as M
from backend.api.security.dependencies import data_reader, current_principal, runtime, user_db
from backend.api.settings import API_VERSION

router = APIRouter()
IMPERFECT_HTTP = ("http_after_hours", "http_job_sites", "http_cloud_storage")
PERMISSIONS = {
    "analyst": ["read_data", "review_alerts", "submit_feedback", "run_investigations", "persist_investigations"],
    "senior_analyst": ["read_data", "review_alerts", "reopen_alerts", "submit_feedback", "run_investigations",
                       "persist_investigations", "resolve_evidence"],
    "auditor": ["read_audit_logs"],
    "admin": ["read_data", "review_alerts", "reopen_alerts", "submit_feedback", "run_investigations",
              "persist_investigations", "resolve_evidence", "read_audit_logs", "manage_user_access"],
}
# G6 (Phase 10A+): permissions that mirror EXISTING backend rules, for UI gating only. They grant nothing:
#   confirm_decisions     POST /decisions/{id}/reviews            senior_writer (senior_analyst, admin)
#   resolve_disagreements POST /disagreements/{id}/resolution     senior_writer (senior_analyst, admin)
#   approve_actions       POST /actions/{id}/decision approve/reject  role in SENIOR (senior_analyst, admin)
#   review_candidates     POST /candidates/{v}/reviews            admin_writer (admin)
#   read_candidates       GET /candidates, /candidates/{v}, /candidates/{v}/evaluation (all four roles; 009 RLS)
for _r in ("senior_analyst", "admin"):
    PERMISSIONS[_r] += ["confirm_decisions", "resolve_disagreements", "approve_actions"]
PERMISSIONS["admin"] += ["review_candidates"]
for _r in PERMISSIONS:
    PERMISSIONS[_r] += ["read_candidates"]


def _uuid(v: str, what="resource") -> str:
    try:
        return str(UUID(str(v)))
    except ValueError:
        raise ApiError(404, "not_found", f"{what} not found") from None


# ---------------------------------------------------------------- health ------------------------------
@router.get("/health/live", response_model=M.Health, tags=["health"], summary="Liveness (no auth)")
def live():
    return {"status": "ok", "version": API_VERSION, "checks": {}}


@router.get("/health/ready", response_model=M.Health, tags=["health"], summary="Readiness (no auth, no details)")
def ready(request: Request):
    rt = runtime(request)
    checks = {"jwt_verifier": "ok" if rt.verifier else "missing",
              "external_llm": "disabled",
              "schema_009": rt.schema_009().get("status", "unknown")}      # ok | missing | incompatible | drift | unknown
    return {"status": "ok" if all(v in ("ok", "disabled") for v in checks.values()) else "degraded",
            "version": API_VERSION, "checks": checks}


# ---------------------------------------------------------------- me ----------------------------------
@router.get("/me", response_model=M.Me, tags=["me"], responses={401: {"model": M.Problem}, 403: {"model": M.Problem}})
def me(request: Request, p=Depends(current_principal)):
    return {**p.public(), "permissions": PERMISSIONS[p.role],
            "permission_cache_ttl_sec": runtime(request).settings.permission_ttl_sec}


# ---------------------------------------------------------------- dashboard ---------------------------
DEFINITIONS = {
    "employees": "employees in the caller's datasets",
    "assessed_employee_days": "risk assessments for the current scoring version",
    "unassessed_employee_days": "employee-days with extracted features minus assessed employee-days "
                                "(history warm-up days and days not yet scored); never shown as low",
    "risk_bands.no_band": "assessments without a band (not_assessed, or incomplete without a band)",
    "ml_flags": "detections whose XGBoost score met the stored threshold (classification=suspicious)",
    "alerts_unique": "alert rows (one per detection); alerts_by_source separates ML-threshold alerts from "
                     "adaptive-risk review alerts",
    "latest_risk": "per employee, the assessment with the greatest activity_date for the current scoring version",
}


@router.get("/dashboard/summary", response_model=M.DashboardSummary, tags=["dashboard"],
            responses={401: {"model": M.Problem}, 403: {"model": M.Problem}})
def dashboard_summary(request: Request, date_from: date | None = None, date_to: date | None = None,
                      p=Depends(data_reader)):
    rt = runtime(request)
    sv = rt.settings.current_scoring_version
    key = ("summary", tuple(sorted(p.datasets)), date_from, date_to)
    hit = rt.dashboard_cache.get(key)
    if hit and time.monotonic() - hit[0] <= rt.settings.dashboard_cache_ttl_sec:
        return {**hit[1], "cached": True}
    with user_db(request, p) as b:
        g = Gateway(b, p.datasets)
        ids = g.scoped_employee_ids()
        versions = g.versions(sv)
    if ids:
        with user_db(request, p) as b:
            res = Gateway(b, p.datasets).dashboard_counts(ids, sv, lambda: rt.factories.user(p), date_from, date_to)
        c = res["counts"]
    else:
        c = defaultdict(int)
    out = {
        "scope": {"datasets": sorted(p.datasets), "date_from": date_from, "date_to": date_to,
                  "scoring_version": sv},
        "employees": len(ids), "employee_days_with_features": c["feature_days"],
        "assessed_employee_days": c["assessed"],
        "unassessed_employee_days": max(0, c["feature_days"] - c["assessed"]),
        "assessment_status": {s: c[f"status_{s}"] for s in ASSESSMENT_STATUSES},
        "risk_bands": {**{b_: c[f"band_{b_}"] for b_ in BANDS}, "no_band": c["band_none"]},
        "detections": c["detections"], "ml_flags": c["ml_flags"], "alerts_unique": c["alerts"],
        "alerts_by_source": {s: c[f"alert_source_{s}"] for s in ("xgboost_threshold", "risk_engine")},
        "alerts_by_status": {s: c[f"alert_status_{s}"] for s in
                             ("open", "under_review", "closed_benign", "closed_policy_violation", "escalated",
                              "dismissed")},
        "versions": versions, "definitions": DEFINITIONS, "cached": False}
    rt.dashboard_cache[key] = (time.monotonic(), out)
    return out


@router.get("/dashboard/trends", response_model=M.Trends, tags=["dashboard"])
def dashboard_trends(request: Request, date_from: date, date_to: date, p=Depends(data_reader)):
    rt = runtime(request)
    if date_to < date_from or (date_to - date_from).days + 1 > rt.settings.trends_max_days:
        raise ApiError(422, "invalid_date_range", f"date range must be 1..{rt.settings.trends_max_days} days")
    with user_db(request, p) as b:
        g = Gateway(b, p.datasets)
        ids = g.scoped_employee_ids()
        rows = g.trend_rows(ids, rt.settings.current_scoring_version, date_from, date_to) if ids else []
    pts = {}
    for r in rows:
        t = pts.setdefault(r["activity_date"], defaultdict(int))
        t[r["risk_band"] or "no_band"] += 1
        if r["assessment_status"] in ("incomplete", "not_assessed"):
            t[r["assessment_status"]] += 1
    return {"date_from": date_from, "date_to": date_to,
            "points": [{"activity_date": d, **v} for d, v in sorted(pts.items())]}


# ---------------------------------------------------------------- employees ---------------------------
EMP_SORTS = {"source_user_id": "source_user_id", "department": "department", "created_at": "created_at"}


def _latest(r):
    return None if r is None else {"risk_assessment_id": r["id"], **{k: r[k] for k in (
        "activity_date", "daily_score", "accumulated_score", "risk_band", "assessment_status")}}


@router.get("/employees", response_model=M.EmployeePage, tags=["employees"])
def list_employees(request: Request, limit: int | None = Q(None), cursor: str | None = None,
                   sort: str | None = None, department: str | None = Q(None, max_length=100),
                   role: str | None = Q(None, max_length=100), source_dataset: str | None = Q(None, max_length=40),
                   p=Depends(data_reader)):
    col, desc = parse_sort(sort, EMP_SORTS, "source_user_id")
    page = make_page(col, desc, limit, cursor)
    with user_db(request, p) as b:
        g = Gateway(b, p.datasets)
        rows = g.list_employees(page, department, role, source_dataset)
        res = paged(rows, page)
        lr = g.latest_risk([r["id"] for r in res["items"]], runtime(request).settings.current_scoring_version)
    res["items"] = [{**r, "latest_risk": _latest(lr.get(r["id"]))} for r in res["items"]]
    return res


@router.get("/employees/{employee_id}", response_model=M.Employee, tags=["employees"],
            responses={404: {"model": M.Problem}})
def get_employee(request: Request, employee_id: str, p=Depends(data_reader)):
    eid = _uuid(employee_id, "employee")
    with user_db(request, p) as b:
        g = Gateway(b, p.datasets)
        e = g.employee(eid)
        if e is None:
            raise ApiError(404, "not_found", "employee not found")
        lr = g.latest_risk([eid], runtime(request).settings.current_scoring_version)
    return {**e, "latest_risk": _latest(lr.get(eid))}


@router.get("/employees/{employee_id}/activity", response_model=list[M.DailyActivity], tags=["employees"])
def employee_activity(request: Request, employee_id: str, date_from: date, date_to: date, p=Depends(data_reader)):
    eid = _uuid(employee_id, "employee")
    if date_to < date_from or (date_to - date_from).days > 92:
        raise ApiError(422, "invalid_date_range", "date range must be 1..93 days")
    with user_db(request, p) as b:
        g = Gateway(b, p.datasets)
        if g.employee(eid) is None:
            raise ApiError(404, "not_found", "employee not found")
        rows = g.activity(eid, date_from, date_to, 100)
    warn = [f"{f}: imperfect mapping to the training definition (exact-match 73.1% / 60.8% / 85.4%)"
            for f in IMPERFECT_HTTP]
    return [{**{k: r[k] for k in ("id", "activity_date", "feature_extraction_version", "activity_present",
                                  "completeness_status", "data_completeness", "email_evidence", "file_evidence")},
             "features": {f: r.get(f) for f in FEATURES}, "compatibility_warnings": warn} for r in rows]


@router.get("/employees/{employee_id}/baselines", response_model=list[M.Baseline], tags=["employees"])
def employee_baselines(request: Request, employee_id: str, baseline_date: date, p=Depends(data_reader)):
    eid = _uuid(employee_id, "employee")
    with user_db(request, p) as b:
        g = Gateway(b, p.datasets)
        if g.employee(eid) is None:
            raise ApiError(404, "not_found", "employee not found")
        return g.baselines(eid, baseline_date)


RISK_SORTS = {"activity_date": "activity_date"}


@router.get("/employees/{employee_id}/risk-history", response_model=M.RiskPage, tags=["risk"])
def risk_history(request: Request, employee_id: str, limit: int | None = None, cursor: str | None = None,
                 sort: str | None = None, date_from: date | None = None, date_to: date | None = None,
                 p=Depends(data_reader)):
    eid = _uuid(employee_id, "employee")
    col, desc = parse_sort(sort, RISK_SORTS, "-activity_date")
    page = make_page(col, desc, limit, cursor)
    with user_db(request, p) as b:
        g = Gateway(b, p.datasets)
        if g.employee(eid) is None:
            raise ApiError(404, "not_found", "employee not found")
        return paged(g.risk_history(eid, page, runtime(request).settings.current_scoring_version, date_from,
                                    date_to), page)


@router.get("/risk-assessments/{assessment_id}", response_model=M.RiskDetail, tags=["risk"],
            responses={404: {"model": M.Problem}})
def risk_detail(request: Request, assessment_id: str, p=Depends(data_reader)):
    aid = _uuid(assessment_id, "risk assessment")
    with user_db(request, p) as b:
        g = Gateway(b, p.datasets)
        r = g.assessment(aid)
        if r is None:
            raise ApiError(404, "not_found", "risk assessment not found")
        v = g.versions(r["scoring_version"])
    return {**r, "band_basis": (v.get("scoring") or {}).get("band_basis")}


@router.get("/detections/{detection_id}", response_model=M.Detection, tags=["risk"],
            responses={404: {"model": M.Problem}})
def detection(request: Request, detection_id: str, p=Depends(data_reader)):
    did = _uuid(detection_id, "detection")
    with user_db(request, p) as b:
        r = Gateway(b, p.datasets).detection(did)
    if r is None:
        raise ApiError(404, "not_found", "detection not found")
    return r


@router.get("/risk-assessments/{assessment_id}/agents", response_model=M.AgentBundle, tags=["agents"])
def agents(request: Request, assessment_id: str, p=Depends(data_reader)):
    aid = _uuid(assessment_id, "risk assessment")
    with user_db(request, p) as b:
        g = Gateway(b, p.datasets)
        if g.assessment(aid) is None:
            raise ApiError(404, "not_found", "risk assessment not found")
        rows = g.agents(aid)
    return {"risk_assessment_id": aid, "agents": [r for r in rows if r["result_kind"] != "consensus"],
            "consensus": next((r for r in rows if r["result_kind"] == "consensus"), None)}
