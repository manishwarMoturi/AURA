"""Phase 10A+ read endpoints for the dashboard (G1-G5).

All are GET, dataset-scoped, executed with the caller's user JWT (RLS) through `user_db`; there is no
service-role fallback. Results that depend only on the dataset scope and filters are cached per
(verified user id, role, authorised datasets, permission set, scoring version, filters) for
`dashboard_cache_ttl_sec`: an entry is never shared between users, and a role or dataset change (picked up when the
principal is re-resolved, at most `permission_ttl_sec` later) produces a different key, so a stale entry can never
answer a request made under different authorisation. The review-queue summary is never cached.

This router is registered BEFORE the Phase 9b review router so the static `/review-queues/summary` path is
matched before `/review-queues/{queue}`; the summary also works when migration 009 is not ready (its queues
then report `unavailable`, not 0).
"""

from __future__ import annotations

import time
from datetime import date
from uuid import UUID

from fastapi import APIRouter, Depends, Request

from backend.api.data.dashboard_gateway import (DOMAINS, DashboardGateway, framework_counts, run_counts,
                                                trend_points)
from backend.api.data.gateway import BANDS
from backend.api.errors import ApiError
from backend.api.pagination import make_page, paged, parse_sort
from backend.api.schemas import models as M
from backend.api.security.dependencies import data_reader, runtime, user_db

router = APIRouter()
CACHE_MAX = 256
WEEK_MAX_DAYS = 728
P = {401: {"model": M.Problem}, 403: {"model": M.Problem}, 422: {"model": M.Problem}}

FINDING_DEFINITIONS = {
    "agent_result": "One stored agent output for one employee-day and one behavioural domain (agent_results row) "
                    "linked to a risk assessment of the current scoring version. Duplicate versions of the same "
                    "(assessment, agent) are reduced to the newest.",
    "finding": "status = ok AND signal_strength > 0. One bubble per finding; bubble area is proportional to "
               "signal_strength; colour encodes the domain, never severity.",
    "no_finding": "status = ok AND signal_strength = 0: assessed with nothing notable.",
    "invalid_evidence": "status = ok AND signal_strength null on a domain agent: no assessable signal. Never treated "
                        "as 0, a finding or a no-finding.",
    "consensus_totals": "Consensus rows carry no strength (005 constraint); status ok counts as 'assessed'.",
    "insufficient_history": "The agent could not compare with enough prior history (cold start).",
    "not_available": "The evidence stream was unavailable. This is NOT a zero finding.",
    "failed": "The agent failed for this day.",
    "scope_totals": "The four domains within the caller's datasets (optionally one `dataset`) and the date range, "
                    "before the domain / employee / band / min_strength filters.",
    "matching_totals": "After the domain / employee / band filters (status categories, all strengths).",
    "matching_findings": "Findings that also satisfy min_strength: the complete bubble population.",
    "displayed": "Findings in this page (<= limit). Use next_cursor or the table view for the rest.",
    "order": "signal_strength descending, then id descending (stable).",
}
TREND_DEFINITIONS = {
    "risk_assessments": "Stored risk assessments (current scoring version) whose activity_date falls in the period.",
    "assessed_employee_days": "Risk assessments with assessment_status complete or incomplete.",
    "findings": "Agent findings (status ok, signal_strength > 0 and >= min_strength) per domain.",
    "employee_days_with_findings": "Assessments with at least one finding in the selected domains.",
    "periods_without_data": "Periods with no stored assessment. Render as gaps, never as zero.",
    "week": "ISO week starting Monday; period_end = period_start + 6 days.",
}
FRAMEWORK_DEFINITIONS = {
    "attack_unit": "One (employee, activity_date, technique) across that employee-day's stored investigations. "
                   "If a detection-time investigation holds the technique, the unit counts once under "
                   "detection_time_units with its strongest status there; otherwise once under "
                   "retrospective_only_units (it relies on post-assessment evidence). No unit is counted twice.",
    "candidate_mapping": "Observed behaviour matches the documented rule; required unobserved conditions remain. "
                         "A candidate is NOT a confirmed attack or a finding that the technique was used.",
    "context_only": "Related context only; insufficient for a candidate mapping.",
    "no_mapping": "A rule was evaluated and did not apply (stored to show the evaluation took place).",
    "nist_unit": "One (employee, activity_date, recommendation_id), same detection-time precedence.",
    "stored_rows": "Raw stored rows (both investigation views), shown for traceability only.",
}
FRAMEWORK_LIMITATIONS = [
    "Counts cover only investigations that were explicitly persisted; investigations are generated on demand and "
    "most employee-days have none.",
    "ATT&CK mappings are behavioural context grounded in observed events, not detections of technique use.",
    "Retrospective-only units depend on evidence after the assessment and were not available at detection time.",
    "NIST recommendations are advisory organisational controls; AURA executes nothing.",
    "CERT r4.2 is synthetic and shares provenance with the training data; counts are not performance claims.",
]


def principal_key(p) -> tuple:
    """Authorisation context of a cache entry. Permissions are derived from the role (core.PERMISSIONS)."""
    from backend.api.routers.core import PERMISSIONS
    return (str(p.user_id), p.role, tuple(sorted(p.datasets)), tuple(sorted(PERMISSIONS.get(p.role, ()))),
            bool(p.can_view_reviewed_incidents))


def _scope(p, dataset: str | None) -> frozenset:
    """Datasets the request covers: the caller's grants, optionally narrowed to one (outside scope -> empty)."""
    return frozenset(p.datasets) if dataset is None else frozenset(p.datasets) & {dataset}


def _cache(rt, key, build):
    hit = rt.dashboard_cache.get(key)
    if hit and time.monotonic() - hit[0] <= rt.settings.dashboard_cache_ttl_sec:
        return hit[1], True
    val = build()
    if len(rt.dashboard_cache) >= CACHE_MAX:
        rt.dashboard_cache.clear()
    rt.dashboard_cache[key] = (time.monotonic(), val)
    return val, False


def _dates(date_from, date_to):
    if date_from and date_to and date_to < date_from:
        raise ApiError(422, "invalid_date_range", "date_to must be on or after date_from")


def _csv(value: str | None, allowed: tuple, name: str) -> tuple | None:
    if value is None or value == "":
        return None
    items = tuple(dict.fromkeys(v.strip() for v in value.split(",") if v.strip()))
    bad = [v for v in items if v not in allowed]
    if bad or not items or len(items) > len(allowed):
        raise ApiError(422, "invalid_filter", f"{name} must be a comma-separated subset of: {', '.join(allowed)}")
    return items


def _uuid_filter(v: str | None, name: str) -> str | None:
    if v is None:
        return None
    try:
        return str(UUID(v))
    except ValueError:
        raise ApiError(422, "invalid_filter", f"{name} must be a UUID") from None


def _strength(v: float | None) -> float:
    if v is None:
        return 0.0
    if not 0.0 <= v <= 1.0:
        raise ApiError(422, "invalid_filter", "min_strength must be between 0 and 1")
    return float(v)


def _agent_base(request, p, date_from, date_to, dataset=None):
    rt = runtime(request)
    sv = rt.settings.current_scoring_version
    ds = _scope(p, dataset)

    def build():
        if not ds:
            return {"rows": [], "assessments": {}, "duplicates_removed": 0, "excluded_other_version": 0, "codes": {},
                    "round_trips": 0}
        with user_db(request, p) as b:
            g = DashboardGateway(b, ds)
            codes = g.employee_codes()
            base = g.agent_base(sorted(codes), sv, date_from, date_to)
            base["codes"] = codes
            base["round_trips"] = getattr(b, "round_trips", None)
            return base
    return _cache(rt, ("agent_base", principal_key(p), tuple(sorted(ds)), sv, date_from, date_to), build) + (sv,)


def _filter_rows(base, domains, employee_id, bands):
    am = base["assessments"]
    out = []
    for r in base["rows"]:
        if r.get("result_kind") == "consensus" or r["agent_name"] not in domains:
            continue
        if employee_id and r["employee_id"] != employee_id:
            continue
        if bands is not None:
            band = am[r["risk_assessment_id"]].get("risk_band") or "none"
            if band not in bands:
                continue
        out.append(r)
    return out


# ---------------------------------------------------------------- G1 ----------------------------------
@router.get("/dashboard/agent-findings", response_model=M.AgentFindings, tags=["dashboard"], responses=P,
            summary="G1: agent findings for the behavioural bubble view (one item per stored finding)")
def agent_findings(request: Request, date_from: date | None = None, date_to: date | None = None,
                   domains: str | None = None, employee_id: str | None = None, bands: str | None = None,
                   min_strength: float | None = None, limit: int | None = None, cursor: str | None = None,
                   dataset: str | None = None, p=Depends(data_reader)):
    _dates(date_from, date_to)
    dom = _csv(domains, DOMAINS, "domains") or DOMAINS
    bnd = _csv(bands, BANDS + ("none",), "bands")
    emp = _uuid_filter(employee_id, "employee_id")
    ms = _strength(min_strength)
    page = make_page("signal_strength", True, limit, cursor)
    (base, cached, sv) = _agent_base(request, p, date_from, date_to, dataset)
    am, codes = base["assessments"], base["codes"]
    scope_totals = DashboardGateway.totals(base["rows"], am)
    consensus_totals = DashboardGateway.consensus_totals(base["rows"])
    rows = _filter_rows(base, dom, emp, bnd)
    matching_totals = DashboardGateway.totals(rows, am, dom)
    findings = [r for r in rows if r.get("status") == "ok" and r.get("signal_strength") is not None
                and float(r["signal_strength"]) > 0 and float(r["signal_strength"]) >= ms]
    findings.sort(key=lambda r: (float(r["signal_strength"]), str(r["id"])), reverse=True)
    if page.after:
        av, aid = float(page.after[0]), str(page.after[1])
        findings_page = [r for r in findings if (float(r["signal_strength"]), str(r["id"])) < (av, aid)]
    else:
        findings_page = findings
    items = []
    for r in findings_page[:page.limit + 1]:
        a = am[r["risk_assessment_id"]]
        items.append({"id": r["id"], "risk_assessment_id": r["risk_assessment_id"], "employee_id": r["employee_id"],
                      "employee_code": codes.get(r["employee_id"]), "activity_date": r["activity_date"],
                      "domain": r["agent_name"], "signal_strength": float(r["signal_strength"]),
                      "agent_version": r["agent_version"], "risk_band": a.get("risk_band"),
                      "assessment_status": a.get("assessment_status")})
    out = paged(items, page)
    return {"scope": {"datasets": sorted(_scope(p, dataset)), "date_from": date_from, "date_to": date_to,
                      "scoring_version": sv,
                      "filters": {"domains": list(dom), "employee_id": emp, "bands": list(bnd) if bnd else None,
                                  "min_strength": ms, "dataset": dataset}},
            "definitions": FINDING_DEFINITIONS, "scope_totals": scope_totals, "consensus_totals": consensus_totals,
            "matching_totals": matching_totals,
            "matching_findings": len(findings), "displayed": len(out["items"]), **out,
            "dedup": {"duplicates_removed": base["duplicates_removed"],
                      "excluded_other_scoring_version": base["excluded_other_version"]},
            "versions": {"scoring_version": sv,
                         "agent_versions": sorted({r["agent_version"] for r in base["rows"] if r.get("agent_version")})},
            "cached": cached}


# ---------------------------------------------------------------- G2 ----------------------------------
@router.get("/dashboard/agent-trends", response_model=M.AgentTrends, tags=["dashboard"], responses=P,
            summary="G2: agent findings per day/week with assessed employee-days (filters as G1)")
def agent_trends(request: Request, bucket: str = "week", date_from: date | None = None, date_to: date | None = None,
                 domains: str | None = None, employee_id: str | None = None, bands: str | None = None,
                 min_strength: float | None = None, dataset: str | None = None, p=Depends(data_reader)):
    if bucket not in ("day", "week"):
        raise ApiError(422, "invalid_filter", "bucket must be day or week")
    _dates(date_from, date_to)
    dom = _csv(domains, DOMAINS, "domains") or DOMAINS
    bnd = _csv(bands, BANDS + ("none",), "bands")
    emp = _uuid_filter(employee_id, "employee_id")
    ms = _strength(min_strength)
    rt = runtime(request)
    if date_from and date_to:
        span = (date_to - date_from).days + 1
        cap = rt.settings.trends_max_days if bucket == "day" else WEEK_MAX_DAYS
        if span > cap:
            raise ApiError(422, "window_too_large", f"{bucket} bucket supports at most {cap} days; narrow the range "
                           "or use bucket=week")
    (base, cached, sv) = _agent_base(request, p, date_from, date_to, dataset)
    am = base["assessments"]
    if emp or bnd is not None:
        am = {k: a for k, a in am.items() if (not emp or a["employee_id"] == emp)
              and (bnd is None or (a.get("risk_band") or "none") in bnd)}
    if am and not (date_from and date_to):
        ds = sorted(str(a["activity_date"])[:10] for a in am.values())
        span = (date.fromisoformat(ds[-1]) - date.fromisoformat(ds[0])).days + 1
        cap = rt.settings.trends_max_days if bucket == "day" else WEEK_MAX_DAYS
        if span > cap:
            raise ApiError(422, "window_too_large", f"The data spans {span} days; {bucket} bucket supports at most "
                           f"{cap}. Pass date_from/date_to or use bucket=week.")
    rows = _filter_rows(base, dom, emp, bnd)
    res = trend_points(rows, am, bucket, ms, dom)
    return {"scope": {"datasets": sorted(_scope(p, dataset)), "date_from": date_from, "date_to": date_to,
                      "scoring_version": sv,
                      "filters": {"domains": list(dom), "employee_id": emp, "bands": list(bnd) if bnd else None,
                                  "min_strength": ms, "dataset": dataset}},
            "bucket": bucket, "definitions": TREND_DEFINITIONS, **res, "cached": cached}


# ---------------------------------------------------------------- G3 ----------------------------------
INV_SORTS = {"created_at": "created_at", "activity_date": "activity_date"}


@router.get("/investigations", response_model=M.InvestigationPage, tags=["investigations"], responses=P,
            summary="G3: stored investigations (metadata and counts only; no items or raw evidence)")
def list_investigations(request: Request, limit: int | None = None, cursor: str | None = None,
                        sort: str | None = None, employee_id: str | None = None, dataset: str | None = None,
                        mode: str | None = None, date_from: date | None = None, date_to: date | None = None,
                        p=Depends(data_reader)):
    if mode is not None and mode not in ("detection_time", "retrospective"):
        raise ApiError(422, "invalid_filter", "mode must be detection_time or retrospective")
    _dates(date_from, date_to)
    emp = _uuid_filter(employee_id, "employee_id")
    col, desc = parse_sort(sort, INV_SORTS, "-created_at")
    page = make_page(col, desc, limit, cursor)
    with user_db(request, p) as b:
        g = DashboardGateway(b, p.datasets)
        codes = g.employee_codes()
        ids = sorted(codes)
        if emp and emp not in codes:
            rows = []
        else:
            rows = g.list_timelines(page, ids, dataset, mode, emp, date_from, date_to)
        tids = [r["id"] for r in rows[:page.limit]]
        maps = g.mappings_for(tids)
        recs = g.recs_for(tids)
    mc, rc, rf = {}, {}, {}
    for m in maps:
        d = mc.setdefault(m["timeline_id"], {"candidate_mapping": 0, "context_only": 0, "no_mapping": 0})
        d[m["status"]] = d.get(m["status"], 0) + 1
    for r in recs:
        rc[r["timeline_id"]] = rc.get(r["timeline_id"], 0) + 1
        f = rf.setdefault(r["timeline_id"], {})
        f[r["framework"]] = f.get(r["framework"], 0) + 1
    items = []
    for r in rows:
        stats = r.get("stats") or {}
        after = (stats.get("events_by_phase") or {}).get("after", 0) or 0
        items.append({**{k: r.get(k) for k in ("id", "employee_id", "source_dataset", "activity_date", "mode",
                                               "window_start", "window_end", "cutoff", "risk_assessment_id",
                                               "alert_id", "created_at")},
                      "employee_code": codes.get(r["employee_id"]), "n_items": r.get("n_items") or 0,
                      "includes_post_assessment_evidence": bool(after > 0),
                      "pattern_count": len(r.get("patterns") or []),
                      "attack_mapping_counts": mc.get(r["id"], {"candidate_mapping": 0, "context_only": 0,
                                                                "no_mapping": 0}),
                      "recommendation_count": rc.get(r["id"], 0), "recommendation_frameworks": rf.get(r["id"], {}),
                      "stream_coverage": {k: (v or {}).get("status", "unknown")
                                          for k, v in (stats.get("stream_coverage") or {}).items()},
                      "versions": {k: r.get(k) for k in ("builder_version", "sequence_rules_version",
                                                         "normalization_version", "index_version")}})
    return paged(items, page)


# ---------------------------------------------------------------- G4 ----------------------------------
@router.get("/review-queues/summary", response_model=M.QueueSummary, tags=["review"], responses=P,
            summary="G4: counts for the review queues your role may open (dataset scope + independence rules)")
def review_queue_summary(request: Request, p=Depends(data_reader)):
    from backend.api.routers.review import QUEUES, queue_source
    rt = runtime(request)
    ready = rt.schema_009().get("status") == "ok"
    visible = [q for q, (_, roles) in QUEUES.items() if p.role in roles]
    with user_db(request, p) as b:
        ids = DashboardGateway(b, p.datasets).scoped_employee_ids()
    jobs, out = {}, {}
    for q in visible:
        table, f = queue_source(q, p.user_id)
        if table != "alerts" and not ready:
            out[q] = ("unavailable", None)
        elif not ids:
            out[q] = ("ok", 0)
        else:
            jobs[q] = (table, [("employee_id", "in", ids), *f])
    if jobs:
        try:
            res = run_counts(jobs, lambda: rt.factories.user(p))["counts"]
            out.update({q: ("ok", n) for q, n in res.items()})
        except Exception:  # noqa: BLE001 - a failed count is reported as unavailable, never as 0
            out.update({q: ("unavailable", None) for q in jobs})
    return {"role": p.role, "queues": [{"queue": q, "definition": QUEUES[q][0], "status": out[q][0],
                                         "count": out[q][1]} for q in visible]}


# ---------------------------------------------------------------- G5 ----------------------------------
@router.get("/dashboard/framework-summary", response_model=M.FrameworkSummary, tags=["dashboard", "frameworks"],
            responses=P, summary="G5: ATT&CK candidate and NIST advisory counts over stored investigations")
def framework_summary(request: Request, date_from: date | None = None, date_to: date | None = None,
                      dataset: str | None = None, p=Depends(data_reader)):
    _dates(date_from, date_to)
    rt = runtime(request)

    def build():
        with user_db(request, p) as b:
            g = DashboardGateway(b, p.datasets)
            ids = g.scoped_employee_ids()
            tls = g.timelines_in_scope(ids, dataset, date_from, date_to)
            tids = [t["id"] for t in tls]
            return framework_counts(tls, g.mappings_for(tids), g.recs_for(tids))
    res, cached = _cache(rt, ("framework", principal_key(p), dataset, date_from, date_to), build)
    return {"scope": {"datasets": sorted(p.datasets), "dataset": dataset, "date_from": date_from,
                      "date_to": date_to},
            "definitions": FRAMEWORK_DEFINITIONS, **res, "limitations": FRAMEWORK_LIMITATIONS, "cached": cached}
