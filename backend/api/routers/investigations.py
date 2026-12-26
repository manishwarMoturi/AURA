"""On-demand investigations (timeline + ATT&CK + NIST) over the local event index.

* Synchronous responses (measured local builds are < 1 s); no 202/job lifecycle.
* Bounded execution: a dedicated pool of `investigation_workers` threads, one running build per user, slots
  taken without waiting (429 when busy), a per-request deadline (504). A slot is released only when the
  build thread actually finishes, so timed-out builds cannot pile up in the background.
* Authorisation first (role + employee in the caller's datasets, through the caller's own token), and
  InvestigationService re-checks role/dataset before its cache: every cache hit is authorised.
* Persistence (explicit): computed rows are validated (persistence.to_rows) and inserted insert-if-absent
  with the service key (006 grants authenticated users no INSERT), attributed to the human actor. The
  bundle is not atomic across three tables, so the protocol is idempotent and verifiable: the timeline row
  records the expected child counts; children are inserted with ON CONFLICT DO NOTHING; completeness is
  checked by counting. A retry completes a partial bundle; GET reports `bundle.complete`.
* Raw evidence is resolved only through InvestigationService.resolve_evidence (senior_analyst/admin).
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutTimeout

from fastapi import APIRouter, Depends, Request

from backend.api.data.backend import Query
from backend.api.data.gateway import Gateway
from backend.api.errors import ApiError
from backend.api.routers.core import _uuid
from backend.api.schemas import models as M
from backend.api.security.dependencies import data_reader, privileged, require_roles, runtime, user_db
from backend.core.access import AccessDenied
from backend.services.timeline.persistence import UNIQUE, TimelinePersistenceError, to_rows

router = APIRouter(tags=["investigations"])
INVESTIGATE_ROLES = ("analyst", "senior_analyst", "admin")
EVIDENCE_ROLES = ("senior_analyst", "admin")


def _pool(rt) -> ThreadPoolExecutor:
    with rt._lock:
        if getattr(rt, "_inv_pool", None) is None:
            rt._inv_pool = ThreadPoolExecutor(max_workers=rt.settings.investigation_workers,
                                              thread_name_prefix="aura-investigation")
        return rt._inv_pool


def _validate(body: M.InvestigationIn, rt):
    after = 0 if body.mode == "detection_time" else body.days_after
    if body.days_before + after + 1 > rt.settings.max_investigation_span_days:
        raise ApiError(422, "window_too_large", f"window must span at most "
                       f"{rt.settings.max_investigation_span_days} days")
    return after


def _scope(request, p, body):
    with user_db(request, p) as b:
        g = Gateway(b, p.datasets)
        emp = g.employee_by_code(body.employee_code, body.source_dataset)
        if emp is None:
            raise ApiError(404, "not_found", "employee not found")
        ra = g.risk_assessment_for_day(emp["id"], body.activity_date, runtime(request).settings.current_scoring_version)
        al = g.alert_for_day(emp["id"], body.activity_date)
    return emp, ra, al


def _run(request, p, body, after):
    rt = runtime(request)
    rt.rate.check(p.user_id, bucket="investigation", per_minute=rt.settings.investigation_rate_per_minute)
    svc = rt.investigations()
    ctx = p.access_context()
    rt.slots.acquire(p.user_id)
    try:
        fut = _pool(rt).submit(svc.investigate, ctx, body.employee_code, body.activity_date, body.mode,
                               body.days_before, after, False)
    except Exception:
        rt.slots.release(p.user_id)
        raise
    fut.add_done_callback(lambda _f: rt.slots.release(p.user_id))
    try:
        return fut.result(timeout=rt.settings.investigation_deadline_sec)
    except FutTimeout:
        raise ApiError(504, "investigation_timeout", "The investigation did not finish in time.") from None
    except AccessDenied:
        raise ApiError(403, "not_authorised", "Not permitted to investigate this employee.") from None


def _build(request, p, body):
    rt = runtime(request)
    after = _validate(body, rt)
    emp, ra, al = _scope(request, p, body)
    t0 = time.perf_counter()
    res = _run(request, p, body, after)
    tl = res["timeline"]
    alert_open = bool(al) and al["status"] in ("open", "under_review", "escalated")
    if alert_open:          # recommendations depend on whether a review alert is open
        recs = rt.investigations().recommender.recommend(tl, res["mappings"], alert_open=True)
    else:
        recs = res["recommendations"]
    try:
        trow, mrows, rrows = to_rows(tl, res["mappings"], recs, emp["id"],
                                     risk_assessment_id=ra["id"] if ra else None, alert_id=al["id"] if al else None)
    except TimelinePersistenceError:
        raise ApiError(500, "investigation_validation_failed") from None
    return emp, ra, al, tl, trow, mrows, rrows, round((time.perf_counter() - t0) * 1000, 1)


def _response(body, tl, trow, mrows, rrows, ms, persisted=None):
    items = trow["items"]
    return {"timeline_id": trow["id"], "timeline_key": trow["timeline_key"], "employee_code": body.employee_code,
            "activity_date": body.activity_date, "mode": trow["mode"], "window_start": trow["window_start"],
            "window_end": trow["window_end"], "cutoff": trow["cutoff"], "versions": tl.versions,
            "n_items": len(items), "items": items[:body.item_limit], "items_truncated": len(items) > body.item_limit,
            "patterns": trow["patterns"], "stats": trow["stats"], "warnings": trow["warnings"],
            "attack_mappings": mrows, "recommendations": rrows,
            "post_assessment_items": sum(1 for i in items if i.get("post_assessment_context")),
            "persisted": persisted, "disclaimer": trow["disclaimer"], "latency_ms": ms}


@router.post("/investigations", response_model=M.Investigation,
             responses={404: {"model": M.Problem}, 429: {"model": M.Problem}, 504: {"model": M.Problem}})
def investigate(request: Request, body: M.InvestigationIn, p=Depends(require_roles(*INVESTIGATE_ROLES))):
    if not p.datasets:
        raise ApiError(403, "no_datasets", "No source datasets are assigned to this account.")
    _, _, _, tl, trow, mrows, rrows, ms = _build(request, p, body)
    return _response(body, tl, trow, mrows, rrows, ms)


@router.post("/investigations/persist", response_model=M.PersistResult, status_code=200)
def persist(request: Request, body: M.InvestigationIn, p=Depends(require_roles(*INVESTIGATE_ROLES, fresh=True))):
    if not p.datasets:
        raise ApiError(403, "no_datasets", "No source datasets are assigned to this account.")
    emp, ra, al, tl, trow, mrows, rrows, _ = _build(request, p, body)
    if ra is None:
        raise ApiError(409, "no_assessment", "Only assessed employee-days can be persisted.")
    trow = {**trow, "stats": {**trow["stats"], "persisted_bundle": {"expected_mappings": len(mrows),
                                                                    "expected_recommendations": len(rrows)}}}
    with privileged(request, p, "persist-investigation") as b:
        t_new = b.upsert_ignore("investigation_timelines", [trow], ",".join(UNIQUE["investigation_timelines"]))
        existing = b.select(Query("investigation_timelines", ("id",), [("timeline_key", "eq", trow["timeline_key"]),
                                                                        ("employee_id", "eq", emp["id"])], limit=1))
        if not existing or existing[0]["id"] != trow["id"]:
            raise ApiError(409, "timeline_identity_conflict", "A different timeline exists for this key.")
        m_new = b.upsert_ignore("attack_mappings", mrows, ",".join(UNIQUE["attack_mappings"])) if mrows else 0
        r_new = b.upsert_ignore("security_recommendations", rrows,
                                ",".join(UNIQUE["security_recommendations"])) if rrows else 0
        nm = b.count("attack_mappings", [("timeline_id", "eq", trow["id"])])
        nr = b.count("security_recommendations", [("timeline_id", "eq", trow["id"])])
    return {"timeline_id": trow["id"], "timeline_created": bool(t_new), "mappings_created": m_new,
            "recommendations_created": r_new, "expected_mappings": len(mrows),
            "expected_recommendations": len(rrows), "complete": nm == len(mrows) and nr == len(rrows)}


@router.get("/investigations/{timeline_id}", response_model=M.StoredTimeline, responses={404: {"model": M.Problem}})
def stored(request: Request, timeline_id: str, p=Depends(data_reader)):
    tid = _uuid(timeline_id, "timeline")
    with user_db(request, p) as b:
        g = Gateway(b, p.datasets)
        t = g.timeline(tid)
        if t is None:
            raise ApiError(404, "not_found", "timeline not found")
        nm = b.count("attack_mappings", [("timeline_id", "eq", tid)])
        nr = b.count("security_recommendations", [("timeline_id", "eq", tid)])
    exp = (t.get("stats") or {}).get("persisted_bundle")
    bundle = {"mappings": nm, "recommendations": nr, "expected_counts_recorded": exp is not None,
              "complete": (nm == exp["expected_mappings"] and nr == exp["expected_recommendations"]) if exp else None}
    versions = {k: t[k] for k in ("normalization_version", "index_version", "builder_version",
                                  "sequence_rules_version", "url_category_version")}
    return {**t, "versions": versions, "bundle": bundle}


@router.get("/investigations/{timeline_id}/attack-mappings", response_model=list[M.Mapping], tags=["frameworks"])
def stored_mappings(request: Request, timeline_id: str, p=Depends(data_reader)):
    tid = _uuid(timeline_id, "timeline")
    with user_db(request, p) as b:
        g = Gateway(b, p.datasets)
        if g.timeline(tid) is None:
            raise ApiError(404, "not_found", "timeline not found")
        return g.mappings(tid)


@router.get("/investigations/{timeline_id}/recommendations", response_model=list[M.Recommendation],
            tags=["frameworks"])
def stored_recommendations(request: Request, timeline_id: str, p=Depends(data_reader)):
    tid = _uuid(timeline_id, "timeline")
    with user_db(request, p) as b:
        g = Gateway(b, p.datasets)
        if g.timeline(tid) is None:
            raise ApiError(404, "not_found", "timeline not found")
        return g.recommendations(tid)


@router.post("/investigations/evidence", response_model=dict, responses={403: {"model": M.Problem}})
def resolve_evidence(request: Request, body: M.EvidenceIn, p=Depends(require_roles(*EVIDENCE_ROLES, fresh=True))):
    with user_db(request, p) as b:
        if Gateway(b, p.datasets).employee_by_code(body.employee_code, "cert_r4.2") is None:
            raise ApiError(404, "not_found", "employee not found")
    try:
        return runtime(request).investigations().resolve_evidence(p.access_context(), body.employee_code,
                                                                  body.timeline_key, body.ref)
    except AccessDenied:
        raise ApiError(403, "evidence_not_resolvable",
                       "Evidence can only be resolved for a reference in a timeline you built in this session.") from None
