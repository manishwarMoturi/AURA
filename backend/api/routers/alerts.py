"""Alert review workflow and analyst feedback.

* All reads and writes use the caller's own token; the service key is never used here.
* Phase 9b (migration 009): a status change is the RPC `aura_change_alert_status`, which locks the alert row and
  compares the ETag (updated_at) inside the database, so check-and-update is one atomic step. Only `open` and
  `under_review` can be set directly; closing, dismissing and escalating need a structured decision
  (POST /alerts/{id}/decisions). If-Match is mandatory (428 without it); a stale ETag gives 412.
* POST /alerts/{id}/feedback is retired (410): free-form feedback bypassed reason codes, rationales and
  two-person validation. Feedback rows are now written only by the decision RPCs (analyst_id = verified sub).
  Feedback never triggers retraining, rescoring or semantic activation, and notes are never sent to an LLM.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Header, Request, Response

from backend.api import workflow
from backend.api.data.gateway import Gateway
from backend.api.errors import ApiError
from backend.api.pagination import make_page, paged, parse_sort
from backend.api.routers.core import _uuid
from backend.api.schemas import models as M
from backend.api.security.dependencies import DATA_ROLES, data_reader, require_roles, require_schema_009, user_db

router = APIRouter(tags=["alerts"])
SORTS = {"created_at": "created_at", "updated_at": "updated_at", "risk_score": "risk_score"}


def _out(a: dict, role: str | None = None, detail=False) -> dict:
    o = {**a, "etag": workflow.etag(a)}
    if detail:
        o["allowed_transitions"] = workflow.allowed(a["status"], role)
        o["decision_targets"] = workflow.decision_targets(a["status"])
    return o


@router.get("/alerts", response_model=M.AlertPage)
def list_alerts(request: Request, limit: int | None = None, cursor: str | None = None, sort: str | None = None,
                status: str | None = None, source: str | None = None, employee_id: str | None = None,
                p=Depends(data_reader)):
    if status and status not in workflow.STATUSES:
        raise ApiError(422, "invalid_filter", "unknown status")
    if source and source not in ("xgboost_threshold", "risk_engine"):
        raise ApiError(422, "invalid_filter", "unknown source")
    col, desc = parse_sort(sort, SORTS, "-created_at")
    page = make_page(col, desc, limit, cursor)
    with user_db(request, p) as b:
        g = Gateway(b, p.datasets)
        ids = g.scoped_employee_ids()
        if employee_id:
            eid = _uuid(employee_id, "employee")
            if eid not in ids:
                raise ApiError(404, "not_found", "employee not found")
        else:
            eid = None
        res = paged(g.list_alerts(page, ids, status, source, eid) if ids else [], page)
    res["items"] = [_out(a) for a in res["items"]]
    return res


@router.get("/alerts/{alert_id}", response_model=M.AlertDetail, responses={404: {"model": M.Problem}})
def get_alert(request: Request, response: Response, alert_id: str, p=Depends(data_reader)):
    aid = _uuid(alert_id, "alert")
    with user_db(request, p) as b:
        a = Gateway(b, p.datasets).alert(aid)
    if a is None:
        raise ApiError(404, "not_found", "alert not found")
    response.headers["ETag"] = workflow.etag(a)
    return _out(a, p.role, detail=True)


@router.patch("/alerts/{alert_id}/status", response_model=M.AlertDetail,
              responses={404: {"model": M.Problem}, 409: {"model": M.Problem}, 412: {"model": M.Problem},
                         428: {"model": M.Problem}, 503: {"model": M.Problem}},
              summary="Set open / under_review (RPC aura_change_alert_status); other statuses need a decision")
def change_status(request: Request, response: Response, alert_id: str, body: M.StatusChangeV2,
                  if_match: str | None = Header(None, alias="If-Match"),
                  p=Depends(require_roles(*DATA_ROLES, fresh=True)), _s=Depends(require_schema_009)):
    aid = _uuid(alert_id, "alert")
    expected = workflow.parse_if_match(if_match)
    if expected is None:
        raise ApiError(428, "if_match_required", "Send If-Match with the alert's current ETag.")
    with user_db(request, p) as b:
        g = Gateway(b, p.datasets)
        cur = g.alert(aid, detail=False)
        if cur is None:
            raise ApiError(404, "not_found", "alert not found")
        if cur["updated_at"] != expected:
            raise ApiError(412, "etag_mismatch", "The alert changed since you read it.",
                           headers={"ETag": workflow.etag(cur)})
        problem = workflow.check(cur["status"], body.status, p.role)
        if problem == "structured_decision_required":
            raise ApiError(409, problem, f"Status {body.status} is reached only through a structured decision: "
                                         "POST /api/v1/alerts/{id}/decisions.",
                           extra={"allowed_transitions": workflow.allowed(cur["status"], p.role),
                                  "decision_targets": workflow.decision_targets(cur["status"])})
        if problem:
            raise ApiError(409, problem, f"Cannot change status from {cur['status']} to {body.status}.",
                           extra={"allowed_transitions": workflow.allowed(cur["status"], p.role)})
        # atomic: the RPC locks the row and compares updated_at itself (AU412 if it changed in between)
        b.rpc("aura_change_alert_status", {"p_alert_id": aid, "p_expected_updated_at": expected,
                                           "p_new_status": body.status, "p_rationale": body.rationale})
        fresh = g.alert(aid)
    response.headers["ETag"] = workflow.etag(fresh)
    request.app.state.runtime.dashboard_cache.clear()
    return _out(fresh, p.role, detail=True)


@router.get("/alerts/{alert_id}/feedback", response_model=list[M.Feedback])
def list_feedback(request: Request, alert_id: str, p=Depends(data_reader)):
    aid = _uuid(alert_id, "alert")
    with user_db(request, p) as b:
        g = Gateway(b, p.datasets)
        if g.alert(aid, detail=False) is None:
            raise ApiError(404, "not_found", "alert not found")
        return g.feedback(aid)


@router.post("/alerts/{alert_id}/feedback", status_code=410, deprecated=True, responses={410: {"model": M.Problem}},
             summary="Retired in Phase 9b: use POST /alerts/{id}/decisions")
def add_feedback(alert_id: str, p=Depends(require_roles(*DATA_ROLES))):
    raise ApiError(410, "use_structured_decisions",
                   "Free-form feedback is retired. Submit a structured decision (outcome, reason code, rationale, "
                   "evidence) with POST /api/v1/alerts/{id}/decisions.")
