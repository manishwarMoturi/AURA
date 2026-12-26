"""Phase 9b: human-centered review, advisory actions, similar reviewed incidents, feedback analytics and
candidate review. Every write is ONE call to a migration 009 RPC with the caller's own token:

* the RPC derives the actor from the verified JWT (`auth.uid()`), re-checks role and dataset access on every call
  (including idempotent replays), locks rows in a fixed order, and writes the audit entry in the same transaction;
* the API validates first (policy.py, same rules) only to give clearer errors, and re-reads permissions
  (`fresh=True`) for every write; it NEVER falls back to the service key for an analyst action;
* AU409 -> 409, AU412 -> 412, AU428 -> 428; database messages are never returned (errors.py).

The only privileged read is the behavioural-memory row id for similar-incident retrieval (authenticated users
have no SELECT on behavioral_memory, by 003 design). It runs after the alert was read through RLS, returns only
the id, and the retrieval itself is the user-token RPC, which checks authorisation again.

Nothing here executes a security action, changes a risk score or configuration, or decides anything about a
person.
"""

from __future__ import annotations

import re

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, Request, Response

from backend.api import workflow
from backend.api.data.backend import Query
from backend.api.data.review_gateway import (ACTION_COLS, DECISION_COLS, DISAGREEMENT_COLS, RESOLUTION_COLS,
                                             REVIEW_COLS, ReviewGateway)
from backend.api.errors import ApiError
from backend.api.pagination import make_page, paged, parse_sort
from backend.api.routers.core import _uuid
from backend.api.schemas import models as M
from backend.api.security.dependencies import (DATA_ROLES, data_reader, privileged, require_roles,
                                               require_schema_009, user_db)
from backend.services.feedback import policy as P

router = APIRouter(dependencies=[Depends(require_schema_009)])
SENIOR = ("senior_analyst", "admin")
KEY_RX = r"^[A-Za-z0-9_.:-]{8,80}$"
writer = require_roles(*DATA_ROLES, fresh=True)
senior_writer = require_roles(*SENIOR, fresh=True)
admin_writer = require_roles("admin", fresh=True)


def _key(v: str | None) -> str | None:
    import re
    if v is None:
        return None
    if not re.match(KEY_RX, v):
        raise ApiError(422, "invalid_idempotency_key", "Idempotency-Key must be 8-80 characters [A-Za-z0-9_.:-].")
    return v


def _need_if_match(v: str | None, what: str) -> str:
    e = workflow.parse_if_match(v)
    if e is None:
        raise ApiError(428, "if_match_required", f"Send If-Match with the {what}'s current ETag.")
    return e


def _rpc_out(res, response: Response | None = None) -> dict:
    res = dict(res or {})
    if res.get("alert_updated_at") and response is not None:
        res["etag"] = f'"{res["alert_updated_at"]}"'
        response.headers["ETag"] = res["etag"]
    return res


def _invalidate(request: Request):
    request.app.state.runtime.dashboard_cache.clear()


def _alert_or_404(g: ReviewGateway, aid: str, detail=False) -> dict:
    a = g.alert(aid, detail=detail)
    if a is None:
        raise ApiError(404, "not_found", "alert not found")
    return a


# =====================================================================================================
# decisions
# =====================================================================================================
@router.post("/alerts/{alert_id}/decisions", response_model=M.RpcResult, status_code=201, tags=["review"],
             responses={200: {"model": M.RpcResult, "description": "Idempotent replay"}, 404: {"model": M.Problem},
                        409: {"model": M.Problem}, 412: {"model": M.Problem}, 428: {"model": M.Problem}},
             summary="Submit a structured decision (routine: effective now; consequential: pending confirmation)")
def submit_decision(request: Request, response: Response, alert_id: str, body: M.DecisionIn,
                    if_match: str | None = Header(None, alias="If-Match"),
                    idempotency_key: str | None = Header(None, alias="Idempotency-Key"), p=Depends(writer)):
    aid = _uuid(alert_id, "alert")
    key = _key(idempotency_key)
    expected = workflow.parse_if_match(if_match)
    if expected is None and key is None:
        raise ApiError(428, "if_match_required", "Send If-Match with the alert's current ETag.")
    if not P.reason_code_valid(body.outcome, body.reason_code):
        raise ApiError(422, "invalid_reason_code", f"Reason code {body.reason_code} is not valid for {body.outcome}.",
                       extra={"allowed_reason_codes": list(P.REASON_CODES[body.outcome])})
    if P.decision_kind(body.outcome, body.target_status) is None:
        raise ApiError(422, "invalid_outcome_target", f"Outcome {body.outcome} cannot lead to {body.target_status}.",
                       extra={"allowed_targets": P.allowed_targets(body.outcome)})
    with user_db(request, p) as b:
        g = ReviewGateway(b, p.datasets)
        _alert_or_404(g, aid)
        res = b.rpc("aura_submit_decision", {
            "p_alert_id": aid, "p_expected_updated_at": expected, "p_outcome": body.outcome,
            "p_reason_code": body.reason_code, "p_rationale": body.rationale, "p_target_status": body.target_status,
            "p_evidence_refs": [r.model_dump() for r in body.evidence_refs],
            "p_supersedes": str(body.supersedes) if body.supersedes else None, "p_idempotency_key": key})
    out = _rpc_out(res, response)
    if out.get("replayed"):
        response.status_code = 200
    _invalidate(request)
    return out


@router.get("/alerts/{alert_id}/decisions", response_model=list[M.Decision], tags=["review"])
def alert_decisions(request: Request, alert_id: str, p=Depends(data_reader)):
    aid = _uuid(alert_id, "alert")
    with user_db(request, p) as b:
        g = ReviewGateway(b, p.datasets)
        _alert_or_404(g, aid)
        return g.decisions_for_alert(aid)


@router.get("/alerts/{alert_id}/history", response_model=M.AlertHistory, tags=["review"],
            summary="Complete decision and status history of an alert (immutable records)")
def alert_history(request: Request, alert_id: str, p=Depends(data_reader)):
    aid = _uuid(alert_id, "alert")
    with user_db(request, p) as b:
        g = ReviewGateway(b, p.datasets)
        _alert_or_404(g, aid)
        return {"alert_id": aid, "decisions": g.decisions_for_alert(aid), "status_events": g.status_events(aid),
                "urgent_requests": g.urgent_requests(aid)}


DEC_SORTS = {"created_at": "created_at", "state_changed_at": "state_changed_at"}


@router.get("/decisions", response_model=M.DecisionPage, tags=["review"])
def list_decisions(request: Request, limit: int | None = None, cursor: str | None = None, sort: str | None = None,
                   state: str | None = None, mine: bool = False, alert_id: str | None = None, p=Depends(data_reader)):
    if state and state not in P.DECISION_STATES:
        raise ApiError(422, "invalid_filter", "unknown state")
    col, desc = parse_sort(sort, DEC_SORTS, "-created_at")
    page = make_page(col, desc, limit, cursor)
    f = []
    if state:
        f.append(("state", "eq", state))
    if mine:
        f.append(("proposed_by", "eq", p.user_id))
    if alert_id:
        f.append(("alert_id", "eq", _uuid(alert_id, "alert")))
    with user_db(request, p) as b:
        return paged(ReviewGateway(b, p.datasets).list_decisions(page, f), page)


@router.get("/decisions/{decision_id}", response_model=M.DecisionDetail, tags=["review"],
            responses={404: {"model": M.Problem}}, summary="Decision with reviews, events, disagreement; ETag = content hash")
def get_decision(request: Request, response: Response, decision_id: str, p=Depends(data_reader)):
    did = _uuid(decision_id, "decision")
    with user_db(request, p) as b:
        g = ReviewGateway(b, p.datasets)
        d = g.decision(did)
        if d is None:
            raise ApiError(404, "not_found", "decision not found")
        out = g.decision_detail(d)
    response.headers["ETag"] = out["etag"]
    return out


@router.post("/decisions/{decision_id}/reviews", response_model=M.RpcResult, status_code=201, tags=["review"],
             responses={404: {"model": M.Problem}, 409: {"model": M.Problem}, 412: {"model": M.Problem},
                        428: {"model": M.Problem}},
             summary="Independent senior review: confirm, reject or disagree (If-Match = decision content hash)")
def review_decision(request: Request, response: Response, decision_id: str, body: M.ReviewIn,
                    if_match: str | None = Header(None, alias="If-Match"), p=Depends(senior_writer)):
    did = _uuid(decision_id, "decision")
    h = _need_if_match(if_match, "decision")
    if body.verdict in P.REVIEW_REASON_CODES and body.reason_code not in P.REVIEW_REASON_CODES[body.verdict]:
        raise ApiError(422, "invalid_reason_code", "reason code not valid for this verdict",
                       extra={"allowed_reason_codes": list(P.REVIEW_REASON_CODES[body.verdict])})
    if body.verdict == "disagree":
        if P.decision_kind(body.alternative_outcome, body.alternative_target) is None:
            raise ApiError(422, "invalid_alternative", "A disagreement states a valid alternative outcome and status.")
        if not P.reason_code_valid(body.alternative_outcome, body.reason_code):
            raise ApiError(422, "invalid_reason_code", "reason code not valid for the alternative outcome")
    elif body.alternative_outcome or body.alternative_target:
        raise ApiError(422, "invalid_alternative", "Alternative positions are recorded only with verdict disagree.")
    with user_db(request, p) as b:
        g = ReviewGateway(b, p.datasets)
        d = g.decision(did)
        if d is None:
            raise ApiError(404, "not_found", "decision not found")
        if str(d["proposed_by"]) == p.user_id:
            raise ApiError(403, "self_review_forbidden", "A reviewer cannot review their own decision.")
        res = b.rpc("aura_review_decision", {
            "p_decision_id": did, "p_decision_hash": h, "p_verdict": body.verdict, "p_reason_code": body.reason_code,
            "p_rationale": body.rationale, "p_alternative_outcome": body.alternative_outcome,
            "p_alternative_target": body.alternative_target})
    _invalidate(request)
    return _rpc_out(res, response)


@router.post("/decisions/{decision_id}/withdraw", response_model=M.RpcResult, tags=["review"],
             summary="Proposer withdraws a pending decision (rationale kept in the history)")
def withdraw(request: Request, decision_id: str, body: M.RationaleIn, p=Depends(writer)):
    did = _uuid(decision_id, "decision")
    with user_db(request, p) as b:
        if ReviewGateway(b, p.datasets).decision(did) is None:
            raise ApiError(404, "not_found", "decision not found")
        res = b.rpc("aura_withdraw_decision", {"p_decision_id": did, "p_rationale": body.rationale})
    _invalidate(request)
    return _rpc_out(res)


@router.post("/decisions/{decision_id}/void-stale", response_model=M.RpcResult, tags=["review"],
             summary="Close a pending/disputed decision whose evidence or alert status changed (only if really stale)")
def void_stale(request: Request, decision_id: str, body: M.RationaleIn, p=Depends(writer)):
    did = _uuid(decision_id, "decision")
    with user_db(request, p) as b:
        if ReviewGateway(b, p.datasets).decision(did) is None:
            raise ApiError(404, "not_found", "decision not found")
        res = b.rpc("aura_void_stale_decision", {"p_decision_id": did, "p_rationale": body.rationale})
    _invalidate(request)
    return _rpc_out(res)


@router.post("/alerts/{alert_id}/urgent-review", response_model=M.RpcResult, status_code=201, tags=["review"],
             summary="Ask for urgent senior attention (does not change status or confirm anything)")
def urgent(request: Request, alert_id: str, body: M.RationaleIn, p=Depends(writer)):
    aid = _uuid(alert_id, "alert")
    if len(body.rationale) > 2000:
        raise ApiError(422, "validation_failed", "rationale must be at most 2000 characters")
    with user_db(request, p) as b:
        _alert_or_404(ReviewGateway(b, p.datasets), aid)
        return _rpc_out(b.rpc("aura_request_urgent_review", {"p_alert_id": aid, "p_rationale": body.rationale}))


# =====================================================================================================
# disagreements
# =====================================================================================================
DIS_SORTS = {"created_at": "created_at"}


@router.get("/disagreements", response_model=M.DisagreementPage, tags=["review"])
def list_disagreements(request: Request, limit: int | None = None, cursor: str | None = None, sort: str | None = None,
                       status: str | None = None, p=Depends(data_reader)):
    if status and status not in ("open", "resolved", "voided"):
        raise ApiError(422, "invalid_filter", "unknown status")
    col, desc = parse_sort(sort, DIS_SORTS, "created_at")
    page = make_page(col, desc, limit, cursor)
    with user_db(request, p) as b:
        return paged(ReviewGateway(b, p.datasets).list_disagreements(page, [("status", "eq", status)] if status
                                                                     else []), page)


@router.get("/disagreements/{disagreement_id}", response_model=M.Disagreement, tags=["review"])
def get_disagreement(request: Request, disagreement_id: str, p=Depends(data_reader)):
    did = _uuid(disagreement_id, "disagreement")
    with user_db(request, p) as b:
        d = ReviewGateway(b, p.datasets).disagreement(did)
    if d is None:
        raise ApiError(404, "not_found", "disagreement not found")
    return d


@router.post("/disagreements/{disagreement_id}/resolution", response_model=M.RpcResult, status_code=201,
             tags=["review"], summary="Resolution by a third, independent senior analyst or admin")
def resolve(request: Request, response: Response, disagreement_id: str, body: M.ResolutionIn, p=Depends(senior_writer)):
    did = _uuid(disagreement_id, "disagreement")
    if P.decision_kind(body.final_outcome, body.final_target) is None:
        raise ApiError(422, "invalid_outcome_target", "invalid final outcome / status combination")
    if not P.reason_code_valid(body.final_outcome, body.reason_code):
        raise ApiError(422, "invalid_reason_code", "reason code not valid for the final outcome")
    with user_db(request, p) as b:
        d = ReviewGateway(b, p.datasets).disagreement(did)
        if d is None:
            raise ApiError(404, "not_found", "disagreement not found")
        if p.user_id in (str(d["proposer_id"]), str(d["reviewer_id"])):
            raise ApiError(403, "resolver_not_independent", "The resolver must be a third, independent reviewer.")
        res = b.rpc("aura_resolve_disagreement", {
            "p_disagreement_id": did, "p_final_outcome": body.final_outcome, "p_final_target": body.final_target,
            "p_reason_code": body.reason_code, "p_rationale": body.rationale})
    _invalidate(request)
    return _rpc_out(res, response)


# =====================================================================================================
# review queues (no assignment: any authorised analyst may review alerts in their datasets)
# =====================================================================================================
QUEUES = {
    "open_alerts": ("Alerts in your datasets that are open, under review or escalated.", DATA_ROLES),
    "my_decisions": ("Your own decisions that need attention: pending confirmation, disputed, rejected or stale.",
                     DATA_ROLES),
    "pending_confirmation": ("Consequential decisions proposed by OTHER people awaiting independent confirmation.",
                             SENIOR),
    "disagreements": ("Open disagreements in which you are neither the proposer nor the reviewer.", SENIOR),
    "decided": ("Completed decisions currently in force (effective, confirmed or resolved).", DATA_ROLES),
    "actions_proposed": ("Advisory actions awaiting approval.", DATA_ROLES),
    "actions_pending_approval": ("Advisory actions proposed by OTHER people that you may approve or reject.", SENIOR),
}


def queue_source(queue: str, user_id: str) -> tuple[str, list]:
    """(table, filters) of a queue, WITHOUT the employee-scope filter (added by the caller). Shared by the queue
    list below and the G4 queue summary so a count can never disagree with the list it summarises."""
    return {
        "open_alerts": ("alerts", [("status", "in", ["open", "under_review", "escalated"])]),
        "my_decisions": ("alert_decisions", [("proposed_by", "eq", user_id),
                                             ("state", "in", ["pending_confirmation", "disputed", "rejected", "stale"])]),
        "pending_confirmation": ("alert_decisions", [("state", "eq", "pending_confirmation"),
                                                     ("proposed_by", "neq", user_id)]),
        "disagreements": ("decision_disagreements", [("status", "eq", "open"), ("proposer_id", "neq", user_id),
                                                     ("reviewer_id", "neq", user_id)]),
        "decided": ("alert_decisions", [("state", "in", ["effective", "confirmed", "resolved"])]),
        "actions_proposed": ("security_actions", [("status", "eq", "proposed")]),
        "actions_pending_approval": ("security_actions", [("status", "eq", "proposed"),
                                                          ("proposed_by", "neq", user_id)]),
    }[queue]


@router.get("/review-queues/{queue}", response_model=M.QueuePage, tags=["review"])
def review_queue(request: Request, queue: str, limit: int | None = None, cursor: str | None = None,
                 p=Depends(data_reader)):
    if queue not in QUEUES:
        raise ApiError(404, "not_found", "unknown queue", extra={"queues": sorted(QUEUES)})
    definition, roles = QUEUES[queue]
    if p.role not in roles:
        raise ApiError(403, "role_not_permitted", "Your role does not use this queue.")
    page = make_page("created_at", queue not in ("pending_confirmation", "disagreements", "actions_pending_approval",
                                                 "open_alerts"), limit, cursor)
    with user_db(request, p) as b:
        g = ReviewGateway(b, p.datasets)
        ids = g.scoped_employee_ids()
        if not ids:
            rows = []
        else:
            table, f = queue_source(queue, p.user_id)
            if table == "alerts":
                from backend.api.data.gateway import ALERT_COLS
                ks = (page.sort, page.desc, page.after[0], page.after[1]) if page.after else None
                rows = b.select(Query("alerts", ALERT_COLS, [("employee_id", "in", ids), *f],
                                      [(page.sort, page.desc), ("id", page.desc)], page.limit + 1, ks))
                rows = [{**r, "etag": workflow.etag(r)} for r in rows]
            elif table == "alert_decisions":
                rows = g.list_decisions(page, f)
            elif table == "decision_disagreements":
                rows = g.list_disagreements(page, f)
            else:
                rows = g.list_actions(page, f)
    out = paged(rows, page)
    return {"queue": queue, "definition": definition, **out}


# =====================================================================================================
# advisory action register (AURA executes nothing)
# =====================================================================================================
@router.get("/action-templates", response_model=list[M.ActionTemplate], tags=["actions"])
def templates(request: Request, p=Depends(data_reader)):
    with user_db(request, p) as b:
        return ReviewGateway(b, p.datasets).templates()


@router.post("/alerts/{alert_id}/actions", response_model=M.RpcResult, status_code=201, tags=["actions"],
             responses={200: {"model": M.RpcResult, "description": "Idempotent replay"}},
             summary="Propose an advisory organisational action from an allow-listed template")
def propose_action(request: Request, response: Response, alert_id: str, body: M.ActionIn,
                   idempotency_key: str | None = Header(None, alias="Idempotency-Key"), p=Depends(writer)):
    aid = _uuid(alert_id, "alert")
    if body.template_id not in P.ACTION_TEMPLATES:
        raise ApiError(422, "unknown_template", "template not in the allow-list",
                       extra={"templates": sorted(P.ACTION_TEMPLATES)})
    with user_db(request, p) as b:
        _alert_or_404(ReviewGateway(b, p.datasets), aid)
        res = b.rpc("aura_propose_action", {
            "p_alert_id": aid, "p_template_id": body.template_id,
            "p_recommendation_row": str(body.recommendation_row_id) if body.recommendation_row_id else None,
            "p_notes": body.notes, "p_idempotency_key": _key(idempotency_key)})
    out = _rpc_out(res)
    if out.get("replayed"):
        response.status_code = 200
    return out


ACT_SORTS = {"created_at": "created_at", "updated_at": "updated_at"}


@router.get("/actions", response_model=M.ActionPage, tags=["actions"])
def list_actions(request: Request, limit: int | None = None, cursor: str | None = None, sort: str | None = None,
                 status: str | None = None, alert_id: str | None = None, p=Depends(data_reader)):
    if status and status not in ("proposed", "approved", "rejected", "completed", "cancelled"):
        raise ApiError(422, "invalid_filter", "unknown status")
    col, desc = parse_sort(sort, ACT_SORTS, "-created_at")
    page = make_page(col, desc, limit, cursor)
    f = [("status", "eq", status)] if status else []
    if alert_id:
        f.append(("alert_id", "eq", _uuid(alert_id, "alert")))
    with user_db(request, p) as b:
        return paged(ReviewGateway(b, p.datasets).list_actions(page, f), page)


@router.get("/actions/{action_id}", response_model=M.SecurityAction, tags=["actions"])
def get_action(request: Request, action_id: str, p=Depends(data_reader)):
    aid = _uuid(action_id, "action")
    with user_db(request, p) as b:
        a = ReviewGateway(b, p.datasets).action(aid)
    if a is None:
        raise ApiError(404, "not_found", "action not found")
    return a


@router.post("/actions/{action_id}/decision", response_model=M.RpcResult, tags=["actions"],
             summary="Approve / reject (independent senior), report completion (not verified) or cancel")
def decide_action(request: Request, action_id: str, body: M.ActionDecisionIn, p=Depends(writer)):
    aid = _uuid(action_id, "action")
    if body.new_status not in P.ACTION_TRANSITIONS.get(body.expected_status, ()):
        raise ApiError(409, "transition_not_allowed", f"{body.expected_status} -> {body.new_status} is not allowed")
    if body.new_status in ("approved", "rejected") and p.role not in SENIOR:
        raise ApiError(403, "role_not_permitted", "Only a senior analyst or admin may approve or reject.")
    with user_db(request, p) as b:
        if ReviewGateway(b, p.datasets).action(aid) is None:
            raise ApiError(404, "not_found", "action not found")
        res = b.rpc("aura_decide_action", {"p_action_id": aid, "p_expected_status": body.expected_status,
                                           "p_new_status": body.new_status, "p_rationale": body.rationale})
    return _rpc_out(res)


# =====================================================================================================
# similar reviewed incidents (context only; never changes a score)
# =====================================================================================================
@router.get("/alerts/{alert_id}/similar-reviewed", response_model=M.SimilarIncidents, tags=["review"],
            summary="Historically available, eligible reviewed incidents similar to the alert's day")
def similar_reviewed(request: Request, alert_id: str, scope: str = "same_employee", k: int = 5,
                     include_later_context: bool = False, p=Depends(data_reader)):
    aid = _uuid(alert_id, "alert")
    if scope not in ("same_employee", "cross_employee"):
        raise ApiError(422, "invalid_filter", "scope must be same_employee or cross_employee")
    if not 1 <= k <= 20:
        raise ApiError(422, "invalid_limit", "k must be between 1 and 20")
    if scope == "cross_employee" and not p.can_view_reviewed_incidents:
        raise ApiError(403, "cross_employee_not_permitted", "Cross-employee retrieval is not permitted for you.")
    with user_db(request, p) as b:
        g = ReviewGateway(b, p.datasets)
        a = _alert_or_404(g, aid)
        det = g.detection(a["detection_id"])
        if det is None:
            raise ApiError(404, "not_found", "alert detection not found")
    with privileged(request, p, "memory-id-lookup") as sb:         # id only, for an alert already authorised
        mem = sb.select(Query("behavioral_memory", ("id",), [("employee_id", "eq", a["employee_id"]),
                                                             ("activity_date", "eq", det["activity_date"])],
                              [("created_at", True), ("id", True)], 1))
    if not mem:
        return {"alert_id": aid, "scope": scope, "feedback_cutoff": "start of the alert's activity day",
                "policy_version": "feedback_eligibility_v1", "items": [],
                "limitations": ["No behavioural memory exists for this employee-day; nothing to compare."]}
    with user_db(request, p) as b:
        rows = b.rpc("match_reviewed_incidents", {"p_query_memory_id": mem[0]["id"], "p_scope": scope,
                                                  "p_match_count": k, "p_include_later_context": include_later_context},
                     read_only=True) or []
    items = [{**r, "same_employee": str(r["employee_id"]) == str(a["employee_id"])} for r in rows]
    return {"alert_id": aid, "scope": scope,
            "feedback_cutoff": "request time (later context included)" if include_later_context
            else "start of the alert's activity day (detection-time view)",
            "policy_version": "feedback_eligibility_v1", "items": items,
            "limitations": ["Similarity is semantic context from MiniLM summaries; it is not a risk score and never "
                            "changes one.",
                            "Only eligible employee-days (feedback_eligibility_v1) are returned; reviewed outcomes are "
                            "human judgement, not ground truth.",
                            "Items marked is_later_context were reviewed after the cutoff and were not available at "
                            "detection time."]}


# =====================================================================================================
# feedback analytics
# =====================================================================================================
@router.get("/feedback/analytics", response_model=M.FeedbackAnalytics, tags=["feedback"],
            summary="Feedback analytics over the alerts you can see (feedback_eligibility_v1)")
def feedback_analytics(request: Request, p=Depends(data_reader)):
    from backend.api.data.gateway import ALERT_COLS
    from backend.api.data.review_gateway import TEMPLATE_COLS, URGENT_COLS
    from backend.services.feedback.analytics import compute_analytics
    as_of = datetime.now(timezone.utc)
    with user_db(request, p) as b:
        g = ReviewGateway(b, p.datasets)
        ids = g.scoped_employee_ids()
        if not ids:
            raise ApiError(403, "no_datasets", "No source datasets are assigned to this account.")
        emp_f = [("employee_id", "in", ids)]
        alerts, c1 = g.fetch_all("alerts", ALERT_COLS, emp_f)
        dets, c2 = g.fetch_all("detection_results", ("id", "activity_date"), emp_f)
        ras, c3 = g.fetch_all("risk_assessments", ("id", "risk_band"), emp_f + [("id", "in", sorted(
            {str(a["risk_assessment_id"]) for a in alerts if a.get("risk_assessment_id")}) or ["00000000-0000-0000-0000-000000000000"])])
        decs, c4 = g.fetch_all("alert_decisions", DECISION_COLS, emp_f)
        revs, c5 = g.fetch_all("decision_reviews", REVIEW_COLS + ("employee_id",), emp_f)
        dis, c6 = g.fetch_all("decision_disagreements", DISAGREEMENT_COLS, emp_f)
        res, c7 = g.fetch_all("decision_resolutions", RESOLUTION_COLS, emp_f)
        acts, c8 = g.fetch_all("security_actions", ACTION_COLS, emp_f)
        urg, c9 = g.fetch_all("urgent_review_requests", URGENT_COLS, emp_f)
        tpl = b.select(Query("security_action_templates", TEMPLATE_COLS, [], [("template_id", False)], 100))
        emps = b.select(Query("employees", ("id", "source_dataset"), [("id", "in", ids)], limit=10000))
    det_day = {str(d["id"]): d["activity_date"] for d in dets}
    band = {str(r["id"]): r["risk_band"] for r in ras}
    out = compute_analytics(
        alerts=alerts, activity_date_by_alert={str(a["id"]): det_day[str(a["detection_id"])] for a in alerts
                                               if str(a["detection_id"]) in det_day},
        band_by_alert={str(a["id"]): band.get(str(a.get("risk_assessment_id"))) for a in alerts},
        dataset_by_employee={str(e["id"]): e["source_dataset"] for e in emps}, decisions=decs, reviews=revs,
        disagreements=dis, resolutions=res, actions=acts, urgent_requests=urg, templates=tpl, as_of=as_of,
        complete=all((c1, c2, c3, c4, c5, c6, c7, c8, c9)))
    out["scope"]["role"] = p.role
    return out


# =====================================================================================================
# candidate configurations (review only; Phase 9b cannot publish or activate)
# =====================================================================================================
CAND_SORTS = {"created_at": "created_at"}


@router.get("/candidates", response_model=M.CandidatePage, tags=["candidates"])
def list_candidates(request: Request, limit: int | None = None, cursor: str | None = None,
                    feedback_source: str | None = None, p=Depends(require_roles(*DATA_ROLES, "auditor"))):
    if feedback_source and feedback_source not in ("simulated_offline", "operational"):
        raise ApiError(422, "invalid_filter", "unknown feedback_source")
    page = make_page("created_at", True, limit, cursor)
    with user_db(request, p) as b:
        rows = ReviewGateway(b, p.datasets).list_candidates(
            page, [("feedback_source", "eq", feedback_source)] if feedback_source else [])
    # candidate_version is the primary key: use it as the cursor tie-breaker
    for r in rows:
        r["id"] = r["candidate_version"]
    return paged(rows, page)


@router.get("/candidates/{version}", response_model=M.CandidateDetail, tags=["candidates"])
def get_candidate(request: Request, response: Response, version: str, p=Depends(require_roles(*DATA_ROLES, "auditor"))):
    import re
    if not re.match(r"^cand_[a-z0-9][a-z0-9_.-]{1,58}$", version):
        raise ApiError(404, "not_found", "candidate not found")
    with user_db(request, p) as b:
        g = ReviewGateway(b, p.datasets)
        c = g.candidate(version)
        if c is None:
            raise ApiError(404, "not_found", "candidate not found")
        reviews = g.candidate_reviews(version)
    status = candidate_review_status(reviews)
    response.headers["ETag"] = f'"{c["config_sha256"]}"'
    return {**c, "reviews": reviews, "review_status": status, "etag": f'"{c["config_sha256"]}"'}


def candidate_review_status(reviews: list[dict]) -> str:
    rejected = any(r["decision"] == "reject" for r in reviews)
    approvals = sum(r["decision"] == "approve_for_release_consideration" for r in reviews)
    return "rejected" if rejected else ("approved_for_release_consideration" if approvals >= 2 else
                                        ("partially_approved" if approvals else "awaiting_review"))


_PATH_RX = re.compile(r"^(?:[A-Za-z]:[\\/]|/|\\\\|~[\\/])|[\\/][^\\/\s]+\.(?:py|json|csv|md|parquet|sql|pth|joblib|log)$")


def _withhold_paths(v):
    """Recursively replace filesystem-path-like strings (absolute paths or file references) by a marker."""
    if isinstance(v, dict):
        return {k: _withhold_paths(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_withhold_paths(x) for x in v]
    if isinstance(v, str) and _PATH_RX.search(v.strip()):
        return "[path withheld]"
    return v


_KEY_RX = re.compile(r"^[a-z0-9_]{1,64}$")
_LABEL_RX = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_FILE_RX = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
_METRIC_KEYS = tuple(M.EvalMetrics.model_fields)
_INT_METRICS = {"insider_users_detected", "alerts", "tp", "fp"}
CANDIDATE_SERVED_FIELDS = ("candidate_version", "parent_version", "config_sha256", "evaluation_sha256", "feedback_source",
                           "eligible_feedback_count", "feedback_cutoff", "partition_version", "evaluation_criteria",
                           "evaluation", "evaluation_passed", "recommendation", "provenance", "limitations")


def _num(v):
    """A finite JSON number (bools excluded) or None."""
    import math
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    return v if math.isfinite(v) else None


def _metrics(d) -> dict:
    d = d if isinstance(d, dict) else {}
    out = {}
    for k in _METRIC_KEYS:
        v = _num(d.get(k))
        if v is not None:
            out[k] = int(v) if k in _INT_METRICS and float(v).is_integer() else (None if k in _INT_METRICS else float(v))
    return {k: v for k, v in out.items() if v is not None}


def _flat_scalars(d, limit=40) -> dict:
    """Flat {snake_key: bool|number}; nested values, strings and odd keys are dropped."""
    out = {}
    for k, v in (d.items() if isinstance(d, dict) else []):
        if len(out) >= limit or not (isinstance(k, str) and _KEY_RX.match(k)):
            continue
        if isinstance(v, bool) or _num(v) is not None:
            out[k] = v
    return out


def sanitize_candidate_evaluation(c: dict, review_status: str) -> dict:
    """G7 response built ONLY from explicit allow-lists: every value is re-typed, unknown or nested fields are
    dropped, strings are pattern-checked, and the script path is reduced to a file name. `_withhold_paths` is kept
    as a second line of defence for the free-text limitations."""
    ev = c.get("evaluation") if isinstance(c.get("evaluation"), dict) else {}
    pv = c.get("provenance") if isinstance(c.get("provenance"), dict) else {}
    part = ev.get("partition")
    seeds = [int(x) for x in (ev.get("seeds") or [])[:50] if isinstance(x, int) and not isinstance(x, bool)]
    script = pv.get("script")
    name = None
    if isinstance(script, str):
        base = script.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        name = base if _FILE_RX.match(base) else None
    sha = lambda v: v if isinstance(v, str) and _HEX64.match(v) else None   # noqa: E731
    seed = pv.get("seed") if isinstance(pv.get("seed"), int) and not isinstance(pv.get("seed"), bool) else None
    lims = [str(_withhold_paths(x))[:500] for x in (c.get("limitations") or [])[:20] if isinstance(x, str)]
    return {"candidate_version": c["candidate_version"], "baseline_version": c["parent_version"],
            "config_sha256": c["config_sha256"], "evaluation_sha256": c["evaluation_sha256"],
            "feedback_source": c["feedback_source"], "eligible_feedback_count": c["eligible_feedback_count"],
            "feedback_cutoff": c["feedback_cutoff"], "partition_version": c["partition_version"],
            "evaluation_criteria": _flat_scalars(c.get("evaluation_criteria")),
            "evaluation": {"partition": part if isinstance(part, str) and _LABEL_RX.match(part) else None,
                           "seeds": seeds, "baseline": _metrics(ev.get("baseline")),
                           "candidate": _metrics(ev.get("candidate")),
                           "criteria_results": _flat_scalars(ev.get("criteria_results"))},
            "evaluation_passed": c["evaluation_passed"], "recommendation": c["recommendation"],
            "review_status": review_status,
            "provenance": {"script_name": name, "script_sha256": sha(pv.get("script_sha256")),
                           "dataset_manifest_sha256": sha(pv.get("dataset_manifest_sha256")), "seed": seed},
            "limitations": lims,
            "withheld_fields": sorted(k for k in c if k not in CANDIDATE_SERVED_FIELDS)}


@router.get("/candidates/{version}/evaluation", response_model=M.CandidateEvaluation, tags=["candidates"],
            responses={401: {"model": M.Problem}, 403: {"model": M.Problem}, 404: {"model": M.Problem},
                       503: {"model": M.Problem}},
            summary="G7: stored offline evaluation of a review-only candidate (same access as candidate detail)")
def candidate_evaluation(request: Request, version: str, p=Depends(require_roles(*DATA_ROLES, "auditor"))):
    """Access rule = GET /candidates/{version}: analyst, senior_analyst, admin and auditor may READ (matching the
    009 RLS policy `aura_current_role() is not null`); only admin may review. Served from the stored, hashed
    candidate row only: no report file is read and no path is returned. No activation endpoint exists."""
    if not re.match(r"^cand_[a-z0-9][a-z0-9_.-]{1,58}$", version):
        raise ApiError(404, "not_found", "candidate not found")
    with user_db(request, p) as b:
        g = ReviewGateway(b, p.datasets)
        c = g.candidate(version)
        if c is None:
            raise ApiError(404, "not_found", "candidate not found")
        reviews = g.candidate_reviews(version)
    return sanitize_candidate_evaluation(c, candidate_review_status(reviews))


@router.post("/candidates/{version}/reviews", response_model=M.RpcResult, status_code=201, tags=["candidates"],
             summary="Admin review bound to the exact configuration hash (If-Match). Never activates anything.")
def review_candidate(request: Request, version: str, body: M.CandidateReviewIn,
                     if_match: str | None = Header(None, alias="If-Match"), p=Depends(admin_writer)):
    h = _need_if_match(if_match, "candidate")
    with user_db(request, p) as b:
        res = b.rpc("aura_review_candidate", {"p_candidate_version": version, "p_expected_config_sha256": h,
                                              "p_decision": body.decision, "p_rationale": body.rationale})
    return _rpc_out(res)
