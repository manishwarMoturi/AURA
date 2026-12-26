"""Framework knowledge-base lookups, audit-log reading and user-access administration.

User access: migration 003 gives authenticated users NO privileges on aura_user_access, so management is an
explicitly privileged operation: fresh admin check, then the service key with the admin as x-aura-actor
(the 003 audit trigger records every insert/update/delete). Guards: an admin cannot change or remove
their own access (no self-escalation or self-lock-out), datasets must exist, only declared fields are
accepted, and the last admin cannot be removed or downgraded. No scoring-configuration mutation endpoint
exists in this phase.
"""

from __future__ import annotations

import logging
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response

from backend.api.data.backend import Query
from backend.api.data.gateway import Gateway
from backend.api.errors import ApiError
from backend.api.pagination import make_page, paged, parse_sort
from backend.api.schemas import models as M
from backend.api.security.dependencies import current_principal, privileged, require_roles, runtime, user_db

router = APIRouter()
log = logging.getLogger("aura.api.admin")
TECH_RX = r"^T\d{4}(\.\d{3})?$"


# ---------------------------------------------------------------- frameworks ---------------------------
@router.get("/frameworks/attack/{technique_id}", response_model=M.TechniqueOut, tags=["frameworks"])
def technique(request: Request, technique_id: str, p=Depends(current_principal)):
    import re
    if not re.match(TECH_RX, technique_id):
        raise ApiError(404, "not_found", "technique not found")
    from backend.services.frameworks.attack_knowledge_base import ATTACK_VERSION
    t = runtime(request).attack_kb().get(technique_id)
    if t is None:
        raise ApiError(404, "not_found", "technique not found")
    return {"technique_id": t.technique_id, "name": t.name, "url": t.url, "tactics": list(t.tactics),
            "is_subtechnique": t.is_subtechnique, "revoked": t.revoked, "deprecated": t.deprecated,
            "revoked_by": t.revoked_by, "description": t.description, "attack_version": ATTACK_VERSION}


@router.get("/frameworks/nist/{entry_id}", response_model=M.NistEntryOut, tags=["frameworks"],
            summary="NIST entry by id, e.g. sp800_53r5:MP-7, csf2:PR.DS-01")
def nist(request: Request, entry_id: str, p=Depends(current_principal)):
    kb = runtime(request).nist_kb()
    e = kb.entries.get(entry_id[:60])
    if e is None:
        raise ApiError(404, "not_found", "entry not found")
    return {**e, "kb_version": kb.version}


# ---------------------------------------------------------------- audit -------------------------------
AUDIT_SORTS = {"created_at": "created_at", "id": "id"}


@router.get("/audit-logs", response_model=M.AuditPage, tags=["audit"],
            summary="Audit log (auditor/admin). Read-only; `details` is not exposed.")
def audit_logs(request: Request, limit: int | None = None, cursor: str | None = None, sort: str | None = None,
               resource_type: str | None = None, action: str | None = None,
               p=Depends(require_roles("auditor", "admin"))):
    col, desc = parse_sort(sort, AUDIT_SORTS, "-created_at")
    page = make_page(col, desc, limit, cursor)
    with user_db(request, p) as b:           # RLS audit_select_auditors applies
        return paged(Gateway(b, p.datasets).audit_logs(page, resource_type, action), page)


# ---------------------------------------------------------------- admin -------------------------------
def _access_out(r):
    return {"user_id": r["user_id"], "role": r["app_role"], "datasets": r.get("allowed_source_datasets") or [],
            "can_view_reviewed_incidents": bool(r.get("can_view_reviewed_incidents"))}


@router.get("/admin/users", response_model=list[M.UserAccess], tags=["admin"])
def list_access(request: Request, p=Depends(require_roles("admin", fresh=True))):
    with privileged(request, p, "admin-list-access") as b:
        rows = b.select(Query("aura_user_access", ("user_id", "app_role", "allowed_source_datasets",
                                                   "can_view_reviewed_incidents"), [], [("user_id", False)], 1000))
    return [_access_out(r) for r in rows]


@router.put("/admin/users/{user_id}/access", response_model=M.UserAccess, tags=["admin"],
            responses={403: {"model": M.Problem}, 409: {"model": M.Problem}, 422: {"model": M.Problem}})
def put_access(request: Request, user_id: str, body: M.UserAccessIn, p=Depends(require_roles("admin", fresh=True))):
    try:
        uid = str(UUID(user_id))
    except ValueError:
        raise ApiError(422, "invalid_user_id", "user_id must be a UUID") from None
    if uid == p.user_id:
        raise ApiError(403, "self_modification_forbidden", "Administrators cannot change their own access.")
    if body.can_view_reviewed_incidents and body.role not in ("senior_analyst", "admin"):
        raise ApiError(422, "cross_employee_requires_senior", "Cross-employee access needs senior_analyst or admin.")
    if body.role == "auditor" and body.datasets:
        raise ApiError(422, "auditor_has_no_datasets", "Auditors read audit logs only; assign no datasets.")
    with privileged(request, p, "admin-put-access") as b:
        known = {r["source_dataset"] for r in b.select(Query("employees", ("source_dataset",), [], limit=100000))}
        unknown = sorted(set(body.datasets) - known)
        if unknown:
            raise ApiError(422, "unknown_dataset", "Unknown source dataset(s).", extra={"unknown": unknown})
        cur = b.select(Query("aura_user_access", ("user_id", "app_role"), [("user_id", "eq", uid)], limit=1))
        if cur and cur[0]["app_role"] == "admin" and body.role != "admin":
            if b.count("aura_user_access", [("app_role", "eq", "admin")]) <= 1:
                raise ApiError(409, "last_admin", "The last administrator cannot be downgraded.")
        row = {"app_role": body.role, "allowed_source_datasets": sorted(set(body.datasets)),
               "can_view_reviewed_incidents": body.can_view_reviewed_incidents}
        if cur:
            out = b.update_where("aura_user_access", row, [("user_id", "eq", uid)])
            out = out[0] if out else None
        else:
            out = b.insert("aura_user_access", {"user_id": uid, **row})
    runtime(request).resolver.invalidate(uid)
    log.info("access changed target=%s role=%s by=%s", uid, body.role, p.user_id)
    return _access_out(out)


@router.delete("/admin/users/{user_id}/access", status_code=204, tags=["admin"])
def delete_access(request: Request, user_id: str, p=Depends(require_roles("admin", fresh=True))):
    try:
        uid = str(UUID(user_id))
    except ValueError:
        raise ApiError(422, "invalid_user_id", "user_id must be a UUID") from None
    if uid == p.user_id:
        raise ApiError(403, "self_modification_forbidden", "Administrators cannot remove their own access.")
    with privileged(request, p, "admin-delete-access") as b:
        cur = b.select(Query("aura_user_access", ("user_id", "app_role"), [("user_id", "eq", uid)], limit=1))
        if not cur:
            raise ApiError(404, "not_found", "no access row for this user")
        if cur[0]["app_role"] == "admin" and b.count("aura_user_access", [("app_role", "eq", "admin")]) <= 1:
            raise ApiError(409, "last_admin", "The last administrator cannot be removed.")
        b.delete_where("aura_user_access", [("user_id", "eq", uid)])
    runtime(request).resolver.invalidate(uid)
    return Response(status_code=204)
