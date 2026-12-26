"""Phase 9b reads (migration 009 tables) over a request-scoped USER backend.

Every query uses an explicit column allow-list. Rows are visible only through 009's RLS policies
(`aura_can_access_employee(employee_id)`); in addition every employee-scoped row is re-checked here against the
caller's datasets (AccessContext), and objects outside the scope are reported as "not found".
Writes never happen here: they go through the 009 RPCs (see routers/review.py).
"""

from __future__ import annotations

from backend.api.data.backend import Query
from backend.api.data.gateway import Gateway
from backend.api.pagination import Page

DECISION_COLS = ("id", "alert_id", "employee_id", "source_dataset", "risk_assessment_id", "scoring_version",
                 "outcome", "reason_code", "rationale", "target_status", "decision_kind", "alert_status_at_submit",
                 "evidence_refs", "evidence_sha256", "content_hash", "supersedes_id", "retires_decision_id",
                 "superseded_by", "proposed_by", "proposer_role", "state", "state_changed_at", "effective_from",
                 "effective_until", "created_at")              # evidence_snapshot, request_sha256, idempotency_key omitted
REVIEW_COLS = ("id", "decision_id", "reviewer_id", "reviewer_role", "verdict", "reason_code", "rationale",
               "decision_hash", "evidence_sha256", "created_at")
EVENT_COLS = ("id", "decision_id", "event", "actor_id", "actor_role", "rationale", "details", "created_at")
DISAGREEMENT_COLS = ("id", "decision_id", "review_id", "employee_id", "alert_id", "proposer_id", "reviewer_id",
                     "proposed_outcome", "proposed_target", "reviewer_outcome", "reviewer_target", "reviewer_reason",
                     "reason", "evidence_sha256", "status", "resolution_id", "created_at")
RESOLUTION_COLS = ("id", "disagreement_id", "employee_id", "resolver_id", "resolver_role", "final_outcome",
                   "final_target", "reason_code", "rationale", "created_at")
STATUS_EVENT_COLS = ("id", "alert_id", "employee_id", "from_status", "to_status", "actor_id", "actor_role", "via",
                     "decision_id", "rationale", "created_at")
URGENT_COLS = ("id", "alert_id", "employee_id", "decision_id", "requested_by", "rationale", "created_at")
TEMPLATE_COLS = ("template_id", "category", "title", "description", "recommendation_ids", "requires_recommendation",
                 "template_version")
ACTION_COLS = ("id", "alert_id", "employee_id", "template_id", "template_version", "recommendation_row_id",
               "recommendation_id", "framework", "control_id", "timeline_id", "timeline_mode", "notes", "proposed_by",
               "status", "decided_by", "decision_rationale", "decided_at", "completion_reported_by", "completion_note",
               "completed_at", "cancelled_by", "cancellation_rationale", "cancelled_at", "verification_status",
               "created_at", "updated_at")
CANDIDATE_LIST_COLS = ("candidate_version", "parent_version", "config_sha256", "changes", "justification",
                       "feedback_source", "eligible_feedback_count", "feedback_cutoff", "partition_version",
                       "evaluation_passed", "recommendation", "limitations", "created_at")
CANDIDATE_DETAIL_COLS = CANDIDATE_LIST_COLS + ("config", "evaluation", "evaluation_sha256", "evaluation_criteria",
                                               "provenance")
CANDIDATE_REVIEW_COLS = ("id", "candidate_version", "config_sha256", "evaluation_sha256", "reviewer_id", "decision",
                         "rationale", "created_at")
IN_FORCE = ("effective", "confirmed", "resolved")
OUTSTANDING = ("pending_confirmation", "disputed")


def with_in_force(d: dict) -> dict:
    return {**d, "in_force": d.get("state") in IN_FORCE}


class ReviewGateway(Gateway):
    """Extends the Phase 9 gateway (same backend, same dataset scope)."""

    def _ks(self, page: Page):
        return (page.sort, page.desc, page.after[0], page.after[1]) if page.after else None

    def _scoped(self, rows: list[dict]) -> list[dict]:
        ids = set(self.scoped_employee_ids())
        return [r for r in rows if r.get("employee_id") in ids]

    # ---- decisions ---------------------------------------------------------------------------------
    def decisions_for_alert(self, alert_id: str) -> list[dict]:
        rows = self.b.select(Query("alert_decisions", DECISION_COLS, [("alert_id", "eq", alert_id)],
                                   [("created_at", False), ("id", False)], 500))
        return [with_in_force(r) for r in self._scoped(rows)]

    def decision(self, decision_id: str) -> dict | None:
        rows = self.b.select(Query("alert_decisions", DECISION_COLS, [("id", "eq", decision_id)], limit=1))
        rows = self._scoped(rows)
        return with_in_force(rows[0]) if rows else None

    def decision_detail(self, d: dict) -> dict:
        reviews = self.b.select(Query("decision_reviews", REVIEW_COLS, [("decision_id", "eq", d["id"])],
                                      [("created_at", False), ("id", False)], 10))
        events = self.b.select(Query("decision_events", EVENT_COLS, [("decision_id", "eq", d["id"])],
                                     [("id", False)], 200))
        dis = self.b.select(Query("decision_disagreements", DISAGREEMENT_COLS, [("decision_id", "eq", d["id"])],
                                  limit=1))
        res = None
        if dis and dis[0].get("resolution_id"):
            r = self.b.select(Query("decision_resolutions", RESOLUTION_COLS,
                                    [("id", "eq", dis[0]["resolution_id"])], limit=1))
            res = r[0] if r else None
        return {**d, "reviews": reviews, "events": events, "disagreement": dis[0] if dis else None,
                "resolution": res, "etag": f'"{d["content_hash"]}"'}

    def list_decisions(self, page: Page, filters: list) -> list[dict]:
        ids = self.scoped_employee_ids()
        if not ids:
            return []
        rows = self.b.select(Query("alert_decisions", DECISION_COLS, [("employee_id", "in", ids), *filters],
                                   [(page.sort, page.desc), ("id", page.desc)], page.limit + 1, self._ks(page)))
        return [with_in_force(r) for r in rows]

    def status_events(self, alert_id: str) -> list[dict]:
        return self._scoped(self.b.select(Query("alert_status_events", STATUS_EVENT_COLS,
                                                [("alert_id", "eq", alert_id)], [("id", False)], 500)))

    def urgent_requests(self, alert_id: str) -> list[dict]:
        return self._scoped(self.b.select(Query("urgent_review_requests", URGENT_COLS,
                                                [("alert_id", "eq", alert_id)], [("created_at", False), ("id", False)],
                                                200)))

    # ---- disagreements -----------------------------------------------------------------------------
    def disagreement(self, dis_id: str) -> dict | None:
        rows = self._scoped(self.b.select(Query("decision_disagreements", DISAGREEMENT_COLS,
                                                [("id", "eq", dis_id)], limit=1)))
        return rows[0] if rows else None

    def list_disagreements(self, page: Page, filters: list) -> list[dict]:
        ids = self.scoped_employee_ids()
        if not ids:
            return []
        return self.b.select(Query("decision_disagreements", DISAGREEMENT_COLS, [("employee_id", "in", ids), *filters],
                                   [(page.sort, page.desc), ("id", page.desc)], page.limit + 1, self._ks(page)))

    # ---- actions -----------------------------------------------------------------------------------
    def templates(self) -> list[dict]:
        return self.b.select(Query("security_action_templates", TEMPLATE_COLS, [], [("template_id", False)], 100))

    def action(self, action_id: str) -> dict | None:
        rows = self._scoped(self.b.select(Query("security_actions", ACTION_COLS, [("id", "eq", action_id)], limit=1)))
        return rows[0] if rows else None

    def list_actions(self, page: Page, filters: list) -> list[dict]:
        ids = self.scoped_employee_ids()
        if not ids:
            return []
        return self.b.select(Query("security_actions", ACTION_COLS, [("employee_id", "in", ids), *filters],
                                   [(page.sort, page.desc), ("id", page.desc)], page.limit + 1, self._ks(page)))

    # ---- candidates (not employee-scoped; readable by any AURA role) ---------------------------------
    def list_candidates(self, page: Page, filters: list) -> list[dict]:
        """Newest first; cursor = created_at of the last row (candidates are few and created seconds apart)."""
        f = list(filters) + ([("created_at", "lt", page.after[0])] if page.after else [])
        return self.b.select(Query("risk_config_candidates", CANDIDATE_LIST_COLS, f,
                                   [("created_at", True), ("candidate_version", True)], page.limit + 1))

    def candidate(self, version: str) -> dict | None:
        rows = self.b.select(Query("risk_config_candidates", CANDIDATE_DETAIL_COLS,
                                   [("candidate_version", "eq", version)], limit=1))
        return rows[0] if rows else None

    def candidate_reviews(self, version: str) -> list[dict]:
        return self.b.select(Query("candidate_reviews", CANDIDATE_REVIEW_COLS, [("candidate_version", "eq", version)],
                                   [("created_at", False), ("id", False)], 50))

    # ---- bounded bulk reads for analytics ------------------------------------------------------------
    def fetch_all(self, table: str, cols: tuple, filters: list, cap: int = 20000, key: str = "id") -> tuple[list, bool]:
        """Keyset-paged read of at most `cap` rows. Returns (rows, complete)."""
        out, after = [], None
        while len(out) < cap:
            n = min(1000, cap - len(out))
            rows = self.b.select(Query(table, cols, filters, [(key, False)], n,
                                       None if after is None else (key, False, after, after)))
            out += rows
            if len(rows) < n:
                return out, True
            after = rows[-1][key]
        return out, False
