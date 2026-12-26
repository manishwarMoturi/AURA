"""Alert review workflow.

Statuses are exactly those of the 001 check constraint (no new values). Migration 008 enforces the
transition table below in the database. Migration 009 (Phase 9b) removes the direct UPDATE path entirely:
* only `open` and `under_review` can be set directly, through the RPC `aura_change_alert_status`
  (reopening or de-escalating needs a senior analyst and a written rationale, and suspends the decision in force);
* every closing, dismissing or escalating transition happens only as the effect of a structured decision
  (`aura_submit_decision`, confirmed by an independent senior when it is consequential).

A status describes the review of ACTIVITY, never a decision about a person: `closed_policy_violation`
records that the reviewed activity breached a policy; it is not a disciplinary outcome.
"""

from __future__ import annotations

STATUSES = ("open", "under_review", "closed_benign", "closed_policy_violation", "escalated", "dismissed")
CLOSED = ("closed_benign", "closed_policy_violation", "dismissed")
TRANSITIONS = {
    "open": ("under_review", "dismissed"),
    "under_review": ("open", "escalated", "closed_benign", "closed_policy_violation", "dismissed"),
    "escalated": ("under_review", "closed_benign", "closed_policy_violation"),
    "closed_benign": ("under_review",),
    "closed_policy_violation": ("under_review",),
    "dismissed": ("under_review",),
}
REOPEN_ROLES = ("senior_analyst", "admin")          # reopening a closed alert / de-escalating
DIRECT = ("open", "under_review")                     # the only statuses settable without a decision
SENIOR_FROM = CLOSED + ("escalated",)                 # leaving these needs a senior analyst + rationale


def allowed(current: str, role: str) -> list[str]:
    """Direct status changes this role may request (009). Other targets need a structured decision."""
    out = [t for t in TRANSITIONS.get(current, ()) if t in DIRECT]
    if current in SENIOR_FROM and role not in REOPEN_ROLES:
        out = []
    return out


def decision_targets(current: str) -> list[str]:
    """Statuses reachable from `current` only through a structured decision."""
    return [t for t in TRANSITIONS.get(current, ()) if t not in DIRECT] if current in ("open", "under_review",
                                                                                         "escalated") else []


def check(current: str, new: str, role: str) -> str | None:
    """None if allowed, else a problem code."""
    if new == current:
        return "status_unchanged"
    if new not in DIRECT:
        return "structured_decision_required"
    if new not in TRANSITIONS.get(current, ()):
        return "transition_not_allowed"
    if current in SENIOR_FROM and role not in REOPEN_ROLES:
        return "reopen_requires_senior_analyst"
    return None


def etag(alert: dict) -> str:
    return f'"{alert["updated_at"]}"'


def parse_if_match(value: str | None) -> str | None:
    if not value:
        return None
    v = value.strip()
    if v.startswith("W/"):
        return None                       # weak validators are not accepted for writes
    if len(v) >= 2 and v[0] == v[-1] == '"':
        v = v[1:-1]
    return v if 10 <= len(v) <= 64 else None
