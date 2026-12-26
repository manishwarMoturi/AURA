"""
The single learning-eligibility policy (Phase 9b), Python mirror of migration 009:
  aura_decision_label_at(alert, T)                 -> per-alert effective decision at T
  aura_decision_outstanding_at(decision, T)        -> two-person decision pending/disputed at T
  aura_employee_day_label_at(employee, day, T)     -> ONE sample per employee-day (this module's `employee_day_label`)

Feedback analytics, offline candidate generation and the simulated-feedback experiments call
`employee_day_labels`; similar-incident retrieval runs the SQL function. Equivalence of the two is tested in
scripts/validate_migrations_local.py (group 009) on scenario data, at many cutoffs.

Analyst feedback is reviewed human judgement, not ground truth. A label exists only for status 'eligible':
  no_alert               no alert existed for the employee-day at T
  outstanding_review     a two-person decision was pending or disputed at T   (unresolved -> never a label)
  no_effective_decision  alerts exist but none had an effective decision at T  (incl. suspended after reopening)
  partially_reviewed     some alerts of the day had no effective decision at T (unreviewed -> no negative label)
  needs_more_information an effective decision was NMI                         (never positive or negative)
  conflict               effective decisions on the day disagree (1 vs 0)      (excluded, reported)
  eligible               label 1 (true_positive) or 0 (false_positive / benign_explained)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Iterable

POLICY_VERSION = "feedback_eligibility_v1"
LABELS = {"true_positive": 1, "false_positive": 0, "benign_explained": 0, "needs_more_information": None}
EFFECTIVE_STATES = ("effective", "confirmed", "resolved")
STATUSES = ("eligible", "no_alert", "outstanding_review", "no_effective_decision", "partially_reviewed",
            "needs_more_information", "conflict")


@dataclass(frozen=True)
class Alert:
    id: str
    employee_id: str
    activity_date: date
    created_at: datetime


@dataclass(frozen=True)
class Decision:
    id: str
    alert_id: str
    decision_kind: str                 # routine | two_person
    state: str
    outcome: str
    reason_code: str
    rationale: str
    created_at: datetime
    state_changed_at: datetime
    effective_from: datetime | None
    effective_until: datetime | None
    # final position when the decision was resolved by a third reviewer
    resolution_id: str | None = None
    final_outcome: str | None = None
    final_reason_code: str | None = None
    final_rationale: str | None = None


@dataclass(frozen=True)
class DayLabel:
    employee_id: str
    activity_date: date
    status: str
    label: int | None
    outcome: str | None
    reason_code: str | None
    rationale: str | None
    decision_ids: tuple[str, ...]
    alert_ids: tuple[str, ...]
    n_alerts: int
    n_decided: int
    effective_from: datetime | None
    final_source: str | None
    policy_version: str = field(default=POLICY_VERSION)


def _latest_first(items, ts, ident):
    """SQL `order by effective_from desc, id` (uuid order == lowercase-hex string order); exact, no float keys."""
    return sorted(sorted(items, key=lambda x: str(ident(x))), key=ts, reverse=True)


def decision_label_at(decisions: Iterable[Decision], alert_id: str, at: datetime) -> dict | None:
    if at is None:
        return None
    cands = [d for d in decisions if d.alert_id == alert_id and d.effective_from is not None
             and d.effective_from < at and (d.effective_until is None or d.effective_until > at)]
    if not cands:
        return None
    d = _latest_first(cands, lambda x: x.effective_from, lambda x: x.id)[0]
    outcome = d.final_outcome if d.resolution_id else d.outcome
    return {"decision_id": d.id, "outcome": outcome,
            "reason_code": d.final_reason_code if d.resolution_id else d.reason_code,
            "rationale": d.final_rationale if d.resolution_id else d.rationale,
            "label": LABELS[outcome], "effective_from": d.effective_from,
            "final_source": "resolution" if d.resolution_id else
                            ("confirmation" if d.decision_kind == "two_person" else "routine")}


def decision_outstanding_at(d: Decision, at: datetime) -> bool:
    if d.decision_kind != "two_person" or at is None or not d.created_at < at:
        return False
    left = d.effective_from if d.effective_from is not None else (
        None if d.state in ("pending_confirmation", "disputed") else d.state_changed_at)
    return left is None or left > at


def employee_day_label(alerts: Iterable[Alert], decisions: Iterable[Decision], employee_id: str,
                       activity_date: date, at: datetime) -> DayLabel:
    decisions = list(decisions)
    al = sorted({a.id for a in alerts if a.employee_id == employee_id and a.activity_date == activity_date
                 and at is not None and a.created_at < at}, key=str)
    lbs = [lb for lb in (decision_label_at(decisions, a, at) for a in al) if lb is not None]
    lbs = _latest_first(lbs, lambda x: x["effective_from"], lambda x: x["decision_id"])
    outstanding = any(decision_outstanding_at(d, at) for d in decisions if d.alert_id in al)
    n_nmi = sum(1 for x in lbs if x["label"] is None)
    n_distinct = len({x["label"] for x in lbs if x["label"] is not None})
    if not al:
        status = "no_alert"
    elif outstanding:
        status = "outstanding_review"
    elif not lbs:
        status = "no_effective_decision"
    elif len(lbs) < len(al):
        status = "partially_reviewed"
    elif n_nmi:
        status = "needs_more_information"
    elif n_distinct > 1:
        status = "conflict"
    else:
        status = "eligible"
    top = lbs[0] if (lbs and status == "eligible") else None
    return DayLabel(employee_id, activity_date, status,
                    top["label"] if top else None, top["outcome"] if top else None,
                    top["reason_code"] if top else None, top["rationale"] if top else None,
                    tuple(x["decision_id"] for x in lbs), tuple(al), len(al), len(lbs),
                    top["effective_from"] if top else None, top["final_source"] if top else None)


def employee_day_labels(alerts: Iterable[Alert], decisions: Iterable[Decision], at: datetime,
                        days: Iterable[tuple[str, date]] | None = None) -> list[DayLabel]:
    """One DayLabel per employee-day (default: every employee-day that has an alert)."""
    alerts = list(alerts)
    decisions = list(decisions)
    keys = sorted(set(days) if days is not None else {(a.employee_id, a.activity_date) for a in alerts},
                  key=lambda k: (str(k[0]), k[1]))
    return [employee_day_label(alerts, decisions, e, d, at) for e, d in keys]


def training_samples(labels: Iterable[DayLabel]) -> list[DayLabel]:
    """Only eligible employee-days with a binary label (NMI, conflict, unresolved and partial days excluded)."""
    return [x for x in labels if x.status == "eligible" and x.label in (0, 1)]


def status_counts(labels: Iterable[DayLabel]) -> dict[str, int]:
    out = {s: 0 for s in STATUSES}
    for x in labels:
        out[x.status] += 1
    return out
