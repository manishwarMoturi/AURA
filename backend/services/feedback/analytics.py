"""Feedback analytics (Phase 9b, policy feedback_eligibility_v1).

One pure function, `compute_analytics`, over rows the caller is allowed to see. The API passes rows read
with the user's own token (RLS + dataset scope); offline reports pass simulated rows. Learning labels come
only from `eligibility.employee_day_labels` (the Python mirror of aura_employee_day_label_at), so analytics,
retrieval and candidate generation share one policy.

Reporting rules
* Rates whose denominator is zero are reported as null with `no_data`, never as 0.
* Confirmation and agreement rates describe how reviewers judged each other's proposals. They are NOT model or
  detection accuracy: there is no ground truth in operational feedback.
* No analyst is ranked or scored. Reviewer statistics are reported as the distribution of workload shares
  (relevant to the learning pipeline's per-reviewer cap), without identities.
* Nothing here infers anything about an employee's intent.
"""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from datetime import date, datetime, timezone

from backend.services.feedback import eligibility as E
from backend.services.feedback.policy import DECISION_STATES, OUTCOMES

POLICY_VERSION = E.POLICY_VERSION
IN_FORCE = ("effective", "confirmed", "resolved")
CAVEATS = [
    "Analyst feedback is reviewed human judgement, not ground truth; confirmation and agreement rates are not "
    "detection accuracy.",
    "Coverage describes which alerts were reviewed; unreviewed alerts are never counted as negatives.",
    "Rates with a zero denominator are null (no_data), not zero.",
    "Reviewer statistics are workload shares without identities; they are not performance scores.",
    "No statistic here is evidence about any employee's intent.",
]


def _ts(v) -> datetime | None:
    if v is None or isinstance(v, datetime):
        return v
    s = str(v).replace("Z", "+00:00")
    return datetime.fromisoformat(s)


def _day(v) -> date:
    return v if isinstance(v, date) and not isinstance(v, datetime) else date.fromisoformat(str(v)[:10])


def _rate(num: int, den: int) -> dict:
    return {"value": round(num / den, 4), "numerator": num, "denominator": den} if den else \
        {"value": None, "numerator": num, "denominator": 0, "no_data": True}


def _dist_hours(vals: list[float]) -> dict:
    if not vals:
        return {"n": 0, "median_hours": None, "p90_hours": None, "no_data": True}
    v = sorted(vals)
    p90 = v[min(len(v) - 1, int(round(0.9 * (len(v) - 1))))]
    return {"n": len(v), "median_hours": round(statistics.median(v), 2), "p90_hours": round(p90, 2)}


def to_decision(d: dict, res_by_decision: dict) -> E.Decision:
    r = res_by_decision.get(str(d["id"]))
    return E.Decision(id=str(d["id"]), alert_id=str(d["alert_id"]), decision_kind=d["decision_kind"], state=d["state"],
                      outcome=d["outcome"], reason_code=d["reason_code"], rationale=d.get("rationale") or "",
                      created_at=_ts(d["created_at"]), state_changed_at=_ts(d["state_changed_at"]),
                      effective_from=_ts(d.get("effective_from")), effective_until=_ts(d.get("effective_until")),
                      resolution_id=str(r["id"]) if r else None, final_outcome=r["final_outcome"] if r else None,
                      final_reason_code=r["reason_code"] if r else None, final_rationale=r["rationale"] if r else None)


def resolutions_by_decision(disagreements: list[dict], resolutions: list[dict]) -> dict:
    res = {str(r["id"]): r for r in resolutions}
    out = {}
    for dd in disagreements:
        if dd.get("status") == "resolved" and dd.get("resolution_id") and str(dd["resolution_id"]) in res:
            out[str(dd["decision_id"])] = res[str(dd["resolution_id"])]
    return out


def compute_analytics(*, alerts: list[dict], activity_date_by_alert: dict, band_by_alert: dict,
                      dataset_by_employee: dict, decisions: list[dict], reviews: list[dict],
                      disagreements: list[dict], resolutions: list[dict], actions: list[dict],
                      urgent_requests: list[dict] | None = None, templates: list[dict] | None = None,
                      as_of: datetime | None = None, complete: bool = True) -> dict:
    as_of = as_of or datetime.now(timezone.utc)
    rbd = resolutions_by_decision(disagreements, resolutions)
    E_alerts = [E.Alert(str(a["id"]), str(a["employee_id"]), _day(activity_date_by_alert[str(a["id"])]),
                        _ts(a["created_at"])) for a in alerts if str(a["id"]) in activity_date_by_alert]
    E_dec = [to_decision(d, rbd) for d in decisions]
    alert_ids = {str(a["id"]) for a in alerts}

    # ---- decisions and alerts -------------------------------------------------------------------
    states = Counter(d["state"] for d in decisions)
    in_force_now = {}
    for d in E_dec:
        lb = None
        if d.alert_id not in in_force_now:
            lb = E.decision_label_at(E_dec, d.alert_id, as_of)
            in_force_now[d.alert_id] = lb
    reviewed = {a for a, lb in in_force_now.items() if lb is not None}
    any_decision = {str(d["alert_id"]) for d in decisions}
    outcome_dist = Counter(lb["outcome"] for lb in in_force_now.values() if lb)
    reason_dist: dict = defaultdict(Counter)
    for lb in in_force_now.values():
        if lb:
            reason_dist[lb["outcome"]][lb["reason_code"]] += 1

    # ---- eligibility (one sample per employee-day) ------------------------------------------------
    labels = E.employee_day_labels(E_alerts, E_dec, as_of)
    sc = E.status_counts(labels)
    samples = E.training_samples(labels)

    # ---- two-person workflow ----------------------------------------------------------------------
    verdicts = Counter(r["verdict"] for r in reviews)
    dis_status = Counter(dd["status"] for dd in disagreements)
    sided = Counter()
    dis_by_id = {str(dd["id"]): dd for dd in disagreements}
    for r in resolutions:
        dd = dis_by_id.get(str(r["disagreement_id"]))
        if not dd:
            continue
        pos = (r["final_outcome"], r.get("final_target"))
        if pos == (dd["proposed_outcome"], dd.get("proposed_target")):
            sided["proposer_position"] += 1
        elif pos == (dd["reviewer_outcome"], dd.get("reviewer_target")):
            sided["reviewer_position"] += 1
        else:
            sided["third_position"] += 1

    # ---- turnaround -------------------------------------------------------------------------------
    created = {str(a["id"]): _ts(a["created_at"]) for a in alerts}
    first_eff = {}
    for d in E_dec:
        if d.effective_from and (d.alert_id not in first_eff or d.effective_from < first_eff[d.alert_id]):
            first_eff[d.alert_id] = d.effective_from
    alert_to_decision = [(first_eff[a] - created[a]).total_seconds() / 3600 for a in first_eff if a in created]
    two_person = [(d.effective_from - d.created_at).total_seconds() / 3600 for d in E_dec
                  if d.decision_kind == "two_person" and d.effective_from]

    # ---- coverage by dataset / month / band -------------------------------------------------------
    def coverage(keyf):
        agg: dict = defaultdict(lambda: [0, 0])
        for a in alerts:
            k = keyf(a)
            agg[k][0] += 1
            agg[k][1] += str(a["id"]) in reviewed
        return {str(k): {"alerts": n, "reviewed": r, "coverage": _rate(r, n)["value"]} for k, (n, r) in
                sorted(agg.items(), key=lambda kv: str(kv[0]))}

    # ---- reviewer workload shares (no identities, no scores) ---------------------------------------
    contrib = Counter(str(d["proposed_by"]) for d in decisions if d["state"] in IN_FORCE)
    total_c = sum(contrib.values())
    shares = sorted((c / total_c for c in contrib.values()), reverse=True) if total_c else []

    # ---- advisory actions -------------------------------------------------------------------------
    cat = {t["template_id"]: t["category"] for t in (templates or [])}
    act_status = Counter(a["status"] for a in actions)
    act_cat = Counter(cat.get(a["template_id"], "unknown") for a in actions)
    decide_h = [(_ts(a["decided_at"]) - _ts(a["created_at"])).total_seconds() / 3600 for a in actions
                if a.get("decided_at")]

    n_alerts = len(alerts)
    return {
        "policy_version": POLICY_VERSION, "as_of": as_of, "complete": complete,
        "scope": {"alerts": n_alerts, "datasets": sorted({dataset_by_employee.get(str(a["employee_id"]), "?")
                                                          for a in alerts})},
        "alerts": {"total": n_alerts, "reviewed_in_force": len(reviewed & alert_ids),
                   "with_any_decision": len(any_decision & alert_ids),
                   "never_reviewed": n_alerts - len(any_decision & alert_ids),
                   "review_coverage": _rate(len(reviewed & alert_ids), n_alerts),
                   "status": dict(Counter(a["status"] for a in alerts))},
        "decisions": {"total": len(decisions), "by_state": {s: states.get(s, 0) for s in DECISION_STATES},
                      "by_kind": dict(Counter(d["decision_kind"] for d in decisions)),
                      "pending_confirmation": states.get("pending_confirmation", 0),
                      "unresolved_disagreements": dis_status.get("open", 0)},
        "outcomes_in_force": {o: outcome_dist.get(o, 0) for o in OUTCOMES},
        "reason_codes_in_force": {o: dict(c) for o, c in reason_dist.items()},
        "false_positive_reasons": dict(reason_dist.get("false_positive", Counter())),
        "learning_eligibility": {"unit": "employee-day", "status_counts": sc,
                                 "eligible_positive": sum(1 for x in samples if x.label == 1),
                                 "eligible_negative": sum(1 for x in samples if x.label == 0),
                                 "needs_more_information": sc["needs_more_information"],
                                 "conflicting": sc["conflict"], "partially_reviewed": sc["partially_reviewed"]},
        "two_person_review": {"verdicts": {v: verdicts.get(v, 0) for v in ("confirm", "reject", "disagree")},
                              "confirmation_rate": _rate(verdicts.get("confirm", 0), sum(verdicts.values())),
                              "disagreement_rate": _rate(verdicts.get("disagree", 0), sum(verdicts.values())),
                              "disagreements": {s: dis_status.get(s, 0) for s in ("open", "resolved", "voided")},
                              "resolutions_sided_with": dict(sided),
                              "note": "Agreement between reviewers, not accuracy."},
        "turnaround": {"alert_created_to_first_decision_in_force": _dist_hours(alert_to_decision),
                       "two_person_proposal_to_confirmation": _dist_hours(two_person)},
        "coverage": {"by_dataset": coverage(lambda a: dataset_by_employee.get(str(a["employee_id"]), "?")),
                     "by_activity_month": coverage(lambda a: str(activity_date_by_alert.get(str(a["id"]), "?"))[:7]),
                     "by_risk_band": coverage(lambda a: band_by_alert.get(str(a["id"])) or "no_linked_assessment")},
        "reviewer_workload": {"distinct_proposers_in_force": len(contrib),
                              "largest_share": round(shares[0], 4) if shares else None,
                              "shares_sorted": [round(x, 4) for x in shares],
                              "note": "Workload distribution only; no identities and no performance ranking."},
        "advisory_actions": {"total": len(actions),
                             "by_status": {s: act_status.get(s, 0) for s in ("proposed", "approved", "rejected",
                                                                             "completed", "cancelled")},
                             "by_category": dict(act_cat),
                             "proposal_to_decision": _dist_hours(decide_h),
                             "verification": "completion is reported by people and not independently verified"},
        "urgent_review_requests": len(urgent_requests or []),
        "caveats": CAVEATS,
    }
