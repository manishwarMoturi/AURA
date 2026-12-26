"""Human-centered review policy: the single Python statement of the 009 decision rules.

The database (proposed migration 009) enforces the same rules in `aura_reason_code_valid`,
`aura_decision_kind` and `aura_transition_allowed`; `scripts/validate_migrations_local.py` checks that the
SQL and this module agree on every combination, so the API's early validation can never drift from the
database's final enforcement.

Vocabulary
* outcome        - the analyst's judgement of the reviewed ACTIVITY (001 values, unchanged)
* target status  - the alert workflow status the decision should lead to (or None: record only)
* decision kind  - 'routine' (one analyst, effective immediately) or 'two_person' (pending until a
                   different senior analyst / admin confirms the exact decision)

A decision describes the review of activity. It is never a decision about a person, and nothing here
triggers an employment, disciplinary or enforcement action.
"""

from __future__ import annotations

OUTCOMES = ("true_positive", "false_positive", "benign_explained", "needs_more_information")

REASON_CODES: dict[str, tuple[str, ...]] = {
    "true_positive": ("policy_violation_confirmed", "data_handling_breach", "unauthorized_device_use",
                      "corroborated_multi_source", "other"),
    "false_positive": ("expected_job_duty", "scheduled_maintenance", "known_business_process", "data_quality_issue",
                       "model_feature_artifact", "duplicate_alert", "other"),
    "benign_explained": ("approved_exception", "travel_or_shift_change", "legitimate_project_work",
                         "onboarding_or_role_change", "other"),
    "needs_more_information": ("insufficient_evidence", "missing_data_stream", "awaiting_context",
                               "requires_senior_review", "other"),
}
REVIEW_REASON_CODES = {
    "confirm": ("evidence_supports_decision", "other"),
    "reject": ("evidence_insufficient", "rationale_incomplete", "procedural_issue", "other"),
}
TARGETS = (None, "closed_benign", "closed_policy_violation", "escalated", "dismissed")
CONSEQUENTIAL_TARGETS = ("escalated", "closed_policy_violation")
REVIEWER_ROLES = ("senior_analyst", "admin")
DATA_ROLES = ("analyst", "senior_analyst", "admin")
RATIONALE_MIN, RATIONALE_MAX = 20, 4000

ACTION_CATEGORIES = ("policy_review", "logging_improvement", "dlp_coverage_review", "evidence_preservation",
                     "incident_triage", "awareness_training", "correlation_review", "feature_mapping_validation")
# migration 009 security_action_templates (action_templates_v1): template -> NIST recommendation ids
ACTION_TEMPLATES = {
    "TPL-MEDIA-POLICY-REVIEW": ("REC-MEDIA-POLICY",), "TPL-DEVICE-LOGGING": ("REC-DEVICE-LOGGING",),
    "TPL-AUDIT-COVERAGE": ("REC-AUDIT-COVERAGE",), "TPL-TIMESTAMPS": ("REC-TIMESTAMPS",),
    "TPL-DLP-REVIEW": ("REC-DLP-COVERAGE",), "TPL-TRIAGE": ("REC-TRIAGE",), "TPL-PRESERVE": ("REC-PRESERVE",),
    "TPL-CORRELATE": ("REC-CORRELATE",), "TPL-FEATURE-MAPPING": ("REC-FEATURE-MAPPING",), "TPL-AWARENESS": (),
}
ACTION_TRANSITIONS = {"proposed": ("approved", "rejected", "cancelled"), "approved": ("completed", "cancelled")}

DECISION_STATES = ("effective", "pending_confirmation", "confirmed", "rejected", "disputed", "resolved",
                   "superseded", "withdrawn", "suspended", "stale")
EFFECTIVE_STATES = ("effective", "confirmed", "resolved")      # a decision whose outcome is in force


def reason_code_valid(outcome: str | None, code: str | None) -> bool:
    return code in REASON_CODES.get(outcome or "", ())


def decision_kind(outcome: str | None, target: str | None) -> str | None:
    if outcome == "true_positive" and target in CONSEQUENTIAL_TARGETS:
        return "two_person"
    if outcome == "needs_more_information" and target == "escalated":
        return "two_person"
    if outcome == "needs_more_information" and target is None:
        return "routine"
    if outcome in ("false_positive", "benign_explained") and target in (None, "closed_benign", "dismissed"):
        return "routine"
    return None


def rationale_ok(text: str | None, lo: int = RATIONALE_MIN, hi: int = RATIONALE_MAX) -> bool:
    return text is not None and lo <= len(text.strip()) <= hi


def allowed_targets(outcome: str) -> list[str | None]:
    return [t for t in TARGETS if decision_kind(outcome, t) is not None]
