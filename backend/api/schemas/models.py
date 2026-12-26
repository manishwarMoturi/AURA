"""Pydantic v2 request/response models. Outputs drop any field not declared here (allow-list); inputs
reject unknown fields (no mass assignment). Examples are synthetic, never CERT records."""

from __future__ import annotations

from datetime import date, datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

RISK_DISCLAIMER = ("Decision support only. Risk scores and bands prioritise human review; they are not "
                   "probabilities of malicious intent and must not be used for automated employment or "
                   "disciplinary decisions.")
ATTACK_DISCLAIMER = ("A candidate ATT&CK mapping is behavioural context grounded in observed events, not a "
                     "finding that the technique was used. Temporal association is not causation.")
EMPLOYEE_CODE = r"^[A-Z]{3}\d{4}$"


class Out(BaseModel):
    model_config = ConfigDict(extra="ignore", from_attributes=True)


class In(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Problem(Out):
    type: str
    title: str
    status: int
    code: str
    detail: str
    instance: str | None = None
    request_id: str | None = None
    reason: str | None = None
    errors: list[dict] | None = None


class Health(Out):
    status: Literal["ok", "degraded"]
    version: str
    checks: dict[str, str] = {}


class Me(Out):
    user_id: UUID
    role: Literal["analyst", "senior_analyst", "auditor", "admin"]
    datasets: list[str]
    can_view_reviewed_incidents: bool
    permissions: list[str]
    permission_cache_ttl_sec: int


class LatestRisk(Out):
    risk_assessment_id: UUID
    activity_date: date
    daily_score: float | None
    accumulated_score: float | None
    risk_band: Literal["low", "medium", "high", "critical"] | None
    assessment_status: Literal["complete", "incomplete", "not_assessed"]


class Employee(Out):
    id: UUID
    source_dataset: str
    source_user_id: str
    department: str | None = None
    role: str | None = None
    business_unit: str | None = None
    functional_unit: str | None = None
    team: str | None = None
    is_active: bool | None = None
    latest_risk: LatestRisk | None = Field(None, description="Latest assessment for the current scoring version "
                                           "(greatest activity_date). null = no assessment, never 'low'.")


class EmployeePage(Out):
    items: list[Employee]
    next_cursor: str | None
    limit: int


class DailyActivity(Out):
    id: int
    activity_date: date
    feature_extraction_version: str
    activity_present: bool | None = None
    completeness_status: str | None = None
    data_completeness: dict | None = None
    features: dict[str, float | int | None]
    email_evidence: dict | None = None
    file_evidence: dict | None = None
    compatibility_warnings: list[str] = []


class Baseline(Out):
    id: int
    baseline_date: date
    window_days: int
    day_scope: str | None = None
    n_observations: int
    min_required: int | None = None
    status: str
    history_start: date | None = None
    history_end: date | None = None
    feature_means: dict | None = None
    feature_stds: dict | None = None
    feature_medians: dict | None = None
    feature_mads: dict | None = None
    robust_stats: dict | None = None
    baseline_version: str
    feature_extraction_version: str


class RiskSummary(Out):
    id: UUID
    employee_id: UUID
    activity_date: date
    daily_score: float | None
    accumulated_score: float | None
    risk_band: Literal["low", "medium", "high", "critical"] | None
    assessment_status: Literal["complete", "incomplete", "not_assessed"]
    coverage: float | None = None
    scoring_version: str
    model_version: str
    feature_extraction_version: str
    baseline_version: str
    detection_id: UUID | None = None


class RiskPage(Out):
    items: list[RiskSummary]
    next_cursor: str | None
    limit: int
    disclaimer: str = RISK_DISCLAIMER


class RiskDetail(RiskSummary):
    contributions: Any = None
    corroboration: Any = None
    temporal: Any = None
    supporting_evidence: Any = None
    data_quality_warnings: Any = None
    band_basis: str | None = None
    disclaimer: str = RISK_DISCLAIMER


class Detection(Out):
    id: UUID
    employee_id: UUID
    activity_date: date
    xgboost_score: float | None
    classification: str
    threshold_value: float | None
    threshold_version: str
    model_version: str
    isolation_forest_score: float | None = Field(None, description="Experimental; weight 0 in risk_v1.0.")
    shap_explanations: Any = None
    behavioral_deviations: Any = None
    data_quality_warnings: Any = None
    feature_extraction_version: str
    baseline_version: str | None = None
    disclaimer: str = ("XGBoost scores are uncalibrated classifier outputs compared with a stored threshold; "
                       "SHAP values describe model attribution, not proof of intent.")


class AgentResult(Out):
    id: UUID
    agent_name: str
    agent_version: str
    result_kind: str
    status: str
    signal_strength: float | None = None
    finding: str
    evidence: Any = None
    historical_context: Any = None
    missing_information: Any = None
    data_quality_warnings: Any = None
    details: Any = None
    disclaimer: str
    schema_version: str


class AgentBundle(Out):
    risk_assessment_id: UUID
    agents: list[AgentResult]
    consensus: AgentResult | None
    note: str = "Agent findings describe changes from the employee's own history; they never modify risk scores."


class Alert(Out):
    id: UUID
    employee_id: UUID
    detection_id: UUID
    status: Literal["open", "under_review", "closed_benign", "closed_policy_violation", "escalated", "dismissed"]
    alert_source: str
    risk_score: float | None = None
    risk_assessment_id: UUID | None = None
    risk_scoring_version: str | None = None
    created_at: datetime
    updated_at: datetime
    etag: str


class AlertPage(Out):
    items: list[Alert]
    next_cursor: str | None
    limit: int


class AlertDetail(Alert):
    supporting_evidence: Any = None
    allowed_transitions: list[str] = Field(..., description="Direct status changes (open / under_review only).")
    decision_targets: list[str] = Field([], description="Statuses reachable only through a structured decision.")
    disclaimer: str = RISK_DISCLAIMER


class StatusChange(In):
    status: Literal["open", "under_review", "closed_benign", "closed_policy_violation", "escalated", "dismissed"]
    model_config = ConfigDict(extra="forbid", json_schema_extra={"examples": [{"status": "under_review"}]})


class FeedbackIn(In):
    review_outcome: Literal["true_positive", "false_positive", "benign_explained", "needs_more_information"]
    review_notes: str | None = Field(None, max_length=4000)
    model_config = ConfigDict(extra="forbid", json_schema_extra={
        "examples": [{"review_outcome": "benign_explained", "review_notes": "Synthetic example note."}]})


class Feedback(Out):
    id: UUID
    alert_id: UUID
    analyst_id: str
    review_outcome: str
    review_notes: str | None = None
    reviewed_at: datetime


class DashboardSummary(Out):
    scope: dict
    employees: int
    employee_days_with_features: int
    assessed_employee_days: int
    unassessed_employee_days: int
    assessment_status: dict[str, int]
    risk_bands: dict[str, int]
    detections: int
    ml_flags: int
    alerts_unique: int
    alerts_by_source: dict[str, int]
    alerts_by_status: dict[str, int]
    versions: dict
    definitions: dict[str, str]
    cached: bool
    disclaimer: str = RISK_DISCLAIMER


class TrendPoint(Out):
    activity_date: date
    low: int = 0
    medium: int = 0
    high: int = 0
    critical: int = 0
    no_band: int = 0
    incomplete: int = 0
    not_assessed: int = 0


class Trends(Out):
    date_from: date
    date_to: date
    points: list[TrendPoint]
    disclaimer: str = RISK_DISCLAIMER


class InvestigationIn(In):
    employee_code: str = Field(pattern=EMPLOYEE_CODE)
    activity_date: date
    mode: Literal["detection_time", "retrospective"] = "detection_time"
    days_before: int = Field(3, ge=0, le=29)
    days_after: int = Field(3, ge=0, le=29)
    item_limit: int = Field(500, ge=0, le=5000)
    source_dataset: str = "cert_r4.2"
    model_config = ConfigDict(extra="forbid", json_schema_extra={"examples": [
        {"employee_code": "SYN0001", "activity_date": "2010-01-06", "mode": "retrospective",
         "days_before": 3, "days_after": 3}]})


class Mapping(Out):
    technique_id: str
    technique_name: str
    tactics: list[str] = []
    attack_version: str
    mapping_rule_id: str
    mapping_rule_version: str
    mapping_table_version: str | None = None
    status: Literal["candidate_mapping", "context_only", "no_mapping"]
    evidence_strength: str | None = None
    supporting_patterns: list[str] = []
    event_refs: list[str] = []
    observed_behavior: list[str] = []
    required_unobserved: list[str] = []
    limitations: list[str] = []
    reference_url: str
    phase: str
    post_assessment_context: bool
    disclaimer: str = ATTACK_DISCLAIMER


class Recommendation(Out):
    recommendation_id: str
    rule_version: str
    kb_version: str
    framework: str
    framework_version: str
    control_id: str
    official_text: str
    trigger: dict = Field(description="What triggered the recommendation: type (evidence|data_gap), codes, patterns, refs")
    explanation: str
    organizational_action: str
    source_url: str
    limitations: list[str] = []
    disclaimer: str


class Investigation(Out):
    timeline_id: UUID | None
    timeline_key: str
    employee_code: str
    activity_date: date
    mode: str
    window_start: date
    window_end: date
    cutoff: datetime
    versions: dict
    n_items: int
    items: list[dict]
    items_truncated: bool
    patterns: list[dict]
    stats: dict
    warnings: list[str]
    attack_mappings: list[Mapping]
    recommendations: list[Recommendation]
    post_assessment_items: int
    persisted: bool | None = None
    disclaimer: str
    attack_disclaimer: str = ATTACK_DISCLAIMER
    latency_ms: float | None = None


class StoredTimeline(Out):
    id: UUID
    employee_id: UUID
    source_dataset: str
    activity_date: date
    mode: str
    window_start: date
    window_end: date
    cutoff: datetime
    timeline_key: str
    versions: dict
    n_items: int
    items: list[dict]
    patterns: list[dict]
    warnings: list[str] = []
    bundle: dict
    disclaimer: str


class PersistResult(Out):
    timeline_id: UUID
    timeline_created: bool
    mappings_created: int
    recommendations_created: int
    expected_mappings: int
    expected_recommendations: int
    complete: bool


class EvidenceIn(In):
    employee_code: str = Field(pattern=EMPLOYEE_CODE)
    timeline_key: str = Field(pattern=r"^[0-9a-f]{64}$")
    ref: str = Field(max_length=80)


class AuditEntry(Out):
    id: int
    actor: str
    action: str
    resource_type: str
    resource_id: str | None = None
    created_at: datetime


class AuditPage(Out):
    items: list[AuditEntry]
    next_cursor: str | None
    limit: int


class UserAccessIn(In):
    role: Literal["analyst", "senior_analyst", "auditor", "admin"]
    datasets: list[str] = Field(default_factory=list, max_length=20)
    can_view_reviewed_incidents: bool = False


class UserAccess(Out):
    user_id: UUID
    role: str
    datasets: list[str]
    can_view_reviewed_incidents: bool


class TechniqueOut(Out):
    technique_id: str
    name: str
    url: str
    tactics: list[str]
    is_subtechnique: bool
    revoked: bool
    deprecated: bool
    revoked_by: str | None = None
    description: str
    attack_version: str


class NistEntryOut(Out):
    entry_id: str
    framework: str
    framework_version: str
    identifier: str
    official_text: str
    official_text_kind: str | None = None
    source_url: str
    kb_version: str


# =====================================================================================================
# Phase 9b: human-centered review (migration 009). Requests are validated here first (policy.py rules);
# the database RPCs enforce the same rules again and are the final authority.
# =====================================================================================================
Outcome = Literal["true_positive", "false_positive", "benign_explained", "needs_more_information"]
Target = Literal["closed_benign", "closed_policy_violation", "escalated", "dismissed"]
DECISION_DISCLAIMER = ("A decision records an analyst's judgement of reviewed ACTIVITY. It is not a decision about "
                       "a person and triggers no employment, disciplinary or enforcement action.")
REF_TYPES = Literal["risk_assessment", "detection", "daily_features", "agent_result", "investigation_timeline",
                    "attack_mapping", "security_recommendation", "behavioral_baseline"]
ID_RX = r"^[A-Za-z0-9_.:-]{1,80}$"


class EvidenceRef(In):
    type: REF_TYPES
    id: str = Field(..., pattern=ID_RX)


class StatusChangeV2(In):
    """Only open / under_review: every other status is reached through a structured decision."""
    status: Literal["open", "under_review", "closed_benign", "closed_policy_violation", "escalated", "dismissed"]
    rationale: str | None = Field(None, max_length=4000,
                                  description="Required (20-4000 chars) when reopening or de-escalating.")
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, json_schema_extra={
        "examples": [{"status": "under_review"},
                     {"status": "under_review", "rationale": "Reopened: new context about the synthetic example."}]})


class DecisionIn(In):
    outcome: Outcome
    reason_code: str = Field(..., min_length=2, max_length=64)
    rationale: str = Field(..., min_length=20, max_length=4000)
    target_status: Target | None = None
    evidence_refs: list[EvidenceRef] = Field(default_factory=list, max_length=50)
    supersedes: UUID | None = Field(None, description="The alert's current decision id when correcting it, or the "
                                                      "pending decision id when its proposer edits it.")
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, json_schema_extra={"examples": [
        {"outcome": "benign_explained", "reason_code": "legitimate_project_work", "target_status": "closed_benign",
         "rationale": "Synthetic example: activity matches the documented project schedule.",
         "evidence_refs": [{"type": "risk_assessment", "id": "00000000-0000-0000-0000-000000000001"}]}]})


class ReviewIn(In):
    verdict: Literal["confirm", "reject", "disagree"]
    reason_code: str = Field(..., min_length=2, max_length=64)
    rationale: str = Field(..., min_length=20, max_length=4000)
    alternative_outcome: Outcome | None = None
    alternative_target: Target | None = None


class ResolutionIn(In):
    final_outcome: Outcome
    final_target: Target | None = None
    reason_code: str = Field(..., min_length=2, max_length=64)
    rationale: str = Field(..., min_length=20, max_length=4000)


class RationaleIn(In):
    rationale: str = Field(..., min_length=20, max_length=4000)


class ActionIn(In):
    template_id: str = Field(..., pattern=r"^TPL-[A-Z][A-Z-]{2,40}$")
    recommendation_row_id: UUID | None = None
    notes: str | None = Field(None, max_length=1000)


class ActionDecisionIn(In):
    expected_status: Literal["proposed", "approved"]
    new_status: Literal["approved", "rejected", "completed", "cancelled"]
    rationale: str = Field(..., min_length=10, max_length=2000)


class CandidateReviewIn(In):
    decision: Literal["approve_for_release_consideration", "reject"]
    rationale: str = Field(..., min_length=20, max_length=4000)


class RpcResult(Out):
    """Result of a workflow RPC (fields depend on the operation)."""
    model_config = ConfigDict(extra="allow")
    replayed: bool | None = None
    alert_status: str | None = None
    alert_updated_at: datetime | None = None
    etag: str | None = None
    disclaimer: str = DECISION_DISCLAIMER


class Decision(Out):
    id: UUID
    alert_id: UUID
    employee_id: UUID
    source_dataset: str
    risk_assessment_id: UUID | None = None
    scoring_version: str | None = None
    outcome: str
    reason_code: str
    rationale: str
    target_status: str | None = None
    decision_kind: Literal["routine", "two_person"]
    alert_status_at_submit: str
    evidence_refs: list[dict] = []
    evidence_sha256: str
    content_hash: str
    supersedes_id: UUID | None = None
    retires_decision_id: UUID | None = None
    superseded_by: UUID | None = None
    proposed_by: UUID
    proposer_role: str
    state: str
    state_changed_at: datetime
    effective_from: datetime | None = None
    effective_until: datetime | None = None
    created_at: datetime
    in_force: bool = Field(False, description="True only for effective / confirmed / resolved decisions. A pending "
                                              "decision is never a completed decision.")


class DecisionReview(Out):
    id: UUID
    decision_id: UUID
    reviewer_id: UUID
    reviewer_role: str
    verdict: str
    reason_code: str
    rationale: str
    decision_hash: str
    evidence_sha256: str
    created_at: datetime


class DecisionEvent(Out):
    id: int
    decision_id: UUID
    event: str
    actor_id: UUID
    actor_role: str
    rationale: str | None = None
    details: Any = None
    created_at: datetime


class Disagreement(Out):
    id: UUID
    decision_id: UUID
    review_id: UUID
    employee_id: UUID
    alert_id: UUID
    proposer_id: UUID
    reviewer_id: UUID
    proposed_outcome: str
    proposed_target: str | None = None
    reviewer_outcome: str
    reviewer_target: str | None = None
    reviewer_reason: str
    reason: str
    evidence_sha256: str
    status: Literal["open", "resolved", "voided"]
    resolution_id: UUID | None = None
    created_at: datetime


class Resolution(Out):
    id: UUID
    disagreement_id: UUID
    resolver_id: UUID
    resolver_role: str
    final_outcome: str
    final_target: str | None = None
    reason_code: str
    rationale: str
    created_at: datetime


class DecisionDetail(Decision):
    reviews: list[DecisionReview] = []
    events: list[DecisionEvent] = []
    disagreement: Disagreement | None = None
    resolution: Resolution | None = None
    etag: str
    disclaimer: str = DECISION_DISCLAIMER


class DecisionPage(Out):
    items: list[Decision]
    next_cursor: str | None
    limit: int
    disclaimer: str = DECISION_DISCLAIMER


class DisagreementPage(Out):
    items: list[Disagreement]
    next_cursor: str | None
    limit: int


class StatusEvent(Out):
    id: int
    alert_id: UUID
    from_status: str
    to_status: str
    actor_id: UUID
    actor_role: str
    via: str
    decision_id: UUID | None = None
    rationale: str | None = None
    created_at: datetime


class UrgentRequest(Out):
    id: UUID
    alert_id: UUID
    decision_id: UUID | None = None
    requested_by: UUID
    rationale: str
    created_at: datetime


class AlertHistory(Out):
    alert_id: UUID
    decisions: list[Decision]
    status_events: list[StatusEvent]
    urgent_requests: list[UrgentRequest]
    disclaimer: str = DECISION_DISCLAIMER


class ActionTemplate(Out):
    template_id: str
    category: str
    title: str
    description: str
    recommendation_ids: list[str] = []
    requires_recommendation: bool
    template_version: str


class SecurityAction(Out):
    id: UUID
    alert_id: UUID
    employee_id: UUID
    template_id: str
    template_version: str
    recommendation_row_id: UUID | None = None
    recommendation_id: str | None = None
    framework: str | None = None
    control_id: str | None = None
    timeline_id: UUID | None = None
    timeline_mode: str | None = None
    notes: str | None = None
    proposed_by: UUID
    status: Literal["proposed", "approved", "rejected", "completed", "cancelled"]
    decided_by: UUID | None = None
    decision_rationale: str | None = None
    decided_at: datetime | None = None
    completion_reported_by: UUID | None = None
    completion_note: str | None = None
    completed_at: datetime | None = None
    cancelled_by: UUID | None = None
    cancellation_rationale: str | None = None
    cancelled_at: datetime | None = None
    verification_status: Literal["reported_not_verified"]
    created_at: datetime
    updated_at: datetime
    note: str = ("Advisory only. AURA executes nothing; 'completed' is reported by a person and is not "
                 "independently verified.")


class ActionPage(Out):
    items: list[SecurityAction]
    next_cursor: str | None
    limit: int


class QueuePage(Out):
    queue: str
    definition: str
    items: list[dict]
    next_cursor: str | None
    limit: int


class SimilarIncident(Out):
    memory_id: int
    employee_id: UUID
    source_user_id: str | None = Field(None, description="Withheld (null) unless the caller holds cross-employee "
                                                         "retrieval permission.")
    activity_date: date
    summary: str
    review_outcome: str
    label: int | None = None
    reason_code: str | None = None
    rationale_excerpt: str | None = None
    final_source: str | None = None
    effective_from: datetime | None = None
    is_later_context: bool
    similarity: float
    same_employee: bool


class SimilarIncidents(Out):
    alert_id: UUID
    scope: Literal["same_employee", "cross_employee"]
    feedback_cutoff: str
    policy_version: str
    items: list[SimilarIncident]
    limitations: list[str]


class Candidate(Out):
    candidate_version: str
    parent_version: str
    config_sha256: str
    changes: Any
    justification: Any
    feedback_source: Literal["simulated_offline", "operational"]
    eligible_feedback_count: int
    feedback_cutoff: datetime
    partition_version: str
    evaluation_passed: bool
    recommendation: Literal["do_not_promote", "research_only", "eligible_for_review"]
    limitations: list[Any]
    created_at: datetime


class CandidateDetail(Candidate):
    config: Any
    evaluation: Any
    evaluation_sha256: str
    evaluation_criteria: Any
    provenance: Any
    reviews: list[dict] = []
    review_status: str
    etag: str
    note: str = ("Candidates are reviewed only. Phase 9b cannot publish or activate a scoring configuration; "
                 "risk_v1.0 remains the operational configuration.")


class CandidatePage(Out):
    items: list[Candidate]
    next_cursor: str | None
    limit: int


class FeedbackAnalytics(Out):
    model_config = ConfigDict(extra="allow")
    policy_version: str
    as_of: datetime
    scope: dict
    caveats: list[str]


# =====================================================================================================
# Phase 10A+ dashboard contracts (G1-G5, G7)
# =====================================================================================================
AGENT_FINDING_DISCLAIMER = ("An agent finding is a descriptive signal about one behavioural domain on one employee-day. "
                            "Signal strength is not a risk score, not a probability and not evidence of intent; it "
                            "never changes the stored risk assessment.")
Domain = Literal["behavior", "device", "communication", "file_access"]
Band = Literal["low", "medium", "high", "critical"]


class StatusTotals(Out):
    finding: int = Field(description="status ok AND signal_strength > 0")
    no_finding: int = Field(description="status ok AND signal_strength = 0 (assessed, nothing notable)")
    invalid_evidence: int = Field(description="status ok AND signal_strength null: no assessable signal; never "
                                              "treated as 0, a finding or a no-finding")
    insufficient_history: int
    not_available: int = Field(description="evidence stream unavailable: never counted as a zero finding")
    failed: int
    total: int


class ConsensusTotals(Out):
    assessed: int = Field(description="status ok (consensus never carries a strength)")
    insufficient_history: int
    not_available: int
    failed: int
    total: int


class AgentFindingItem(Out):
    id: UUID = Field(description="agent_results.id (one bubble = one stored agent finding)")
    risk_assessment_id: UUID
    employee_id: UUID
    employee_code: str | None
    activity_date: date
    domain: Domain
    signal_strength: float = Field(ge=0, le=1)
    agent_version: str
    risk_band: Band | None = Field(description="Band of the linked risk_v1.0 assessment; null = not assessed")
    assessment_status: Literal["complete", "incomplete", "not_assessed"] | None


class AgentFindings(Out):
    scope: dict
    definitions: dict[str, str]
    scope_totals: dict[str, StatusTotals] = Field(description="Whole caller scope (datasets + date range), the four "
                                                              "domains, before domain/employee/band/strength filters")
    consensus_totals: ConsensusTotals = Field(description="Consensus rows in the same scope (consensus has no strength)")
    matching_totals: dict[str, StatusTotals] = Field(description="After ALL filters except min_strength")
    matching_findings: int = Field(description="Findings matching every filter (the bubble population)")
    displayed: int = Field(description="Findings in this page")
    items: list[AgentFindingItem]
    next_cursor: str | None
    limit: int
    dedup: dict
    versions: dict
    cached: bool
    disclaimer: str = AGENT_FINDING_DISCLAIMER


class AgentTrendPoint(Out):
    period_start: date
    period_end: date
    risk_assessments: int
    assessed_employee_days: int = Field(description="Risk assessments with status complete or incomplete")
    assessment_status: dict[str, int]
    findings: dict[str, int]
    employee_days_with_findings: int
    agent_results_insufficient_history: int
    agent_results_unavailable_or_failed: int
    agent_results_invalid_evidence: int


class AgentTrends(Out):
    scope: dict
    bucket: Literal["day", "week"]
    definitions: dict[str, str]
    points: list[AgentTrendPoint]
    periods_without_data: list[date] = Field(description="Periods inside the range with no stored assessment; "
                                                         "render as gaps, never as zero")
    cached: bool
    disclaimer: str = AGENT_FINDING_DISCLAIMER


class InvestigationSummary(Out):
    id: UUID
    employee_id: UUID
    employee_code: str | None
    source_dataset: str
    activity_date: date
    mode: Literal["detection_time", "retrospective"]
    includes_post_assessment_evidence: bool
    window_start: datetime | date | str
    window_end: datetime | date | str
    cutoff: datetime | str | None
    risk_assessment_id: UUID | None
    alert_id: UUID | None
    n_items: int
    pattern_count: int
    attack_mapping_counts: dict[str, int]
    recommendation_count: int
    recommendation_frameworks: dict[str, int]
    stream_coverage: dict[str, str]
    versions: dict[str, str | None]
    created_at: datetime


class InvestigationPage(Out):
    items: list[InvestigationSummary]
    next_cursor: str | None
    limit: int
    note: str = ("Stored investigation metadata only; items, raw events and evidence are served by "
                 "GET /investigations/{id} under the same authorisation.")


class QueueCount(Out):
    queue: str
    definition: str
    status: Literal["ok", "unavailable"]
    count: int | None = Field(description="null when unavailable (schema not ready or query failed); never 0")


class QueueSummary(Out):
    role: str
    queues: list[QueueCount]
    note: str = "Only queues your role may open are listed; counts respect dataset scope and independence rules."


class FrameworkSummary(Out):
    scope: dict
    definitions: dict[str, str]
    investigations: dict
    attack: dict
    nist: dict
    versions: dict
    limitations: list[str]
    cached: bool
    disclaimer: str = ATTACK_DISCLAIMER


class EvalMetrics(Out):
    """Allow-listed numeric metrics of one evaluated configuration. Unknown keys are dropped by the router."""
    model_config = ConfigDict(extra="forbid")
    precision: float | None = None
    recall: float | None = None
    f1: float | None = None
    pr_auc: float | None = None
    roc_auc: float | None = None
    fpr: float | None = None
    fpr_normal_users: float | None = None
    normal_alerts_per_1000: float | None = None
    insider_users_detected: int | None = None
    alerts: int | None = None
    tp: int | None = None
    fp: int | None = None


class EvaluationOut(Out):
    model_config = ConfigDict(extra="forbid")
    partition: str | None
    seeds: list[int]
    baseline: EvalMetrics
    candidate: EvalMetrics
    criteria_results: dict[str, bool | float | int]


class ProvenanceOut(Out):
    model_config = ConfigDict(extra="forbid")
    script_name: str | None = Field(description="File name only; directories are never returned")
    script_sha256: str | None
    dataset_manifest_sha256: str | None
    seed: int | None


class CandidateEvaluation(Out):
    model_config = ConfigDict(extra="forbid")
    candidate_version: str
    baseline_version: str
    config_sha256: str
    evaluation_sha256: str
    feedback_source: Literal["simulated_offline", "operational"]
    eligible_feedback_count: int
    feedback_cutoff: datetime
    partition_version: str
    evaluation_criteria: dict[str, bool | float | int]
    evaluation: EvaluationOut
    evaluation_passed: bool
    recommendation: Literal["do_not_promote", "research_only", "eligible_for_review"]
    review_status: str
    provenance: ProvenanceOut
    limitations: list[str]
    withheld_fields: list[str] = Field(description="Names of stored fields not served (allow-list), for transparency")
    activation: Literal["not_supported"] = "not_supported"
    noise_experiment: dict = {"served": False,
                              "reason": "The offline feedback-noise experiment is a research artefact "
                                        "(reports/feedback_noise_experiment.csv) and is not served by the API."}
    note: str = ("Evaluation of a review-only candidate. Phase 9b/10A+ cannot publish or activate a scoring "
                 "configuration; risk_v1.0 remains operational.")
