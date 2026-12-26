"""
Agent contracts (Phase 7a; SRS FR-16..FR-23, BR-02, BR-03).

Agents interpret evidence that the existing services already computed. Their
`signal_strength` is DESCRIPTIVE ONLY: it never enters risk_v1.0, never changes
a risk score, band or alert. A missing, cold-start or failed agent carries no
strength (None), which is never a zero-risk finding.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from types import MappingProxyType

AGENT_VERSION = "agent_v1.0"
AGENT_SCHEMA_VERSION = "agent_result_schema_v1"
CONSENSUS_VERSION = "consensus_v1.1"   # v1.1: completeness status, variations vs disagreements, engine domains
AGENT_NAMES = ("behavior", "device", "communication", "file_access")
AGENT_STATUSES = ("ok", "not_available", "insufficient_history", "failed")
DISCLAIMER = ("Decision support for a human analyst. These are statistical observations about recorded activity, "
              "not findings of intent or wrongdoing, and they must not be used on their own for employment, "
              "disciplinary or legal decisions.")


# ---------------------------------------------------------------------------
# Immutable shared context
# ---------------------------------------------------------------------------
def deep_freeze(obj):
    if isinstance(obj, dict):
        return MappingProxyType({k: deep_freeze(v) for k, v in obj.items()})
    if isinstance(obj, (list, tuple)):
        return tuple(deep_freeze(v) for v in obj)
    return obj


def thaw(obj):
    if isinstance(obj, (dict, MappingProxyType)):
        return {k: thaw(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [thaw(v) for v in obj]
    return obj


@dataclass(frozen=True)
class AgentContext:
    """Loaded once per employee-day and shared read-only by all four agents."""
    employee_id: str
    source_dataset: str
    activity_date: str
    day_type: str
    feature_extraction_version: str
    model_version: str
    scoring_version: str
    risk_assessment_id: str | None
    assessment: MappingProxyType          # read-only view of the stored risk_v1.0 assessment
    analysis: MappingProxyType            # BehavioralAnalysisService.analyze() output (frozen)
    band_basis: str | None
    cutoff_warnings: tuple = ()
    load_ms: float = 0.0


# ---------------------------------------------------------------------------
# Agent result
# ---------------------------------------------------------------------------
@dataclass
class AgentResult:
    agent: str
    status: str
    finding: str
    signal_strength: float | None = None
    agent_version: str = AGENT_VERSION
    schema_version: str = AGENT_SCHEMA_VERSION
    domains: tuple = ()
    facts: list = field(default_factory=list)            # typed facts (sanitizer input; numbers + vocabulary)
    gaps: list = field(default_factory=list)             # typed data gaps
    notable_metrics: list = field(default_factory=list)
    evidence_refs: dict = field(default_factory=dict)    # local CERT event ids (never sent externally)
    historical_context: dict = field(default_factory=dict)
    data_quality_warnings: list = field(default_factory=list)
    missing_information: list = field(default_factory=list)
    narrative: dict | None = None                        # validated structured explanation (template or LLM)
    llm: dict | None = None                              # provenance of `narrative`
    latency_ms: float = 0.0
    error: str | None = None
    disclaimer: str = DISCLAIMER

    def __post_init__(self):
        if self.agent not in AGENT_NAMES + ("consensus",):
            raise ValueError(f"unknown agent {self.agent!r}")
        if self.status not in AGENT_STATUSES:
            raise ValueError(f"invalid agent status {self.status!r}")
        if self.status != "ok" and self.signal_strength is not None:
            raise ValueError(f"{self.agent}: signal_strength must be None when status is {self.status!r} "
                             "(missing or failed is never a zero-risk finding)")
        if self.agent == "consensus" and self.signal_strength is not None:
            raise ValueError("consensus carries no signal strength")
        if self.signal_strength is not None:
            s = float(self.signal_strength)
            if not 0.0 <= s <= 1.0 or s != s:
                raise ValueError(f"{self.agent}: signal_strength {s} outside [0, 1]")
            self.signal_strength = round(s, 4)
        if not self.finding:
            raise ValueError(f"{self.agent}: a deterministic finding is always required")
        if self.disclaimer != DISCLAIMER:
            raise ValueError("the disclaimer is fixed and never generated")

    def to_dict(self) -> dict:
        return json.loads(json.dumps(asdict(self), default=str))

    def to_row(self, ctx: AgentContext, details: dict | None = None) -> dict:
        """agent_results row (migration 005)."""
        return {
            "risk_assessment_id": ctx.risk_assessment_id, "employee_id": ctx.employee_id,
            "activity_date": ctx.activity_date, "feature_extraction_version": ctx.feature_extraction_version,
            "model_version": ctx.model_version, "scoring_version": ctx.scoring_version,
            "result_kind": "consensus" if self.agent == "consensus" else "agent", "agent_name": self.agent,
            "agent_version": self.agent_version, "schema_version": self.schema_version, "status": self.status,
            "signal_strength": self.signal_strength, "finding": self.finding[:4000],
            "evidence": {"facts": self.facts, "event_refs": self.evidence_refs, "domains": list(self.domains),
                         "notable_metrics": self.notable_metrics},
            "historical_context": self.historical_context, "data_quality_warnings": self.data_quality_warnings,
            "missing_information": self.missing_information,
            "details": {**(details or {}), "narrative_provenance": self.llm, "error": self.error},
            "disclaimer": self.disclaimer, "latency_ms": round(self.latency_ms, 2),
        }
