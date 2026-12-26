"""Typed contracts for ATT&CK mappings and NIST recommendations."""

from __future__ import annotations

from dataclasses import dataclass

MAPPING_STATUSES = ("candidate_mapping", "context_only", "no_mapping")
EVIDENCE_STRENGTHS = ("none", "weak", "limited", "moderate")   # qualitative; never a probability

ATTACK_DISCLAIMER = ("Decision support only. An ATT&CK reference describes a behaviour that the recorded activity "
                     "resembles in part; it is not a finding that the technique occurred, that data left the "
                     "organisation, or that anyone acted with malicious intent.")
NIST_DISCLAIMER = ("Organisational control review only. A recommendation concerns the organisation's controls, "
                   "logging and procedures; it is not a finding about any employee and is never executed "
                   "automatically.")

FORBIDDEN_ACTION_PATTERNS = (
    r"terminat", r"dismiss", r"disciplin", r"\bfire\b", r"\bfired\b", r"punish", r"suspend", r"sanction",
    r"revok", r"surveil", r"covert", r"lock (?:the|their) account", r"confiscat", r"interrogat", r"\bguilt",
    r"malicious intent (?:is|was) (?:shown|established|proven)",
)


@dataclass(frozen=True)
class AttackMapping:
    technique_id: str
    technique_name: str
    tactics: tuple
    attack_version: str
    rule_id: str
    rule_version: str
    mapping_table_version: str
    status: str
    evidence_strength: str
    supporting_patterns: tuple           # pattern ids, e.g. ("P1", "P2")
    n_supporting_matches: int
    event_refs: tuple
    observed_behavior: tuple
    required_unobserved: tuple
    limitations: tuple
    reference_url: str
    phase: str
    post_assessment_context: bool
    disclaimer: str = ATTACK_DISCLAIMER


@dataclass(frozen=True)
class Recommendation:
    recommendation_id: str
    rule_version: str
    kb_version: str
    trigger: dict                        # {"type": "evidence"|"data_gap", "codes": [...], "patterns": [...], "refs": [...]}
    framework: str
    framework_version: str
    control_id: str
    official_text: str
    explanation: str
    organizational_action: str
    source_url: str
    limitations: tuple
    disclaimer: str = NIST_DISCLAIMER
