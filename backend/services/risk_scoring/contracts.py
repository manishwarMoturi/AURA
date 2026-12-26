"""
Contribution contract shared by the deterministic signal adapters and,
later, the LangGraph agents (SRS FR-20, BR-02, BR-03, NFR-17).

A contribution is an analytical signal, never a determination about a
person. A missing or failed source is reported as such: its contribution
is None, which stays distinct from a valid 0.0.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

CONTRIBUTION_STATUSES = ("ok", "not_available", "insufficient_history", "failed")
ASSESSMENT_STATUSES = ("complete", "incomplete", "not_assessed")
BANDS = ("low", "medium", "high", "critical")

# Evidence domains used to track overlap between sources (Task 5).
DOMAINS = ("logon", "device", "http", "email", "file")


@dataclass
class Contribution:
    source: str
    source_version: str
    status: str
    contribution: float | None = None        # 0..1, only when status == "ok"
    confidence: float | None = None          # only if the source provides a meaningful one
    finding: str = ""
    evidence_refs: dict = field(default_factory=dict)
    evidence_domains: tuple = ()             # domains whose data drove this contribution
    data_quality_warnings: list = field(default_factory=list)
    details: dict = field(default_factory=dict)

    def __post_init__(self):
        if self.status not in CONTRIBUTION_STATUSES:
            raise ValueError(f"invalid contribution status {self.status!r}")
        if self.status == "ok":
            if self.contribution is None:
                raise ValueError(f"{self.source}: status ok requires a contribution value")
            c = float(self.contribution)
            if not 0.0 <= c <= 1.0 or c != c:
                raise ValueError(f"{self.source}: contribution {c} outside [0, 1]")
            self.contribution = c
        elif self.contribution is not None:
            raise ValueError(f"{self.source}: contribution must be None when status is {self.status!r} "
                             "(a missing source is never converted to zero)")
        if self.confidence is not None and not 0.0 <= float(self.confidence) <= 1.0:
            raise ValueError(f"{self.source}: confidence outside [0, 1]")
        bad = [d for d in self.evidence_domains if d not in DOMAINS]
        if bad:
            raise ValueError(f"{self.source}: unknown evidence domains {bad}")
        self.evidence_domains = tuple(sorted(set(self.evidence_domains)))

    @property
    def available(self) -> bool:
        return self.status == "ok"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["evidence_domains"] = list(self.evidence_domains)
        return d


@dataclass
class RiskAssessment:
    employee_id: str | None
    activity_date: str
    scoring_version: str
    status: str                                   # complete | incomplete | not_assessed
    daily_score: float | None                     # 0..100
    accumulated_score: float | None               # 0..100
    band: str | None                              # low..critical, or None
    band_basis: str
    coverage: float                               # share of REQUIRED source weight available
    contributions: list                           # [Contribution.to_dict()]
    corroboration: dict
    temporal: dict
    warnings: list
    versions: dict
    disclaimer: str = ("A risk score prioritises human review. It is not a probability of malicious intent, "
                       "not evidence of wrongdoing, and must not drive employment or disciplinary decisions.")

    def __post_init__(self):
        if self.status not in ASSESSMENT_STATUSES:
            raise ValueError(f"invalid assessment status {self.status!r}")
        if self.band is not None and self.band not in BANDS:
            raise ValueError(f"invalid band {self.band!r}")
        if self.status == "not_assessed" and (self.daily_score is not None or self.band is not None):
            raise ValueError("not_assessed carries no score and no band")
        for s in (self.daily_score, self.accumulated_score):
            if s is not None and not 0.0 <= s <= 100.0:
                raise ValueError("scores must lie in [0, 100]")
        if self.status == "incomplete" and self.band == "low":
            raise ValueError("an incomplete assessment may not be presented as low risk")

    def to_dict(self) -> dict:
        return asdict(self)
