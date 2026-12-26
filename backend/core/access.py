"""
Application-layer authorisation for backend operations.

The backend talks to Supabase with the SECRET key (service_role), which
bypasses Row Level Security by design. Whenever the backend acts on behalf
of a human user it must therefore enforce that user's permissions itself.
`AccessContext` mirrors the SQL helpers in 003_security_policies.sql:

  aura_can_access_dataset      -> AccessContext.can_access_dataset
  aura_can_view_cross_employee -> AccessContext.can_view_cross_employee

The secret key must never be shipped to a browser or any client.
"""

from __future__ import annotations

from dataclasses import dataclass, field

DATA_ROLES = ("analyst", "senior_analyst", "admin")
ROLES = ("service", "analyst", "senior_analyst", "auditor", "admin")


class AccessDenied(PermissionError):
    pass


@dataclass(frozen=True)
class AccessContext:
    actor_id: str
    role: str
    allowed_source_datasets: frozenset = field(default_factory=frozenset)
    can_view_reviewed_incidents: bool = False

    def __post_init__(self):
        if self.role not in ROLES:
            raise ValueError(f"unknown role {self.role!r}")
        if self.can_view_reviewed_incidents and self.role not in ("senior_analyst", "admin", "service"):
            raise ValueError("cross-employee permission requires senior_analyst or admin")

    @classmethod
    def service(cls, actor_id: str = "aura-pipeline") -> "AccessContext":
        """The backend pipeline itself (batch ingestion / replay)."""
        return cls(actor_id=actor_id, role="service", can_view_reviewed_incidents=True)

    @classmethod
    def user(cls, actor_id: str, role: str, datasets, can_view_reviewed_incidents: bool = False) -> "AccessContext":
        return cls(actor_id, role, frozenset(datasets), can_view_reviewed_incidents)

    @property
    def is_service(self) -> bool:
        return self.role == "service"

    @property
    def audit_actor(self) -> str:
        return f"{self.role}:{self.actor_id}"

    def can_access_dataset(self, dataset: str) -> bool:
        return self.is_service or (self.role in DATA_ROLES and dataset in self.allowed_source_datasets)

    def can_view_cross_employee(self, dataset: str) -> bool:
        return self.is_service or (self.can_view_reviewed_incidents and self.role in ("senior_analyst", "admin")
                                   and dataset in self.allowed_source_datasets)

    def require_dataset(self, dataset: str) -> None:
        if not self.can_access_dataset(dataset):
            raise AccessDenied(f"{self.audit_actor} is not authorised for source dataset {dataset!r}")

    def require_scope(self, scope: str, dataset: str) -> None:
        self.require_dataset(dataset)
        if scope != "same_employee" and not self.can_view_cross_employee(dataset):
            raise AccessDenied(f"{self.audit_actor} may not use cross-employee retrieval ({scope})")
