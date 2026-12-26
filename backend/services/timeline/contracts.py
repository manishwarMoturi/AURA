"""
Typed contracts for Phase 8 timelines (all frozen dataclasses).

Relationship vocabulary (every derived item states which one applies):
  observed                      the source record itself states it
                                (e.g. "file copy to removable media" is the documented
                                meaning of every file.csv row)
  paired_by_rule                two observed records joined by a documented pairing rule
                                (logon->logoff, connect->disconnect on the same computer)
  temporal_containment          an event falls inside a paired interval on the same computer
  inferred_temporal_association two events are close in time; nothing links them causally
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime

RELATIONS = ("observed", "paired_by_rule", "temporal_containment", "inferred_temporal_association")
PHASES = ("lookback", "before", "assessed_day", "after")
ITEM_KINDS = ("logon_session", "usb_window", "file_copy", "email", "email_burst", "web_block",
              "orphan_logoff", "orphan_disconnect")

DISCLAIMER = ("Decision support only. A timeline shows recorded activity and documented temporal relationships; "
              "it does not establish intent, wrongdoing or that any data left the organisation.")


@dataclass(frozen=True)
class NormalizedEvent:
    source_dataset: str
    source_stream: str
    source_event_id: str
    source_row: int
    employee_id: str                     # source user id (namespaced by source_dataset)
    timestamp: datetime                  # naive; timezone unknown (see TIMEZONE_NOTE)
    computer_id: str | None
    event_type: str                      # logon | device | file | email | http
    action: str
    source: str | None
    destination: str | None
    metadata: dict
    provenance: dict
    normalization_version: str
    data_quality_warnings: tuple = ()

    @property
    def ref(self) -> str:
        return f"{self.source_stream}:{self.source_event_id}"


@dataclass(frozen=True)
class TimelineItem:
    item_id: str
    kind: str
    start: datetime | None               # None only when the opening record is unobserved
    end: datetime | None                 # None = open / unobserved end
    computer_id: str | None
    relation: str
    phase: str
    after_hours: bool
    weekend: bool
    crosses_midnight: bool
    summary: dict                        # typed counts / flags only
    refs: tuple                          # capped source refs "stream:event_id"
    n_refs_total: int
    warnings: tuple = ()
    post_assessment_context: bool = False


@dataclass(frozen=True)
class PatternMatch:
    pattern_id: str
    pattern_version: str
    description: str
    start: datetime
    end: datetime
    item_ids: tuple
    refs: tuple
    parameters: dict
    matched_conditions: tuple
    missing_conditions: tuple
    relation: str
    limitations: tuple
    phase: str
    post_assessment_context: bool


@dataclass(frozen=True)
class Timeline:
    source_dataset: str
    employee_source_id: str
    assessed_date: date
    mode: str
    window_start: date                   # inclusive
    window_end: date                     # inclusive
    cutoff: datetime                     # events with timestamp < cutoff are eligible
    versions: dict
    items: tuple
    patterns: tuple
    warnings: tuple
    stats: dict
    timeline_key: str
    disclaimer: str = DISCLAIMER
    latency_ms: float | None = None
    extra: dict = field(default_factory=dict)
