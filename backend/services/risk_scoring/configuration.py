"""
Versioned, declarative scoring configuration (Tasks 5-7, SRS FR-12/FR-14).

A configuration is immutable once published: any change produces a new
`scoring_version`. Validation rejects inconsistent settings rather than
guessing. Analyst feedback never changes a configuration automatically
(BR-04).
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

AGGREGATION_METHODS = ("weighted_mean_corroboration", "noisy_or", "max_corroboration_bonus")
BAND_BASES = ("daily", "accumulated", "max")
KNOWN_SOURCES = ("xgboost", "ueba", "isolation_forest", "semantic_reviewed")

# UEBA metric -> correlated group (one value per group: no double counting)
UEBA_GROUPS = {
    "logon_count": "logon_volume",
    "after_hours_logon": "after_hours_logon",
    "weekend_logon": "weekend_activity",
    "distinct_pcs": "distinct_pcs",
    "usb_connect": "usb",
    "usb_connect_after_hours": "usb",
    "http_visits": "web_volume",
    "http_job_sites": "job_sites",
    "emails_sent": "email_volume",
    "after_hours_email_count": "email_volume",
    "external_recipient_count": "external_email",
    "new_external_domain_count": "external_email",
    "removable_media_file_copies": "removable_media",
}
GROUP_DOMAIN = {
    "logon_volume": "logon", "after_hours_logon": "logon", "weekend_activity": "logon", "distinct_pcs": "logon",
    "usb": "device", "web_volume": "http", "job_sites": "http", "email_volume": "email",
    "external_email": "email", "removable_media": "file",
}
UEBA_GROUP_NAMES = tuple(dict.fromkeys(UEBA_GROUPS.values()))


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class ScoringConfig:
    scoring_version: str
    aggregation_method: str
    sources: dict                 # name -> {weight, required, cutoff}
    normalization: dict           # {artifact, version, sha256, tail_start: {source: x}}
    ueba: dict                    # {group_weights, k, ordinary_groups, ordinary_only_cap}
    corroboration: dict           # {require_for_high, extreme_single_source, non_redundant_required, max_bonus}
    coverage: dict                # {min_required_coverage}
    bands: dict                   # {medium, high, critical} on 0..100
    band_basis: str
    temporal: dict                # {half_life_days, evidence_floor, gain, max_gap_days}
    bands_accumulated: dict | None = None   # {medium, high} on the accumulated score (basis accumulated/max)
    provenance: dict = field(default_factory=dict)

    # ------------------------------------------------------------------
    def __post_init__(self):
        errs = []
        if not self.scoring_version:
            errs.append("scoring_version required")
        if self.aggregation_method not in AGGREGATION_METHODS:
            errs.append(f"aggregation_method must be one of {AGGREGATION_METHODS}")
        unknown = set(self.sources) - set(KNOWN_SOURCES)
        if unknown:
            errs.append(f"unknown sources {sorted(unknown)}")
        for name, s in self.sources.items():
            w = s.get("weight")
            if not isinstance(w, (int, float)) or w < 0:
                errs.append(f"{name}.weight must be >= 0")
            if not isinstance(s.get("required"), bool):
                errs.append(f"{name}.required must be boolean")
            if not 0 <= s.get("cutoff", -1) <= 1:
                errs.append(f"{name}.cutoff must be in [0, 1]")
            if s.get("required") and not w:
                errs.append(f"required source {name} must have a positive weight")
        if not any(s.get("required") for s in self.sources.values()):
            errs.append("at least one source must be required")
        if not 0 < self.coverage.get("min_required_coverage", 0) <= 1:
            errs.append("coverage.min_required_coverage must be in (0, 1]")
        b = self.bands
        try:
            if not 0 < b["medium"] < b["high"] < b["critical"] <= 100:
                errs.append("bands must satisfy 0 < medium < high < critical <= 100")
        except KeyError:
            errs.append("bands need medium, high and critical")
        if self.band_basis not in BAND_BASES:
            errs.append(f"band_basis must be one of {BAND_BASES}")
        if self.band_basis in ("accumulated", "max"):
            ba = self.bands_accumulated or {}
            if not (0 < ba.get("medium", 0) < ba.get("high", 0) <= 100):
                errs.append("bands_accumulated must satisfy 0 < medium < high <= 100 for this band_basis")
        t = self.temporal
        if not t.get("half_life_days", 0) > 0:
            errs.append("temporal.half_life_days must be > 0")
        if not 0 <= t.get("evidence_floor", -1) < 100:
            errs.append("temporal.evidence_floor must be in [0, 100)")
        if not 0 < t.get("gain", 0) <= 1:
            errs.append("temporal.gain must be in (0, 1]")
        u = self.ueba
        if not u.get("k", 0) > 0:
            errs.append("ueba.k must be > 0")
        if set(u.get("group_weights", {})) - set(UEBA_GROUP_NAMES):
            errs.append("ueba.group_weights has unknown groups")
        if any(w < 0 for w in u.get("group_weights", {}).values()):
            errs.append("ueba.group_weights must be >= 0")
        if not 0 < u.get("ordinary_only_cap", 0) <= 1:
            errs.append("ueba.ordinary_only_cap must be in (0, 1]")
        c = self.corroboration
        if not 0 < c.get("extreme_single_source", 0) <= 1:
            errs.append("corroboration.extreme_single_source must be in (0, 1]")
        if not 0 <= c.get("max_bonus", -1) <= 1:
            errs.append("corroboration.max_bonus must be in [0, 1]")
        for src, ts in self.normalization.get("tail_start", {}).items():
            if not 0 <= ts < 1:
                errs.append(f"normalization.tail_start.{src} must be in [0, 1)")
        if errs:
            raise ConfigError("; ".join(errs))

    # ------------------------------------------------------------------
    def weight(self, source: str) -> float:
        return float(self.sources.get(source, {}).get("weight", 0.0))

    def required_sources(self) -> list:
        return [s for s, v in self.sources.items() if v["required"]]

    def to_json(self) -> dict:
        return {k: copy.deepcopy(getattr(self, k)) for k in self.__dataclass_fields__}

    def content_sha256(self) -> str:
        d = self.to_json()
        d.pop("provenance", None)
        return hashlib.sha256(json.dumps(d, sort_keys=True).encode("utf-8")).hexdigest()

    def derive(self, scoring_version: str, **changes) -> "ScoringConfig":
        """A NEW configuration (new version); the original is never mutated."""
        d = self.to_json()
        d.update(copy.deepcopy(changes))
        d["scoring_version"] = scoring_version
        return ScoringConfig(**d)

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_json(), indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> "ScoringConfig":
        return cls(**json.loads(Path(path).read_text(encoding="utf-8")))
