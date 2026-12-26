"""
Empirical percentile normalisation (Task 4).

A mapping is fitted on NORMAL user-days of the tuning partition only. The
percentile p of a score is the mid-rank share of fitted normal values
below it (ties count half). The contribution is the upper tail of p:

    c = clip((p - tail_start) / (1 - tail_start), 0, 1)

so typical days contribute a valid 0.0 and only unusually high scores
contribute. A percentile is NOT a probability of malicious intent.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np

N_KNOTS = 2001


@dataclass
class PercentileMap:
    source: str
    fitted_on: str
    n_fit: int
    knots_value: list       # monotone non-decreasing score values
    knots_pct: list         # matching mid-rank percentiles in [0, 1]

    @classmethod
    def fit(cls, values, source: str, fitted_on: str) -> "PercentileMap":
        v = np.sort(np.asarray(values, dtype=np.float64))
        v = v[np.isfinite(v)]
        if len(v) < 100:
            raise ValueError(f"need at least 100 normal values to fit {source}, got {len(v)}")
        qs = np.unique(np.quantile(v, np.linspace(0, 1, N_KNOTS)))
        lo = np.searchsorted(v, qs, side="left")
        hi = np.searchsorted(v, qs, side="right")
        pct = (lo + hi) / 2.0 / len(v)           # mid-rank
        return cls(source, fitted_on, int(len(v)), [float(x) for x in qs], [float(x) for x in pct])

    def percentile(self, x):
        x = np.asarray(x, dtype=np.float64)
        kv, kp = np.asarray(self.knots_value), np.asarray(self.knots_pct)
        p = np.interp(x, kv, kp, left=0.0, right=1.0)
        return np.clip(p, 0.0, 1.0)


def tail_contribution(p, tail_start: float):
    if not 0.0 <= tail_start < 1.0:
        raise ValueError("tail_start must be in [0, 1)")
    p = np.asarray(p, dtype=np.float64)
    return np.clip((p - tail_start) / (1.0 - tail_start), 0.0, 1.0)


@dataclass
class NormalizationTables:
    version: str
    maps: dict              # source -> PercentileMap

    def to_json(self) -> dict:
        return {"version": self.version,
                "note": "Empirical percentiles among normal tuning user-days. Not probabilities.",
                "maps": {k: vars(m) for k, m in self.maps.items()}}

    def save(self, path: Path) -> str:
        path.parent.mkdir(parents=True, exist_ok=True)
        txt = json.dumps(self.to_json(), indent=1)
        path.write_text(txt, encoding="utf-8")
        return hashlib.sha256(txt.encode("utf-8")).hexdigest()

    @classmethod
    def load(cls, path: Path, expected_sha256: str | None = None) -> "NormalizationTables":
        txt = Path(path).read_text(encoding="utf-8")
        if expected_sha256 and hashlib.sha256(txt.encode("utf-8")).hexdigest() != expected_sha256:
            raise ValueError(f"normalization artifact {path} does not match the configured sha256")
        d = json.loads(txt)
        return cls(d["version"], {k: PercentileMap(**m) for k, m in d["maps"].items()})
