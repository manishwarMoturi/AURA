"""
Temporal risk accumulation (Task 6).

For an employee's assessments in date order, with daily score D_t (0..100)
and actual elapsed calendar days dt since the previous assessment:

    a      = (A_prev / 100) * 2 ** (-dt / half_life)          # decay
    e      = gain * max(0, D_t - floor) / (100 - floor)        # new evidence
    A_t    = 100 * (1 - (1 - a) * (1 - e))                     # bounded in [0, 100]

* Bounded: a, e in [0, 1] so A_t stays in [0, 100]; growth saturates.
* Repeated moderate days accumulate; a single high day decays with the
  configured half-life (7 days initially).
* Days without an assessment (no activity, not assessed) add NO evidence
  and are not treated as confirmed-normal days. Only decay applies, using
  the real calendar gap.
* Only strictly earlier assessments are used (no look-ahead). A previous
  state from a different scoring version is not carried over: the chain
  restarts and the reset is reported.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date

import numpy as np


@dataclass
class TemporalState:
    scoring_version: str
    last_date: str          # ISO date of the last assessment that updated the state
    accumulated: float      # 0..100


def _d(x) -> date:
    return x if isinstance(x, date) else date.fromisoformat(str(x)[:10])


def step(prev: TemporalState | None, activity_date, daily_score: float | None, scoring_version: str,
         temporal_cfg: dict) -> tuple[float, dict]:
    h, floor, gain = temporal_cfg["half_life_days"], temporal_cfg["evidence_floor"], temporal_cfg["gain"]
    info = {"half_life_days": h, "evidence_floor": floor, "gain": gain, "reset": None, "elapsed_days": None}
    a = 0.0
    if prev is not None:
        if prev.scoring_version != scoring_version:
            info["reset"] = f"previous state belongs to scoring version {prev.scoring_version}; not carried over"
        else:
            dt = (_d(activity_date) - _d(prev.last_date)).days
            if dt <= 0:
                raise ValueError(f"temporal state from {prev.last_date} is not strictly before {activity_date} "
                                 "(future or same-day state would leak)")
            info["elapsed_days"] = dt
            if dt > temporal_cfg.get("max_gap_days", 10**6):
                info["note_gap"] = f"{dt} days since the previous assessment"
            a = (prev.accumulated / 100.0) * 2.0 ** (-dt / h)
    e = 0.0 if daily_score is None else gain * max(0.0, daily_score - floor) / (100.0 - floor)
    info["evidence_added"] = round(e, 6)
    info["decayed_prior"] = round(100 * a, 4)
    acc = 100.0 * (1.0 - (1.0 - a) * (1.0 - e))
    return float(np.clip(acc, 0.0, 100.0)), info


def accumulate_series(dates, daily, temporal_cfg: dict) -> np.ndarray:
    """Vectorised-per-employee variant for evaluation. `dates` sorted ISO
    strings; `daily` scores with NaN for not-assessed days (decay only).
    Uses exactly the same update as step()."""
    h, floor, gain = temporal_cfg["half_life_days"], temporal_cfg["evidence_floor"], temporal_cfg["gain"]
    ords = np.array([_d(x).toordinal() for x in dates])
    if len(ords) > 1 and (np.diff(ords) <= 0).any():
        raise ValueError("dates must be strictly increasing")
    out = np.empty(len(ords))
    a_prev, d_prev = None, None
    for i, (o, s) in enumerate(zip(ords, daily)):
        a = 0.0 if a_prev is None else (a_prev / 100.0) * 2.0 ** (-(o - d_prev) / h)
        e = 0.0 if np.isnan(s) else gain * max(0.0, s - floor) / (100.0 - floor)
        a_prev = 100.0 * (1.0 - (1.0 - a) * (1.0 - e))
        d_prev = o
        out[i] = a_prev
    return out
