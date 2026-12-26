"""
Synthetic unit tests for temporal risk accumulation (Task 6): bounds,
decay by real calendar days, accumulation of repeated moderate days,
saturation, missing days, no look-ahead, version reset, and equivalence
of the per-assessment step() with the evaluation's accumulate_series().
"""

from __future__ import annotations

import numpy as np

from risk_test_common import Recorder, check, expect_raises, signal, synthetic_config, synthetic_norm, ueba_json  # noqa: E402
from backend.services.risk_scoring.engine import RiskScoringEngine  # noqa: E402
from backend.services.risk_scoring.temporal import TemporalState, accumulate_series, step  # noqa: E402

R = Recorder("risk_temporal_unit")
T = {"half_life_days": 7.0, "evidence_floor": 20.0, "gain": 1.0, "max_gap_days": 30}


@R.test("decay halves the accumulated risk after exactly one half-life (calendar days)")
def _():
    acc, info = step(TemporalState("v", "2010-03-01", 80.0), "2010-03-08", None, "v", T)
    check(abs(acc - 40.0) < 1e-9 and info["elapsed_days"] == 7, (acc, info))


@R.test("accumulated score stays within [0, 100] and saturates instead of growing without bound")
def _():
    rng = np.random.default_rng(3)
    dates = [f"2010-{1 + i // 28:02d}-{1 + i % 28:02d}" for i in range(300)]
    a = accumulate_series(dates, rng.uniform(0, 100, 300), T)
    check(a.min() >= 0 and a.max() <= 100, (a.min(), a.max()))
    a2 = accumulate_series(dates[:50], np.full(50, 100.0), T)
    check(a2.max() == 100.0)


@R.test("repeated moderate days accumulate above any single moderate day")
def _():
    dates = [f"2010-04-{d:02d}" for d in range(1, 8)]
    a = accumulate_series(dates, np.full(7, 45.0), T)
    single = (45.0 - 20.0) / 80.0 * 100
    check(a[0] == single and a[-1] > 2 * single and np.all(np.diff(a) > 0), a)


@R.test("days below the evidence floor add nothing; a single high day decays over the following week")
def _():
    a = accumulate_series(["2010-05-01", "2010-05-02", "2010-05-09"], np.array([100.0, 10.0, 10.0]), T)
    check(a[0] == 100.0 and a[1] < 100.0 and abs(a[2] - 100 * 2 ** (-8 / 7)) < 1e-9, a)


@R.test("missing calendar days (no activity) only decay; they are not treated as normal evidence")
def _():
    with_gap = accumulate_series(["2010-06-01", "2010-06-15"], np.array([80.0, np.nan]), T)
    check(abs(with_gap[1] - with_gap[0] * 2 ** (-14 / 7)) < 1e-9, with_gap)
    nan_day = accumulate_series(["2010-06-01", "2010-06-02"], np.array([80.0, np.nan]), T)
    zero_day = accumulate_series(["2010-06-01", "2010-06-02"], np.array([80.0, 0.0]), T)
    check(nan_day[1] == zero_day[1], "a not-assessed day and a zero-evidence day both only decay")


@R.test("no look-ahead: a state dated on or after the assessed day is rejected")
def _():
    expect_raises(ValueError, lambda: step(TemporalState("v", "2010-07-02", 50.0), "2010-07-01", 10.0, "v", T),
                  "leak")
    expect_raises(ValueError, lambda: step(TemporalState("v", "2010-07-01", 50.0), "2010-07-01", 10.0, "v", T))
    expect_raises(ValueError, lambda: accumulate_series(["2010-07-02", "2010-07-01"], np.array([1.0, 1.0]), T))


@R.test("a state from another scoring version is not carried over (reset reported)")
def _():
    acc, info = step(TemporalState("risk_v0", "2010-08-01", 90.0), "2010-08-02", None, "risk_v1", T)
    check(acc == 0.0 and info["reset"] and "risk_v0" in info["reset"], (acc, info))


@R.test("step() and accumulate_series() give identical results (single implementation of the formula)")
def _():
    rng = np.random.default_rng(5)
    dates = sorted({f"2010-{m:02d}-{d:02d}" for m, d in zip(rng.integers(1, 12, 80), rng.integers(1, 28, 80))})
    daily = rng.uniform(0, 100, len(dates))
    daily[rng.random(len(dates)) < 0.2] = np.nan
    ser = accumulate_series(dates, daily, T)
    prev, out = None, []
    for d, s in zip(dates, daily):
        acc, _ = step(prev, d, None if np.isnan(s) else float(s), "v", T)
        prev = TemporalState("v", d, acc)
        out.append(acc)
    check(np.max(np.abs(np.array(out) - ser)) < 1e-9)


@R.test("half-life is configurable: shorter half-life forgets faster")
def _():
    d, s = ["2010-09-01", "2010-09-08"], np.array([90.0, np.nan])
    a3 = accumulate_series(d, s, T | {"half_life_days": 3.0})[1]
    a14 = accumulate_series(d, s, T | {"half_life_days": 14.0})[1]
    check(a3 < accumulate_series(d, s, T)[1] < a14, (a3, a14))


@R.test("engine: accumulated score is stored separately from the daily score and drives the band per band_basis")
def _():
    cfg = synthetic_config(band_basis="max", bands_accumulated={"medium": 15.0, "high": 60.0})
    eng = RiskScoringEngine(cfg, synthetic_norm())
    moderate = ueba_json([{"metric": "removable_media_file_copies", "z": 4.0}, {"metric": "emails_sent", "z": 4.0}])
    prev, seen = None, []
    for day in range(1, 9):
        a, prev = eng.assess(signal(score=0.002, ueba=moderate, date=f"2010-10-{day:02d}",
                                    shap=[{"feature": "http_visits", "shap_value": 0.1}]), prev)
        seen.append((a.daily_score, a.accumulated_score, a.band))
    d0, acc0, _ = seen[0]
    check(seen[-1][1] > acc0 and seen[-1][0] == d0, seen)              # daily unchanged, accumulated grows
    check(seen[0][2] in ("low", "medium") and seen[-1][2] == "high", seen)


R.save()
