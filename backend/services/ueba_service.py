"""
Personalized UEBA: compares an employee's current day with their OWN
historical baselines (statistical memory).

Scoring per metric
  1. Pick a reference baseline: same day type (weekday/weekend) first,
     30-day then 90-day window, falling back to all-days baselines. The
     metric must have >= min_required observations there.
  2. Robust z = (x - median) / max(1.4826*MAD, floor). If MAD == 0 (typical
     for zero-inflated counts) use the standard deviation instead. If the
     history is constant (std == 0), no z-score is produced: the result
     is "consistent with constant history" or "novel vs constant history".
  3. A per-metric scale floor stops tiny spreads from producing huge
     z-scores, and |z| is capped at 10, so no score is ever infinite.
  4. An empirical exceedance rate is reported: (k+1)/(n+1) where k is the
     number of prior days with value >= today's value.

Output is a deviation profile only. It is NOT combined with the XGBoost
score and is not evidence of intent: job searching, working late or
using USB storage can all be legitimate.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass
from datetime import date

from backend.core.config import UEBA_VERSION
from backend.services.statistical_memory import METRICS_BY_NAME, day_scope_of

Z_CAP = 10.0


@dataclass(frozen=True)
class UebaMetric:
    name: str
    question: str               # what deviation it represents
    scale_floor: float          # minimum denominator (in metric units)
    min_abs_delta: float        # minimum absolute change to call something notable
    weekend_only: bool = False
    caveat: str = ""


UEBA_METRICS = [
    UebaMetric("logon_count", "login frequency", 0.5, 2),
    UebaMetric("after_hours_logon", "after-hours logins", 0.5, 1,
               caveat="Working late or early can have ordinary explanations (deadlines, time zones, shift changes)."),
    UebaMetric("weekend_logon", "weekend activity", 0.5, 1, weekend_only=True,
               caveat="Weekend work is common in some roles and periods."),
    UebaMetric("distinct_pcs", "distinct computer usage", 0.5, 1,
               caveat="Using additional machines may reflect shared desks, support work or hardware changes."),
    UebaMetric("usb_connect", "USB connection frequency", 0.5, 2,
               caveat="USB storage use is often legitimate (backups, presentations, approved transfers)."),
    UebaMetric("usb_connect_after_hours", "after-hours USB activity", 0.5, 1,
               caveat="After-hours USB use alone is not evidence of wrongdoing."),
    UebaMetric("http_visits", "web browsing volume", 5.0, 20),
    UebaMetric("emails_sent", "email volume", 1.0, 5),
    UebaMetric("external_recipient_count", "external email recipients", 1.0, 3,
               caveat="External correspondence is routine for many roles."),
    UebaMetric("removable_media_file_copies", "files copied to removable media", 0.5, 3,
               caveat="Copying files to removable media can be part of normal work."),
    # secondary context metrics
    UebaMetric("after_hours_email_count", "after-hours email", 0.5, 2),
    UebaMetric("new_external_domain_count", "previously unseen external recipient domains", 0.5, 2),
    UebaMetric("http_job_sites", "job-site keyword browsing (imperfect HTTP mapping)", 0.5, 3,
               caveat="Job searching is a legitimate personal activity and is not evidence of malicious intent. "
                      "This feature's raw-log mapping matched the training data on only 60.8% of validated days."),
]

PREFERENCE = [(30, "day"), (90, "day"), (30, "all"), (90, "all"), (14, "all")]


def _fmt(x: float) -> str:
    return str(int(x)) if float(x).is_integer() else f"{x:.1f}"


class UebaService:
    def __init__(self, z_notable: float = 3.0, z_strong: float = 5.0, exceed_notable: float = 0.10):
        self.z_notable = z_notable
        self.z_strong = z_strong
        self.exceed_notable = exceed_notable

    def _pick_baseline(self, baselines: dict, eval_d: date, metric: str):
        day_scope = day_scope_of(eval_d)
        tried = []
        for w, scope_kind in PREFERENCE:
            scope = day_scope if scope_kind == "day" else "all"
            b = baselines.get((w, scope))
            if b is None:
                continue
            s = b["metrics"].get(metric)
            tried.append(f"{w}d/{scope}:{s['status'] if s else 'n/a'}(n={s.get('n') if s else 0})")
            if s and s["status"] in ("ok", "zero_variance"):
                return b, s, tried
        return None, None, tried

    def score_metric(self, um: UebaMetric, current_value, baselines: dict, eval_d: date) -> dict:
        m = METRICS_BY_NAME[um.name]
        base = {"metric": um.name, "label": m.label, "represents": um.question, "current_value": current_value}
        if um.weekend_only and eval_d.weekday() < 5:
            return {**base, "status": "not_applicable", "explanation": "Evaluated only on weekend days."}
        if current_value is None:
            return {**base, "status": "current_stream_missing",
                    "explanation": f"The {m.stream} activity stream was not ingested for this day; "
                                   "no deviation is computed (missing is not treated as zero)."}
        b, s, tried = self._pick_baseline(baselines, eval_d, um.name)
        if s is None:
            return {**base, "status": "insufficient_history", "baselines_tried": tried,
                    "explanation": "Not enough prior observations for this employee to judge this metric "
                                   "(cold start). No statistic was fabricated."}

        x = float(current_value)
        n = s["n"]
        vals = s["values_sorted"]
        k_ge = n - bisect.bisect_left(vals, x)
        exceed = (k_ge + 1) / (n + 1)
        hist = {"window_days": b["window_days"], "day_scope": b["day_scope"], "n_observations": n,
                "median": s["median"], "mean": round(s["mean"], 3), "std": round(s["std"], 3),
                "mad_scaled": round(s["mad_scaled"], 3), "p90": s["p90"], "max": s["max"],
                "zero_fraction": round(s["zero_fraction"], 3),
                "trend": s.get("trend_direction", "insufficient_points")}
        delta = x - s["median"]
        out = {**base, "historical": hist, "delta_vs_median": round(delta, 3),
               "empirical_exceedance": round(exceed, 4)}

        if s["status"] == "zero_variance":
            const = s["median"]
            if x == const:
                out.update(status="ok", method="constant_history", z_score=None, direction="none", band="none",
                           notable=False)
            else:
                direction = "increase" if x > const else "decrease"
                notable = direction == "increase" and abs(delta) >= um.min_abs_delta
                out.update(status="ok", method="novel_vs_constant_history", z_score=None, direction=direction,
                           band="notable" if notable else "mild", notable=notable)
        else:
            if s["mad_scaled"] > 0:
                scale, method = s["mad_scaled"], "robust_z (median/MAD)"
            else:
                scale, method = s["std"], "standard_z (MAD=0, zero-inflated history)"
            floored = scale < um.scale_floor
            scale = max(scale, um.scale_floor)
            z = max(-Z_CAP, min(Z_CAP, delta / scale))
            direction = "increase" if z > 0 else ("decrease" if z < 0 else "none")
            az = abs(z)
            notable = (direction == "increase" and az >= self.z_notable and exceed <= self.exceed_notable
                       and abs(delta) >= um.min_abs_delta)
            if notable and az >= self.z_strong and x > s["max"]:
                band = "strong"
            elif notable:
                band = "notable"
            elif az >= 2:
                band = "mild"
            else:
                band = "none"
            out.update(status="ok", method=method + (" + scale floor" if floored else ""), z_score=round(z, 3),
                       z_capped=az >= Z_CAP, direction=direction, band=band, notable=notable)
        out["explanation"] = self._explain(um, out)
        return out

    def _explain(self, um: UebaMetric, r: dict) -> str:
        h = r["historical"]
        scope = {"all": "days", "weekday": "weekdays", "weekend": "weekend days"}[h["day_scope"]]
        ctx = (f"{r['label']}: {_fmt(r['current_value'])} today vs a typical {_fmt(h['median'])} "
               f"(median of {h['n_observations']} prior {scope} in the last {h['window_days']} days; "
               f"historical max {_fmt(h['max'])}).")
        if r["method"] == "constant_history":
            msg = " Same as every prior observation."
        elif r["method"] == "novel_vs_constant_history":
            msg = (f" The prior value was always {_fmt(h['median'])}; today's value has not been seen in "
                   f"this window.")
        else:
            cap = "≥" if r.get("z_capped") else ""
            msg = f" Deviation score {cap}{r['z_score']:+.1f} ({r['method']})."
            if r["direction"] == "increase":
                msg += f" Prior days at or above today's value: {r['empirical_exceedance']:.0%} (smoothed)."
        if r.get("notable"):
            msg += " Unusual for this employee; this is a statistical deviation, not evidence of wrongdoing."
        if um.caveat and r.get("band") in ("mild", "notable", "strong"):
            msg += " " + um.caveat
        return ctx + msg

    def evaluate(self, current_row: dict, baselines: dict) -> dict:
        ed = date.fromisoformat(str(current_row["activity_date"])[:10])
        results = []
        for um in UEBA_METRICS:
            cur = METRICS_BY_NAME[um.name].extract(current_row)
            results.append(self.score_metric(um, cur, baselines, ed))
        scored = [r for r in results if r["status"] == "ok"]
        notable = [r for r in scored if r.get("notable")]
        comp = current_row.get("data_completeness") or {}
        return {
            "ueba_version": UEBA_VERSION,
            "activity_date": ed.isoformat(),
            "day_type": day_scope_of(ed),
            "metrics": results,
            "summary": {
                "n_metrics": len(results),
                "n_scored": len(scored),
                "n_insufficient_history": sum(r["status"] == "insufficient_history" for r in results),
                "n_stream_missing": sum(r["status"] == "current_stream_missing" for r in results),
                "n_notable_increases": len(notable),
                "notable_metrics": [r["metric"] for r in notable],
                "max_abs_z": max((abs(r["z_score"]) for r in scored if r.get("z_score") is not None), default=None),
            },
            "data_completeness": comp,
            "disclaimer": ("Deviations compare this employee with their own history. They are statistical "
                           "observations, not evidence of intent, and are not combined with the XGBoost score."),
        }
