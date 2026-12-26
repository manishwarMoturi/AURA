"""
Statistical persistent memory: per-employee historical statistics.

Leakage rule: statistics for an evaluated day D use ONLY records with
activity_date strictly earlier than D (and within the requested window).
Records dated D or later are dropped and counted, never used.

Missing vs zero: every metric is tied to the source stream it comes from.
A day contributes to a metric only if that stream was ingested for that
day (data_completeness[stream] is True). Such a day with no events is a
genuine zero; a day whose stream was not ingested is *missing* and is
excluded (its value is None, not 0).

Cold start / insufficient data: when fewer than the configured minimum
number of observations exist, the metric's status is
"insufficient_history" and no statistic is produced (no fabrication).
Zero variance is reported explicitly ("zero_variance"), never divided by.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from datetime import date, timedelta

import numpy as np

from backend.core.config import BASELINE_WINDOWS, DEFAULT_MIN_HISTORY, DEFAULT_MIN_HISTORY_DAY_SCOPE

MAD_SCALE = 1.4826  # makes MAD consistent with std for normal data


@dataclass(frozen=True)
class Metric:
    name: str
    label: str
    stream: str                 # logon | device | http | email | file | calendar | multi
    source: str = "feature"     # feature | email_evidence | file_evidence
    key: str | None = None      # key inside evidence JSON (defaults to name)
    requires: tuple = ()        # for 'multi': all streams required

    def extract(self, row: dict):
        comp = row.get("data_completeness") or {}
        needed = self.requires if self.stream == "multi" else (self.stream,)
        if self.stream != "calendar" and not all(comp.get(s) is True for s in needed):
            return None  # stream not ingested => missing, not zero
        if self.source == "feature":
            v = row.get(self.name)
        else:
            ev = row.get(self.source)
            if isinstance(ev, str):
                ev = json.loads(ev)
            if ev is None:
                return None
            v = ev.get(self.key or self.name)
        return None if v is None else float(v)


# Metrics tracked by the statistical memory (superset of the UEBA metrics).
METRICS: list[Metric] = [
    Metric("logon_count", "Logons", "logon"),
    Metric("logoff_count", "Logoffs", "logon"),
    Metric("after_hours_logon", "After-hours logons", "logon"),
    Metric("weekend_logon", "Weekend logons", "logon"),
    Metric("distinct_pcs", "Distinct computers used", "multi", requires=("logon", "device", "http")),
    Metric("usb_connect", "USB device connections", "device"),
    Metric("usb_disconnect", "USB device disconnections", "device"),
    Metric("usb_connect_after_hours", "After-hours USB connections", "device"),
    Metric("http_visits", "Web visits", "http"),
    Metric("http_after_hours", "After-hours web visits", "http"),
    Metric("http_job_sites", "Job-site keyword web visits", "http"),
    Metric("http_leak_sites", "Leak-site keyword web visits", "http"),
    Metric("http_cloud_storage", "Cloud-storage keyword web visits", "http"),
    Metric("emails_sent", "Emails sent", "email", "email_evidence"),
    Metric("external_recipient_count", "External email recipients", "email", "email_evidence"),
    Metric("emails_with_external_recipients", "Emails with external recipients", "email", "email_evidence"),
    Metric("attachment_count", "Email attachments", "email", "email_evidence"),
    Metric("after_hours_email_count", "After-hours emails", "email", "email_evidence"),
    Metric("new_external_domain_count", "Previously unseen external recipient domains", "email", "email_evidence"),
    Metric("removable_media_file_copies", "Files copied to removable media", "file", "file_evidence"),
    Metric("after_hours_file_copies", "After-hours files copied to removable media", "file", "file_evidence"),
]
METRICS_BY_NAME = {m.name: m for m in METRICS}


@dataclass
class MemoryConfig:
    windows: tuple = BASELINE_WINDOWS
    min_history: dict = field(default_factory=lambda: dict(DEFAULT_MIN_HISTORY))
    min_history_day_scope: int = DEFAULT_MIN_HISTORY_DAY_SCOPE
    min_points_for_trend: int = 5


def _d(x) -> date:
    return x if isinstance(x, date) else date.fromisoformat(str(x)[:10])


def day_scope_of(d: date) -> str:
    return "weekend" if d.weekday() >= 5 else "weekday"


def metric_stats(values: list[float], days: list[date], min_required: int, min_trend: int) -> dict:
    n = len(values)
    if n < min_required:
        return {"status": "insufficient_history", "n": n, "min_required": min_required}
    a = np.asarray(values, dtype=float)
    med = float(np.median(a))
    mad = float(np.median(np.abs(a - med))) * MAD_SCALE
    std = float(a.std(ddof=1)) if n >= 2 else 0.0
    out = {
        "status": "zero_variance" if std == 0.0 else "ok",
        "n": n, "min_required": min_required,
        "mean": float(a.mean()), "std": std, "median": med, "mad_scaled": mad,
        "p90": float(np.percentile(a, 90)), "max": float(a.max()), "min": float(a.min()),
        "zero_fraction": float((a == 0).mean()),
        "nonzero_days": int((a != 0).sum()),
        "values_sorted": sorted(float(x) for x in a),  # kept in memory for exceedance; stripped before storage
    }
    # Trend: least-squares slope per day over the window (needs spread in time)
    if n >= min_trend and len(set(days)) >= min_trend and std > 0:
        t = np.asarray([(d - days[0]).days for d in days], dtype=float)
        if t.std() > 0:
            slope = float(np.polyfit(t, a, 1)[0])
            out["trend_slope_per_day"] = slope
            out["trend_direction"] = "increasing" if slope > 0.05 * max(std, 1e-9) else (
                "decreasing" if slope < -0.05 * max(std, 1e-9) else "flat")
    return out


class StatisticalMemory:
    """Computes leakage-safe historical statistics from daily records."""

    def __init__(self, config: MemoryConfig | None = None):
        self.config = config or MemoryConfig()

    def history_view(self, history: list[dict], eval_date, window_days: int, day_scope: str = "all") -> dict:
        ed = _d(eval_date)
        start = ed - timedelta(days=window_days)
        kept, dropped_future = [], 0
        for r in history:
            rd = _d(r["activity_date"])
            if rd >= ed:
                dropped_future += 1          # never used: current or future day
                continue
            if rd < start:
                continue
            if day_scope != "all" and day_scope_of(rd) != day_scope:
                continue
            kept.append(r)
        kept.sort(key=lambda r: str(r["activity_date"]))
        return {"rows": kept, "dropped_current_or_future": dropped_future,
                "history_start": start, "history_end": ed - timedelta(days=1)}

    def compute(self, history: list[dict], eval_date, window_days: int, day_scope: str = "all",
                metrics: list[Metric] | None = None) -> dict:
        metrics = metrics or METRICS
        view = self.history_view(history, eval_date, window_days, day_scope)
        rows = view["rows"]
        # weekend days are sparse (~2 per week), so the weekend scope has its
        # own, smaller minimum; 'all' and 'weekday' use the window minimum.
        min_req = (self.config.min_history_day_scope if day_scope == "weekend"
                   else self.config.min_history[window_days])
        observed_rows = [r for r in rows if r.get("completeness_status") != "missing"]
        per_metric = {}
        for m in metrics:
            vals, days = [], []
            for r in rows:
                v = m.extract(r)
                if v is not None:
                    vals.append(v)
                    days.append(_d(r["activity_date"]))
            s = metric_stats(vals, days, min_req, self.config.min_points_for_trend)
            s["n_missing_stream_days"] = len(rows) - len(vals)
            per_metric[m.name] = s
        status = "ok" if len(observed_rows) >= min_req else "insufficient_history"
        return {
            "eval_date": _d(eval_date).isoformat(), "window_days": window_days, "day_scope": day_scope,
            "history_start": view["history_start"].isoformat(), "history_end": view["history_end"].isoformat(),
            "n_observations": len(observed_rows), "min_required": min_req, "status": status,
            "dropped_current_or_future_rows": view["dropped_current_or_future"],
            "metrics": per_metric,
        }

    def compute_all(self, history: list[dict], eval_date) -> dict:
        """All windows x {'all', matching day-type} scopes for one evaluated day."""
        ed = _d(eval_date)
        out = {}
        for w in self.config.windows:
            out[(w, "all")] = self.compute(history, ed, w, "all")
            if w >= 14:
                scope = day_scope_of(ed)
                out[(w, scope)] = self.compute(history, ed, w, scope)
        return out


def to_baseline_row(employee_id: str, b: dict, baseline_version: str, feature_extraction_version: str) -> dict:
    """Shape a computed baseline into a behavioral_baselines row.
    Statistics are only attached when the baseline has sufficient history."""
    ok = b["status"] == "ok"

    def r4(v):
        if isinstance(v, float):
            return round(v, 4) if math.isfinite(v) else None
        return v

    def pick(key):
        if not ok:
            return None
        return {m: r4(s.get(key)) for m, s in b["metrics"].items() if s["status"] != "insufficient_history"}

    keep = ("status", "n", "p90", "max", "zero_fraction", "trend_slope_per_day", "trend_direction",
            "n_missing_stream_days")
    robust = {m: {k: r4(v) for k, v in s.items() if k in keep} for m, s in b["metrics"].items()}
    return {
        "employee_id": employee_id,
        "baseline_date": b["eval_date"],
        "window_days": b["window_days"],
        "day_scope": b["day_scope"],
        "history_start": b["history_start"],
        "history_end": b["history_end"],
        "n_observations": b["n_observations"],
        "min_required": b["min_required"],
        "status": b["status"],
        "feature_means": pick("mean"),
        "feature_stds": pick("std"),
        "feature_medians": pick("median"),
        "feature_mads": pick("mad_scaled"),
        "robust_stats": robust,
        "baseline_version": baseline_version,
        "feature_extraction_version": feature_extraction_version,
    }
