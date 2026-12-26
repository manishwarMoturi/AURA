"""
TimelineBuilder: deterministic investigation timeline for one employee-day.

Modes
  detection_time   window [D-before, D]; only events with timestamp < cutoff,
                   cutoff = start of D+1 (the daily features close at the end of
                   the assessed day). CERT has no ingestion timestamps, so event
                   time is used as a proxy for availability (warning
                   ingestion_time_unavailable_event_time_used). This is not a
                   claim of real-time availability.
  retrospective    window [D-before, D+after] (default ±3); events after D are
                   labelled phase "after" and post_assessment_context=True. They
                   never change the stored risk assessment, agent findings or
                   alerts (the builder has no write access to any of them).
A lookback of `session_max_hours` before the window is read only to pair
sessions/USB windows that started earlier; such items are labelled "lookback".
Maximum total span: MAX_WINDOW_SPAN_DAYS (30).
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right

import hashlib
import json
import time
from datetime import date, datetime, timedelta

from backend.services.timeline import configuration as C
from backend.services.timeline.contracts import Timeline, TimelineItem
from backend.services.timeline.device_window_builder import associate_copies, build_usb_windows, window_bounds
from backend.services.timeline.event_store import STREAM_ORDER, EventStore
from backend.services.timeline.sequence_patterns import match_patterns
from backend.services.timeline.session_builder import build_sessions, session_bounds


class WindowError(ValueError):
    pass


def is_after_hours(ts: datetime) -> bool:
    return ts.hour < C.WORK_START_HOUR or ts.hour >= C.WORK_END_HOUR


def is_weekend(ts: datetime) -> bool:
    return ts.weekday() >= 5


def _iid(kind: str, first_ref: str) -> str:
    return f"{kind}:{hashlib.sha1(first_ref.encode()).hexdigest()[:12]}"


def resolve_window(assessed: date, mode: str, before: int, after: int) -> tuple[date, date, datetime]:
    if mode not in C.MODES:
        raise WindowError(f"mode must be one of {C.MODES}")
    if not isinstance(before, int) or not isinstance(after, int) or before < 0 or after < 0:
        raise WindowError("window days must be non-negative integers")
    if mode == "detection_time":
        after = 0
    if before + 1 + after > C.MAX_WINDOW_SPAN_DAYS:
        raise WindowError(f"window span {before + 1 + after} days exceeds {C.MAX_WINDOW_SPAN_DAYS}")
    ws, we = assessed - timedelta(days=before), assessed + timedelta(days=after)
    cutoff = datetime.combine(we + timedelta(days=1), datetime.min.time())
    return ws, we, cutoff


def timeline_key(identity: dict) -> str:
    return hashlib.sha256(json.dumps(identity, sort_keys=True, default=str).encode()).hexdigest()


class TimelineBuilder:
    def __init__(self, store: EventStore | None = None, params: dict | None = None, rule_params: dict | None = None):
        self.store = store or EventStore()
        self.params = params or C.TIMELINE_PARAMS
        self.rule_params = rule_params or C.SEQUENCE_RULE_PARAMS

    def versions(self) -> dict:
        return {"normalization": C.NORMALIZATION_VERSION, "index": C.INDEX_VERSION,
                "builder": C.TIMELINE_BUILDER_VERSION, "sequence_rules": C.SEQUENCE_RULES_VERSION,
                "url_categories": C.URL_CATEGORY_VERSION,
                "working_hours": f"{C.WORK_START_HOUR:02d}:00-{C.WORK_END_HOUR:02d}:00"}

    # ------------------------------------------------------------------
    def build(self, employee: str, assessed: date, mode: str = "detection_time",
              before: int = C.DEFAULT_WINDOW_DAYS_BEFORE, after: int = C.DEFAULT_WINDOW_DAYS_AFTER) -> Timeline:
        t0 = time.perf_counter()
        ws, we, cutoff = resolve_window(assessed, mode, before, after)
        win_start = datetime.combine(ws, datetime.min.time())
        look = win_start - timedelta(hours=self.params["session_max_hours"])
        events = [e for e in self.store.query(employee, look, cutoff) if look <= e.timestamp < cutoff]
        # never rely on store order: pairing and stable output need (time, stream, source row) order
        events.sort(key=lambda e: (e.timestamp, STREAM_ORDER[e.source_stream], e.source_row))
        warnings = ["timezone_unknown"]
        if mode == "detection_time":
            warnings.append("ingestion_time_unavailable_event_time_used")
        warnings += self._coverage_warnings(employee, ws, we)

        def phase(ts: datetime | None) -> str:
            if ts is None or ts < win_start:
                return "lookback"
            d = ts.date()
            return "before" if d < assessed else ("assessed_day" if d == assessed else "after")

        by = {s: [e for e in events if e.source_stream == s] for s in C.STREAMS}
        sessions, orph_lo = build_sessions(by["logon"], cutoff, self.params)
        windows, orph_dc = build_usb_windows(by["device"], cutoff, self.params)
        assoc = associate_copies(by["file"], windows, cutoff, self.params)
        cap = self.params["max_refs_per_item"]
        items: list[TimelineItem] = []

        def mk(kind, start, end, pc, relation, summary, refs, warns=(), when=None):
            when = when or start or end
            ph = phase(when)
            return TimelineItem(
                item_id=_iid(kind, refs[0]), kind=kind, start=start, end=end, computer_id=pc, relation=relation,
                phase=ph, after_hours=bool(when and is_after_hours(when)), weekend=bool(when and is_weekend(when)),
                crosses_midnight=bool(start and end and start.date() != end.date()), summary=summary,
                refs=tuple(refs[:cap]), n_refs_total=len(refs), warnings=tuple(warns),
                post_assessment_context=(ph == "after"))

        # file copies ------------------------------------------------------
        file_items = {}
        for e in by["file"]:
            hits = assoc[e.ref]
            w = ["outside_observed_usb_window"] if not hits else (["ambiguous_usb_window"] if len(hits) > 1 else [])
            if any(e.timestamp in (windows[h]["start"], windows[h]["end"]) for h in hits):
                w.append("copy_timestamp_equals_usb_window_boundary")   # order vs connect/disconnect unknown
            it = mk("file_copy", e.timestamp, None, e.computer_id, "observed",
                    {"extension_class": e.metadata["extension_class"], "in_observed_usb_window": bool(hits),
                     "n_candidate_usb_windows": len(hits)}, [e.ref], w + list(e.data_quality_warnings))
            file_items[e.ref] = it
        # usb windows -----------------------------------------------------
        win_items = []
        for i, w in enumerate(windows):
            copies = [file_items[r] for r, hits in assoc.items() if i in hits]
            lo, hi = window_bounds(w, cutoff, self.params)
            it = mk("usb_window", w["start"], w["end"], w["computer_id"], "paired_by_rule",
                    {"end_reason": w["end_reason"], "device_identifier": None, "n_file_copies": len(copies),
                     "file_copy_item_ids": tuple(c.item_id for c in copies),
                     "after_hours_connect": is_after_hours(w["start"])}, w["refs"], w["warnings"])
            win_items.append((it, lo, hi))
        # sessions --------------------------------------------------------
        dev_like = [x[0] for x in win_items] + list(file_items.values())
        # per (stream, computer) sorted timestamps -> counts by binary search (same inclusive bounds)
        ts_idx, ah_idx = {}, {}
        for st in ("device", "file", "email", "http"):
            for e in by[st]:                                   # events are already time-sorted
                ts_idx.setdefault((st, e.computer_id), []).append(e.timestamp)
                if is_after_hours(e.timestamp):
                    ah_idx.setdefault((st, e.computer_id), []).append(e.timestamp)

        def n_in(index, st, pc, lo, hi):
            xs = index.get((st, pc), ())
            return bisect_right(xs, hi) - bisect_left(xs, lo) if xs else 0
        for s in sessions:
            lo, hi = session_bounds(s, cutoff, self.params)
            inside = lambda ts, pc: pc == s["computer_id"] and ts is not None and lo <= ts <= hi  # noqa: E731
            ah_dev = [d for d in dev_like if inside(d.start, d.computer_id) and is_after_hours(d.start)]
            pc = s["computer_id"]
            n = {st: n_in(ts_idx, st, pc, lo, hi) for st in ("device", "file", "email", "http")}
            ah_act = any(n_in(ah_idx, st, pc, lo, hi) for st in ("device", "file", "email", "http"))
            items.append(mk("logon_session", s["start"], s["end"], s["computer_id"], "paired_by_rule",
                            {"end_reason": s["end_reason"], "additional_logons": s["extra_logons"],
                             "starts_after_hours": is_after_hours(s["start"]), "after_hours_activity": ah_act,
                             "n_device_events": n["device"], "n_file_copies": n["file"], "n_emails": n["email"],
                             "n_web_visits": n["http"], "after_hours_device_item_ids": tuple(d.item_id for d in ah_dev)},
                            s["refs"], s["warnings"]))
        for o in orph_lo:
            items.append(mk("orphan_logoff", None, o["end"], o["computer_id"], "observed", {}, [o["ref"]], o["warnings"]))
        for o in orph_dc:
            items.append(mk("orphan_disconnect", None, o["end"], o["computer_id"], "observed",
                            {"device_identifier": None}, [o["ref"]], o["warnings"]))
        items += [x[0] for x in win_items] + list(file_items.values())

        # email + bursts ----------------------------------------------------
        em = by["email"]
        for e in em:
            m = e.metadata
            items.append(mk("email", e.timestamp, None, e.computer_id, "observed",
                            {"n_recipients": m["n_recipients"], "n_external_recipients": m["n_external_recipients"],
                             "attachments": m["attachments"], "size_kb": None if m["size_bytes"] is None
                             else round(m["size_bytes"] / 1024, 1), "internal_sender": e.source == "internal_address"},
                            [e.ref], e.data_quality_warnings))
        gap = timedelta(minutes=self.params["email_burst_gap_minutes"])
        run: list = []
        for e in em + [None]:
            if e is not None and (not run or e.timestamp - run[-1].timestamp <= gap):
                run.append(e)
                continue
            if len(run) >= self.params["email_burst_min_messages"]:
                items.append(mk("email_burst", run[0].timestamp, run[-1].timestamp, None,
                                "inferred_temporal_association",
                                {"n_emails": len(run), "gap_minutes": self.params["email_burst_gap_minutes"],
                                 "n_external_recipients": sum(x.metadata["n_external_recipients"] for x in run),
                                 "attachments": sum(x.metadata["attachments"] or 0 for x in run)},
                                [x.ref for x in run]))
            run = [e] if e is not None else []

        # web blocks (per computer, per hour; no domains or URLs kept in items) --
        blocks: dict = {}
        for e in by["http"]:
            k = (e.computer_id, e.timestamp.replace(minute=0, second=0, microsecond=0))
            blocks.setdefault(k, []).append(e)
        http_cloud = []
        for (pc, hour), evs in sorted(blocks.items(), key=lambda kv: (kv[0][1], kv[0][0] or "")):
            cats = {c: sum(1 for e in evs if c in e.metadata["categories"]) for c in ("job_site", "leak_site", "cloud_storage")}
            w = ["imperfect_url_categories"] if any(cats.values()) else []
            it = mk("web_block", hour, hour + timedelta(minutes=self.params["web_block_minutes"]), pc,
                    "observed", {"visits": len(evs), "distinct_domains": len({e.destination for e in evs}),
                                 **{f"{c}_visits": v for c, v in cats.items()},
                                 "after_hours_visits": sum(1 for e in evs if is_after_hours(e.timestamp))},
                    [e.ref for e in evs], w, when=evs[0].timestamp)
            items.append(it)
            for e in evs:
                if "cloud_storage" in e.metadata["categories"]:
                    http_cloud.append((e.timestamp, e.ref, e.computer_id, it.phase, it.post_assessment_context))

        # keep items that touch the window (lookback-only items are dropped) ---
        def touches(i: TimelineItem) -> bool:
            last = i.end or i.start
            return last is not None and last >= win_start
        items = [i for i in items if touches(i)]
        items.sort(key=lambda i: (i.start or i.end, i.kind, i.item_id))
        truncated = len(items) > self.params["max_events_returned"]
        if truncated:
            warnings.append("items_truncated")
            items = items[: self.params["max_events_returned"]]
        patterns = match_patterns(items, [h for h in http_cloud if h[0] >= win_start], self.rule_params)
        if any("imperfect_url_categories" in i.warnings for i in items):
            warnings.append("imperfect_url_categories")

        in_window = [e for e in events if e.timestamp >= win_start]
        # equal timestamps: the (stream, source row) tie-break is a display order only, not chronology
        ts_count: dict = {}
        for e in in_window:
            ts_count[e.timestamp] = ts_count.get(e.timestamp, 0) + 1
        eq_groups = sum(1 for n in ts_count.values() if n > 1)
        if eq_groups:
            warnings.append("equal_timestamps_present_order_unknown")
        stats = {
            "stream_coverage": self._stream_coverage(employee, ws, we, in_window),
            "equal_timestamp_groups": eq_groups,
            "events_in_equal_timestamp_groups": sum(n for n in ts_count.values() if n > 1),
            "events_by_stream": {s: sum(1 for e in in_window if e.source_stream == s) for s in C.STREAMS},
            "events_by_phase": {ph: sum(1 for e in in_window if phase(e.timestamp) == ph)
                                for ph in ("before", "assessed_day", "after")},
            "lookback_events_read": len(events) - len(in_window),
            "items_by_kind": {k: sum(1 for i in items if i.kind == k) for k in sorted({i.kind for i in items})},
            "patterns": {pid: sum(1 for p in patterns if p.pattern_id == pid) for pid in ("P1", "P2", "P3", "P4", "P5")},
            "duplicate_event_refs": len(in_window) - len({e.ref for e in in_window}),
        }
        versions = self.versions()
        identity = {"source_dataset": C.SOURCE_DATASET, "employee": employee, "assessed": assessed.isoformat(),
                    "mode": mode, "window_start": ws.isoformat(), "window_end": we.isoformat(),
                    "cutoff": cutoff.isoformat(), **versions}
        return Timeline(
            source_dataset=C.SOURCE_DATASET, employee_source_id=employee, assessed_date=assessed, mode=mode,
            window_start=ws, window_end=we, cutoff=cutoff, versions=versions, items=tuple(items),
            patterns=tuple(patterns), warnings=tuple(dict.fromkeys(warnings)), stats=stats,
            timeline_key=timeline_key(identity), latency_ms=round((time.perf_counter() - t0) * 1000, 1))

    # ------------------------------------------------------------------
    def _stream_coverage(self, employee: str, ws: date, we: date, in_window: list) -> dict:
        """Per stream, one of:
          recorded_activity     events exist in the window
          no_recorded_activity  the window lies inside both the dataset range and this employee's observed
                                span for the stream, and no event was recorded (a recorded zero)
          unknown_coverage      the employee was never observed in the stream, or the window extends beyond
                                the employee's observed span: absence cannot be told apart from non-collection
          unavailable           the stream is not indexed, or the window lies outside the dataset range"""
        cov = self.store.coverage(employee)
        out = {}
        for s in C.STREAMS:
            n = sum(1 for e in in_window if e.source_stream == s)
            if s not in self.store.available:
                out[s] = {"status": "unavailable", "reason": "stream_not_indexed", "events": 0}
                continue
            rng = self.store.stream_range(s)
            outside = bool(rng) and (ws < rng[0].date() or we > rng[1].date())
            c = cov.get(s)
            if n:
                status, reason = "recorded_activity", ("window_partly_outside_dataset_range" if outside else None)
            elif outside:
                status, reason = "unavailable", "window_outside_dataset_range"
            elif c is None:
                status, reason = "unknown_coverage", "stream_never_observed_for_employee"
            elif ws < c["first_ts"].date() or we > c["last_ts"].date():
                status, reason = "unknown_coverage", "window_beyond_employee_observed_span"
            else:
                status, reason = "no_recorded_activity", None
            out[s] = {"status": status, "reason": reason, "events": n}
        return out

    def _coverage_warnings(self, employee: str, ws: date, we: date) -> list[str]:
        out = []
        cov = self.store.coverage(employee)
        lo, hi = datetime.combine(ws, datetime.min.time()), datetime.combine(we, datetime.max.time())
        for s in C.STREAMS:
            if s not in self.store.available:
                out.append(f"stream_not_indexed:{s}")
                continue
            rng = self.store.stream_range(s)
            if rng and (lo < rng[0].replace(hour=0, minute=0, second=0) or hi > rng[1]):
                out.append(f"window_outside_dataset_range:{s}")
            c = cov.get(s)
            if c is None:
                out.append(f"stream_never_observed_for_employee:{s}")
            elif c["last_ts"] < lo:
                out.append(f"employee_stream_activity_ends_before_window:{s}")
            elif c["last_ts"].date() < we:
                out.append(f"employee_stream_activity_ends_inside_window:{s}")
        return out
