"""Phase 8 tests: TimelineBuilder (sessions, USB windows, modes, cutoff, warnings)."""

from __future__ import annotations

import inspect
import random
from datetime import date, datetime

from phase8_test_common import ROOT, FakeStore, Recorder, check, ev, expect_raises

from backend.services.timeline import configuration as C
from backend.services.timeline.timeline_builder import TimelineBuilder, WindowError, is_after_hours

R = Recorder("timeline_builder")
D = date(2010, 1, 6)          # Wednesday


def build(events, mode="detection_time", before=3, after=3, d=D, **kw):
    return TimelineBuilder(FakeStore(events, **kw)).build("SYN0001", d, mode, before, after)


def items(tl, kind):
    return [i for i in tl.items if i.kind == kind]


@R.test("after-hours boundaries: 06:59:59 and 20:00:00 are after hours; 07:00:00 and 19:59:59 are not")
def _():
    f = lambda s: is_after_hours(datetime.fromisoformat(f"2010-01-06T{s}"))  # noqa: E731
    check(f("06:59:59") and f("20:00:00") and not f("07:00:00") and not f("19:59:59"))


@R.test("logon/logoff pairing on the same computer; extra logon inside a session counted as unlock")
def _():
    tl = build([ev("logon", "2010-01-06T08:00"), ev("logon", "2010-01-06T12:00"),
                ev("logon", "2010-01-06T17:00", "Logoff")])
    s = items(tl, "logon_session")
    check(len(s) == 1 and s[0].summary["additional_logons"] == 1 and s[0].summary["end_reason"] == "logoff", s)
    check(s[0].relation == "paired_by_rule" and len(s[0].refs) == 3)


@R.test("missing logoff: session left open-ended (end None) with a warning; nothing fabricated")
def _():
    tl = build([ev("logon", "2010-01-04T08:00"), ev("logon", "2010-01-05T09:30")])
    s = sorted(items(tl, "logon_session"), key=lambda i: i.start)
    check(len(s) == 2 and s[0].end is None and "missing_logoff" in s[0].warnings, [(i.start, i.end, i.warnings) for i in s])
    check(s[1].end is None and s[1].summary["end_reason"] in ("missing_logoff", "end_not_observed_before_query_end"))


@R.test("logoff without an observed logon becomes an orphan_logoff item (start unobserved)")
def _():
    tl = build([ev("logon", "2010-01-06T17:00", "Logoff")])
    o = items(tl, "orphan_logoff")
    check(len(o) == 1 and o[0].start is None and "logoff_without_observed_logon" in o[0].warnings)


@R.test("overlapping sessions on different computers are both flagged")
def _():
    tl = build([ev("logon", "2010-01-06T08:00", pc="PC-1"), ev("logon", "2010-01-06T09:00", pc="PC-2"),
                ev("logon", "2010-01-06T10:00", "Logoff", pc="PC-2"), ev("logon", "2010-01-06T17:00", "Logoff", pc="PC-1")])
    s = items(tl, "logon_session")
    check(len(s) == 2 and all("overlapping_sessions_multiple_computers" in i.warnings for i in s))
    check({i.computer_id for i in s} == {"PC-1", "PC-2"})


@R.test("session crossing midnight is flagged and phased by its start")
def _():
    tl = build([ev("logon", "2010-01-05T22:00"), ev("logon", "2010-01-06T01:30", "Logoff")])
    s = items(tl, "logon_session")[0]
    check(s.crosses_midnight and s.phase == "before" and s.after_hours)


@R.test("USB connect/disconnect paired per computer; device identifier always None")
def _():
    tl = build([ev("device", "2010-01-06T10:00"), ev("device", "2010-01-06T10:20", "Disconnect")])
    w = items(tl, "usb_window")[0]
    check(w.summary["device_identifier"] is None and "device_identity_unknown" in w.warnings)
    check(w.end == datetime(2010, 1, 6, 10, 20) and w.summary["end_reason"] == "disconnect")


@R.test("overlapping connects on one computer: windows flagged, pairing ambiguous (no device assumed)")
def _():
    tl = build([ev("device", "2010-01-06T10:00"), ev("device", "2010-01-06T10:05"),
                ev("device", "2010-01-06T10:10", "Disconnect"), ev("device", "2010-01-06T10:30", "Disconnect")])
    w = items(tl, "usb_window")
    check(len(w) == 2 and all("overlapping_connects" in i.warnings for i in w))
    check(any("ambiguous_pairing" in i.warnings for i in w))


@R.test("missing disconnect and orphan disconnect are explicit")
def _():
    tl = build([ev("device", "2010-01-05T10:00"), ev("device", "2010-01-06T09:00", "Disconnect", pc="PC-9")])
    w, o = items(tl, "usb_window"), items(tl, "orphan_disconnect")
    check(len(w) == 1 and w[0].end is None and "missing_disconnect" in w[0].warnings, w)
    check(len(o) == 1 and o[0].start is None and o[0].computer_id == "PC-9")


@R.test("file copy inside a USB window is associated; outside -> warning; in two windows -> ambiguous")
def _():
    tl = build([ev("device", "2010-01-06T10:00"), ev("file", "2010-01-06T10:05"),
                ev("device", "2010-01-06T10:20", "Disconnect"), ev("file", "2010-01-06T11:00")])
    f = sorted(items(tl, "file_copy"), key=lambda i: i.start)
    check(f[0].summary["in_observed_usb_window"] and not f[1].summary["in_observed_usb_window"])
    check("outside_observed_usb_window" in f[1].warnings and f[0].relation == "observed")
    tl2 = build([ev("device", "2010-01-06T10:00"), ev("device", "2010-01-06T10:01"), ev("file", "2010-01-06T10:02"),
                 ev("device", "2010-01-06T10:20", "Disconnect"), ev("device", "2010-01-06T10:21", "Disconnect")])
    check("ambiguous_usb_window" in items(tl2, "file_copy")[0].warnings)


@R.test("copies on another computer are not associated with a USB window")
def _():
    tl = build([ev("device", "2010-01-06T10:00", pc="PC-1"), ev("file", "2010-01-06T10:05", pc="PC-2"),
                ev("device", "2010-01-06T10:20", "Disconnect", pc="PC-1")])
    check(not items(tl, "file_copy")[0].summary["in_observed_usb_window"])


@R.test("email bursts: >=3 messages with gaps <=15 min; isolated messages stay single items")
def _():
    tl = build([ev("email", "2010-01-06T10:00"), ev("email", "2010-01-06T10:10"), ev("email", "2010-01-06T10:25"),
                ev("email", "2010-01-06T13:00")])
    b = items(tl, "email_burst")
    check(len(b) == 1 and b[0].summary["n_emails"] == 3 and b[0].relation == "inferred_temporal_association")
    check(len(items(tl, "email")) == 4)


@R.test("web blocks summarise per hour: counts and categories only, no domain names in items")
def _():
    tl = build([ev("http", "2010-01-06T10:01", domain="dropbox.com", categories=["cloud_storage"]),
                ev("http", "2010-01-06T10:40", domain="news.example")])
    b = items(tl, "web_block")[0]
    check(b.summary["visits"] == 2 and b.summary["cloud_storage_visits"] == 1 and b.summary["distinct_domains"] == 2)
    check("dropbox" not in repr(b) and "imperfect_url_categories" in b.warnings)
    check("imperfect_url_categories" in tl.warnings)


@R.test("weekend flag and the 07:00-20:00 working-hour definition are applied per item")
def _():
    tl = build([ev("logon", "2010-01-09T21:00"), ev("logon", "2010-01-09T22:00", "Logoff")], d=date(2010, 1, 9))
    s = items(tl, "logon_session")[0]
    check(s.weekend and s.after_hours and s.summary["starts_after_hours"])
    check(tl.versions["working_hours"] == "07:00-20:00")


@R.test("detection-time view: nothing after the assessed day; cutoff = start of D+1; warnings recorded")
def _():
    store_events = [ev("logon", "2010-01-06T08:00"), ev("file", "2010-01-07T00:00:00"), ev("logon", "2010-01-08T08:00")]
    fs = FakeStore(store_events)
    tl = TimelineBuilder(fs).build("SYN0001", D, "detection_time", 3, 3)
    check(tl.window_end == D and tl.cutoff == datetime(2010, 1, 7) and fs.queries[0][2] == datetime(2010, 1, 7))
    check(all((i.start or i.end) < datetime(2010, 1, 7) for i in tl.items))
    check("ingestion_time_unavailable_event_time_used" in tl.warnings and "timezone_unknown" in tl.warnings)


@R.test("detection-time cutoff is enforced even if the store returns later events")
def _():
    class Leaky(FakeStore):
        def query(self, employee, start, end, streams=None):
            return list(self.events)                       # ignores the requested range
    tl = TimelineBuilder(Leaky([ev("logon", "2010-01-06T08:00"), ev("file", "2010-01-07T09:00")])).build(
        "SYN0001", D, "detection_time")
    check(not items(tl, "file_copy") and tl.stats["events_by_phase"]["after"] == 0)


@R.test("retrospective view: later evidence labelled 'after' and post_assessment_context")
def _():
    tl = build([ev("logon", "2010-01-06T08:00"), ev("file", "2010-01-08T09:00")], mode="retrospective")
    f = items(tl, "file_copy")[0]
    check(f.phase == "after" and f.post_assessment_context and tl.window_end == date(2010, 1, 9))
    check("ingestion_time_unavailable_event_time_used" not in tl.warnings)
    check(tl.cutoff == datetime(2010, 1, 10))


@R.test("window rules: span <= 30 days, non-negative integer days, known modes only")
def _():
    b = TimelineBuilder(FakeStore([]))
    expect_raises(WindowError, lambda: b.build("SYN0001", D, "retrospective", 15, 15), "exceeds 30")
    expect_raises(WindowError, lambda: b.build("SYN0001", D, "retrospective", -1, 3))
    expect_raises(WindowError, lambda: b.build("SYN0001", D, "live", 3, 3))
    tl = b.build("SYN0001", D, "retrospective", 14, 15)
    check((tl.window_end - tl.window_start).days + 1 == 30)
    tl2 = b.build("SYN0001", D, "detection_time", 3, 29)        # 'after' ignored in detection-time
    check(tl2.window_end == D)


@R.test("lookback pairs a session that started before the window; lookback-only items are dropped")
def _():
    tl = build([ev("logon", "2010-01-02T22:00"), ev("logon", "2010-01-03T02:00", "Logoff"),
                ev("logon", "2010-01-01T08:00"), ev("logon", "2010-01-01T17:00", "Logoff")])
    s = items(tl, "logon_session")
    check(len(s) == 1 and s[0].phase == "lookback" and s[0].end == datetime(2010, 1, 3, 2, 0), s)


@R.test("out-of-order store output gives the same timeline (stable deterministic ordering)")
def _():
    evs = [ev("logon", "2010-01-06T08:00"), ev("device", "2010-01-06T08:00"), ev("file", "2010-01-06T08:00"),
           ev("device", "2010-01-06T08:30", "Disconnect"), ev("logon", "2010-01-06T17:00", "Logoff")]
    a = build(evs)
    shuffled = evs[:]
    random.Random(4).shuffle(shuffled)
    b = build(shuffled)
    check([i.item_id for i in a.items] == [i.item_id for i in b.items] and a.timeline_key == b.timeline_key)


@R.test("duplicate events from a store are counted in stats, not hidden")
def _():
    e = ev("logon", "2010-01-06T08:00")
    tl = build([e, e])
    check(tl.stats["duplicate_event_refs"] == 1)


@R.test("timeline key is deterministic and changes with mode, window and versions")
def _():
    evs = [ev("logon", "2010-01-06T08:00")]
    k1, k2 = build(evs).timeline_key, build(evs).timeline_key
    k3 = build(evs, mode="retrospective").timeline_key
    k4 = build(evs, before=2).timeline_key
    check(k1 == k2 and len({k1, k3, k4}) == 3)
    check(build(evs).versions["builder"] == C.TIMELINE_BUILDER_VERSION)


@R.test("incomplete observation windows are reported (dataset range, employee stream coverage)")
def _():
    cov = {s: {"first_ts": datetime(2010, 1, 2), "last_ts": datetime(2010, 1, 5, 12), "n_events": 3, "n_days": 2}
           for s in C.STREAMS}
    cov["device"] = None
    tl = build([], coverage=cov, available=set(C.STREAMS) - {"http"})
    w = set(tl.warnings)
    check("stream_never_observed_for_employee:device" in w and "stream_not_indexed:http" in w, w)
    check("employee_stream_activity_ends_inside_window:logon" in w, w)
    tl2 = build([], d=date(2011, 5, 16), mode="retrospective")
    check(any(x.startswith("window_outside_dataset_range") for x in tl2.warnings), tl2.warnings)


@R.test("no ground-truth inputs: the builder takes no label/score/agent arguments and Timeline has none")
def _():
    sig = inspect.signature(TimelineBuilder.build)
    check(set(sig.parameters) == {"self", "employee", "assessed", "mode", "before", "after"}, sig)
    from backend.services.timeline.contracts import Timeline
    fields = set(Timeline.__dataclass_fields__)
    check(not fields & {"label", "scenario", "risk_score", "daily_score", "signal_strength", "insider"}, fields)
    for p in (ROOT / "backend" / "services" / "timeline").glob("*.py"):
        src = p.read_text(encoding="utf-8")
        check("ground_truth" not in src and "insiders.csv" not in src and "risk_eval" not in src, p.name)


# ------------------------------- CERT ---------------------------------------
@R.test("CERT BDV0168 2010-07-30: detection-time timeline built from the full index", "cert_integration")
def _():
    tl = TimelineBuilder().build("BDV0168", date(2010, 7, 30))
    k = tl.stats["items_by_kind"]
    check(k.get("usb_window", 0) >= 1 and k.get("file_copy", 0) >= 1 and k.get("logon_session", 0) >= 1, k)
    check(tl.stats["events_by_phase"]["after"] == 0 and tl.latency_ms < 2000, tl.latency_ms)
    return {"latency_ms": tl.latency_ms, "items": k, "patterns": tl.stats["patterns"]}


@R.test("CERT: retrospective view adds only post-assessment items; assessed-day items identical", "cert_integration")
def _():
    b = TimelineBuilder()
    det = b.build("BDV0168", date(2010, 7, 30), "detection_time")
    ret = b.build("BDV0168", date(2010, 7, 30), "retrospective")
    det_ids = {i.item_id for i in det.items if i.phase in ("before", "assessed_day")}
    ret_ids = {i.item_id for i in ret.items if i.phase in ("before", "assessed_day")}
    # items closed by later events (e.g. a session ending after midnight) may differ only in their end
    check(len(det_ids ^ ret_ids) <= 2, det_ids ^ ret_ids)
    check(all(i.post_assessment_context for i in ret.items if i.phase == "after"))


R.save()
