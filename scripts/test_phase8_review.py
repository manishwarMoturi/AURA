"""Phase 8 final-review checks: integrity, post-assessment completion, equal timestamps, ambiguous USB
pairing, stream-coverage states, application-layer authorization of the local evidence path."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from datetime import date, datetime
from pathlib import Path

from phase8_test_common import ROOT, FakeStore, Recorder, check, ev, expect_raises

from backend.core.access import AccessContext, AccessDenied
from backend.services.frameworks.attack_mapper import AttackMapper
from backend.services.frameworks.grounding import validate_investigation_summary
from backend.services.frameworks.narrative import build_payload, render_investigation
from backend.services.frameworks.nist_recommender import NistRecommender
from backend.services.timeline import configuration as C
from backend.services.timeline.investigation_service import InvestigationService, LocalAuditLog
from backend.services.timeline.sequence_patterns import POST_COMPLETION
from backend.services.timeline.timeline_builder import TimelineBuilder

R = Recorder("phase8_review")
D = date(2010, 1, 6)
MAP = AttackMapper()
REC = NistRecommender()


def build(events, mode="retrospective", store=None, before=3, after=3):
    return TimelineBuilder(store or FakeStore(events)).build("SYN0001", D, mode, before, after)


def mapping(tl, tid):
    return next((m for m in MAP.map(tl) if m.technique_id == tid), None)


# ------------------------------------------------------------------ 1. integrity
@R.test("1. full-file SHA-256 of every raw index input and LDAP snapshot verifies against the record",
        category="cert_integration")
def _():
    rec = json.loads((ROOT / "data/processed/event_index/event_index_v1/raw_sha256.json").read_text(encoding="utf-8"))
    man = json.loads((ROOT / "data/processed/event_index/event_index_v1/manifest.json").read_text(encoding="utf-8"))
    for s, m in man["streams"].items():
        r = rec["files"][f"datasets/r4.2/{m['input']['file']}"]
        check(r["index_input"] and r["bytes"] == m["input"]["size"], s)     # same files the index was built from
    p = subprocess.run([sys.executable, str(ROOT / "scripts/hash_raw_dataset.py"), "--verify"], cwd=ROOT,
                       capture_output=True, text=True, timeout=1800)
    check(p.returncode == 0 and "VERIFY OK" in p.stdout, p.stdout[-300:])
    return {"files": len(rec["files"]), "index_inputs": sum(v["index_input"] for v in rec["files"].values())}


# ------------------------------------------------------------------ 2. post-assessment completion
@R.test("2a. a pattern that starts on the assessed day but needs a later event is post-assessment context only")
def _():
    evs = [ev("device", "2010-01-06T23:30"), ev("device", "2010-01-06T23:50", "Disconnect"),
           ev("email", "2010-01-07T00:30", n_external=1, attachments=1)]
    tl = build(evs)
    p4 = [p for p in tl.patterns if p.pattern_id == "P4"]
    check(p4 and p4[0].post_assessment_context and POST_COMPLETION in p4[0].matched_conditions
          and p4[0].phase == "assessed_day", p4)
    m = mapping(tl, "T1048")
    check(m.status == "context_only" and m.phase == "after" and m.post_assessment_context, (m.phase, m.status))
    check(not [p for p in build(evs, "detection_time").patterns if p.pattern_id == "P4"])


@R.test("2b. later evidence never strengthens a mapping supported by assessed-day evidence")
def _():
    # copy inside a daytime USB window on D; an after-hours session with device activity only on D+1
    evs = [ev("device", "2010-01-06T10:00"), ev("file", "2010-01-06T10:05"),
           ev("device", "2010-01-06T10:20", "Disconnect"),
           ev("logon", "2010-01-07T21:00"), ev("device", "2010-01-07T21:10"), ev("file", "2010-01-07T21:12"),
           ev("device", "2010-01-07T21:20", "Disconnect"), ev("logon", "2010-01-07T22:00", "Logoff")]
    m = mapping(build(evs), "T1052.001")
    check(m.status == "candidate_mapping" and m.evidence_strength == "limited" and m.phase == "assessed_day"
          and not m.post_assessment_context, (m.evidence_strength, m.phase, m.supporting_patterns))


@R.test("2c. P5 repetition is established from pre-assessment sessions; later sessions do not extend it")
def _():
    def ah(day):
        return [ev("logon", f"2010-01-0{day}T21:00"), ev("device", f"2010-01-0{day}T21:10"),
                ev("device", f"2010-01-0{day}T21:20", "Disconnect"), ev("logon", f"2010-01-0{day}T22:00", "Logoff")]
    tl = build(ah(5) + ah(6) + ah(7))
    p5 = [p for p in tl.patterns if p.pattern_id == "P5"]
    check(len(p5) == 1 and not p5[0].post_assessment_context and len(p5[0].item_ids) == 2, p5)
    tl2 = build(ah(6) + ah(7))
    p5b = [p for p in tl2.patterns if p.pattern_id == "P5"]
    check(len(p5b) == 1 and p5b[0].post_assessment_context, p5b)


# ------------------------------------------------------------------ 3. equal timestamps
@R.test("3a. equal timestamps: flagged, counted, and no 'after' relation is invented (P4 needs strictly earlier)")
def _():
    evs = [ev("device", "2010-01-06T10:00"), ev("email", "2010-01-06T10:00", n_external=1, attachments=1),
           ev("device", "2010-01-06T10:20", "Disconnect")]
    tl = build(evs, "detection_time")
    check("equal_timestamps_present_order_unknown" in tl.warnings and tl.stats["equal_timestamp_groups"] == 1)
    check(not [p for p in tl.patterns if p.pattern_id == "P4"])
    later = build([evs[0], ev("email", "2010-01-06T10:01", n_external=1, attachments=1), evs[2]], "detection_time")
    check([p for p in later.patterns if p.pattern_id == "P4"])        # one minute later does match


@R.test("3b. a copy at exactly the connect time is contained but ambiguous; it cannot strengthen a mapping")
def _():
    evs = [ev("logon", "2010-01-06T21:00"), ev("device", "2010-01-06T21:10"), ev("file", "2010-01-06T21:10"),
           ev("device", "2010-01-06T21:30", "Disconnect"), ev("logon", "2010-01-06T22:00", "Logoff")]
    tl = build(evs, "detection_time")
    cp = next(i for i in tl.items if i.kind == "file_copy")
    check("copy_timestamp_equals_usb_window_boundary" in cp.warnings)
    p1 = next(p for p in tl.patterns if p.pattern_id == "P1")
    check("unambiguous_device_pairing" in p1.missing_conditions)
    check(mapping(tl, "T1052.001").evidence_strength == "limited")


@R.test("3c. grounding refuses any order claim between patterns with equal start times")
def _():
    p = {"patterns": [{"id": "S1", "rule": "P1", "start_h": 2.0, "end_h": 3.0, "phase": "assessed_day",
                       "relation": "inferred_temporal_association", "n_items": 2, "post_assessment": False},
                      {"id": "S2", "rule": "P2", "start_h": 2.0, "end_h": 4.0, "phase": "assessed_day",
                       "relation": "temporal_containment", "n_items": 2, "post_assessment": False}],
         "mappings": [], "recommendations": [], "data_gaps": [], "mode": "detection_time",
         "window_days_before": 3, "window_days_after": 0}
    out = render_investigation(p)
    for word in ("before", "after"):
        bad = out.model_copy(update={"key_points": list(out.key_points[:6]) + [
            type(out.key_points[0])(text=f"S1 happened {word} S2.", refs=["S1", "S2"])]})
        g = validate_investigation_summary(bad, p)
        check(any(v.get("reason") == "equal_timestamps" for v in g["violations"]), word)
    check(validate_investigation_summary(out, p)["passed"])


# ------------------------------------------------------------------ 4. ambiguous USB pairing
@R.test("4. ambiguous USB pairing (overlapping connects / missing disconnect) caps T1052.001 at 'limited'")
def _():
    sess = [ev("logon", "2010-01-06T21:00"), ev("logon", "2010-01-06T23:00", "Logoff")]
    clear = sess + [ev("device", "2010-01-06T21:10"), ev("file", "2010-01-06T21:15"),
                    ev("device", "2010-01-06T21:30", "Disconnect")]
    check(mapping(build(clear, "detection_time"), "T1052.001").evidence_strength == "moderate")
    overlap = sess + [ev("device", "2010-01-06T21:10"), ev("device", "2010-01-06T21:12"),
                      ev("file", "2010-01-06T21:15"), ev("device", "2010-01-06T21:30", "Disconnect"),
                      ev("device", "2010-01-06T21:40", "Disconnect")]
    m = mapping(build(overlap, "detection_time"), "T1052.001")
    check(m.status == "candidate_mapping" and m.evidence_strength == "limited", m.evidence_strength)
    check(any("ambiguous device pairing" in o for o in m.observed_behavior))
    open_end = sess + [ev("device", "2010-01-06T21:10"), ev("file", "2010-01-06T21:15")]
    check(mapping(build(open_end, "detection_time"), "T1052.001").evidence_strength == "limited")


# ------------------------------------------------------------------ 5. coverage states
@R.test("5. stream coverage distinguishes recorded activity, recorded zero, unknown coverage and unavailable")
def _():
    base = [ev("logon", "2010-01-06T09:00"), ev("logon", "2010-01-06T17:00", "Logoff")]
    cov = {s: {"first_ts": datetime(2010, 1, 2), "last_ts": datetime(2011, 5, 16), "n_events": 5, "n_days": 3}
           for s in C.STREAMS}
    cov["file"] = None                                                   # never observed for this employee
    cov["email"] = {"first_ts": datetime(2010, 1, 2), "last_ts": datetime(2010, 1, 5), "n_events": 3, "n_days": 2}
    st = FakeStore(base, coverage=cov, available=set(C.STREAMS) - {"http"})
    sc = build(base, "detection_time", store=st).stats["stream_coverage"]
    check(sc["logon"]["status"] == "recorded_activity" and sc["device"]["status"] == "no_recorded_activity")
    check(sc["file"] == {"status": "unknown_coverage", "reason": "stream_never_observed_for_employee", "events": 0})
    check(sc["email"]["status"] == "unknown_coverage" and sc["email"]["reason"] == "window_beyond_employee_observed_span")
    check(sc["http"]["status"] == "unavailable" and sc["http"]["reason"] == "stream_not_indexed")
    edge = FakeStore([], ranges={s: (datetime(2010, 1, 5), datetime(2011, 5, 17)) for s in C.STREAMS})
    sc2 = TimelineBuilder(edge).build("SYN0001", date(2010, 1, 5), "detection_time").stats["stream_coverage"]
    check(all(v["status"] == "unavailable" and v["reason"] == "window_outside_dataset_range" for v in sc2.values()))
    return sc


# ------------------------------------------------------------------ 6. authorization
def service(tmp):
    evs = [ev("device", "2010-01-06T10:00"), ev("file", "2010-01-06T10:05"),
           ev("device", "2010-01-06T10:20", "Disconnect"),
           ev("device", "2010-01-06T11:00", user="SYN0002"), ev("file", "2010-01-06T11:05", user="SYN0002")]
    return InvestigationService(TimelineBuilder(FakeStore(evs)), MAP, REC, audit_path=tmp / "audit.jsonl")


ANALYST = AccessContext.user("a1", "analyst", ["cert_r4.2"])
SENIOR = AccessContext.user("s1", "senior_analyst", ["cert_r4.2"])
AUDITOR = AccessContext.user("au1", "auditor", ["cert_r4.2"])
OTHER_DS = AccessContext.user("a2", "analyst", ["cert_r6.2"])


@R.test("6a. investigations: analyst allowed; auditor, other-dataset, missing context and bad ids refused")
def _():
    tmp = Path(tempfile.mkdtemp())
    svc = service(tmp)
    out = svc.investigate(ANALYST, "SYN0001", D)
    check(out["timeline"].employee_source_id == "SYN0001")
    for ctx in (AUDITOR, OTHER_DS, None):
        expect_raises(AccessDenied, lambda ctx=ctx: svc.investigate(ctx, "SYN0001", D))
    expect_raises(AccessDenied, lambda: svc.investigate(ANALYST, "../../etc", D), "invalid_employee_id")


@R.test("6b. the timeline cache never bypasses authorization (denied callers get nothing on a cache hit)")
def _():
    tmp = Path(tempfile.mkdtemp())
    svc = service(tmp)
    svc.investigate(ANALYST, "SYN0001", D)
    expect_raises(AccessDenied, lambda: svc.investigate(OTHER_DS, "SYN0001", D))
    expect_raises(AccessDenied, lambda: svc.investigate(AUDITOR, "SYN0001", D))
    svc.investigate(SENIOR, "SYN0001", D)
    check(svc.stats == {"cache_hits": 1, "cache_misses": 1, "denied": 2}, svc.stats)


@R.test("6c. raw evidence resolution: senior analyst only, own timeline's refs only, never another employee's")
def _():
    tmp = Path(tempfile.mkdtemp())
    svc = service(tmp)
    tl = svc.investigate(SENIOR, "SYN0001", D)["timeline"]
    ref = next(r for i in tl.items if i.kind == "file_copy" for r in i.refs)
    got = svc.resolve_evidence(SENIOR, "SYN0001", tl.timeline_key, ref)
    check(got["ref"] == ref and got["source_row"] is not None and "provenance" not in got)
    expect_raises(AccessDenied, lambda: svc.resolve_evidence(ANALYST, "SYN0001", tl.timeline_key, ref))
    expect_raises(AccessDenied, lambda: svc.resolve_evidence(SENIOR, "SYN0002", tl.timeline_key, ref),
                  "employee_mismatch")
    other = svc.investigate(SENIOR, "SYN0002", D)["timeline"]
    other_ref = next(r for i in other.items for r in i.refs)
    expect_raises(AccessDenied, lambda: svc.resolve_evidence(SENIOR, "SYN0001", tl.timeline_key, other_ref),
                  "reference_not_in_timeline")
    expect_raises(AccessDenied, lambda: svc.resolve_evidence(SENIOR, "SYN0001", "f" * 64, ref),
                  "timeline_not_built_in_this_service")
    expect_raises(AccessDenied, lambda: svc.resolve_evidence(SENIOR, "SYN0001", tl.timeline_key, "file:x; DROP"),
                  "invalid_reference")


@R.test("6d. every allowed and denied call is audited in a hash chain; an edited entry is detected")
def _():
    tmp = Path(tempfile.mkdtemp())
    svc = service(tmp)
    svc.investigate(ANALYST, "SYN0001", D)
    try:
        svc.investigate(AUDITOR, "SYN0001", D)
    except AccessDenied:
        pass
    log = LocalAuditLog(tmp / "audit.jsonl")
    v = log.verify()
    lines = (tmp / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    check(v["ok"] and v["entries"] == 2 and '"outcome": "denied"' in lines[1])
    rec = json.loads(lines[0])
    rec["outcome"] = "edited"
    (tmp / "audit.jsonl").write_text(json.dumps(rec) + "\n" + lines[1] + "\n", encoding="utf-8")
    check(not log.verify()["ok"])


@R.test("6e. the investigation service is offline: it imports no Supabase, HTTP or LLM client")
def _():
    src = (ROOT / "backend/services/timeline/investigation_service.py").read_text(encoding="utf-8")
    for w in ("supabase", "requests", "httpx", "socket", "groq", "genai", "LLMRouter"):
        check(w not in src, w)


R.save()
