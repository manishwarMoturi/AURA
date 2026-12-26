"""Phase 8 tests: frozen sequence rules P1-P5 (boundaries, cutoff, post-assessment labelling)."""

from __future__ import annotations

import hashlib
import json
from datetime import date

from phase8_test_common import FakeStore, Recorder, check, ev

from backend.services.timeline import configuration as C
from backend.services.timeline.timeline_builder import TimelineBuilder

R = Recorder("sequence_patterns")
D = date(2010, 1, 6)
# v1.0 hash 9ee85e19...2255; v1.1 changes rule LOGIC only (ambiguity, strict order, post-assessment completion),
# parameters are identical. Frozen before any v1.1 CERT run.
FROZEN_RULES_SHA256 = "bc4d4e9f4c15dcde74685afc12e6bfc935d0efc4359a29714c0bbbbc99857389"


def pats(events, mode="detection_time", pid=None):
    tl = TimelineBuilder(FakeStore(events)).build("SYN0001", D, mode, 3, 3)
    return [p for p in tl.patterns if pid is None or p.pattern_id == pid]


def usb_copy(t0="2010-01-06T21:00", t_copy="2010-01-06T21:05", t1="2010-01-06T21:20", pc="PC-0001"):
    return [ev("device", t0, pc=pc), ev("file", t_copy, pc=pc), ev("device", t1, "Disconnect", pc=pc)]


@R.test("rule configuration is frozen (hash of versioned parameters unchanged)")
def _():
    blob = json.dumps({"version": C.SEQUENCE_RULES_VERSION, "rules": C.SEQUENCE_RULE_PARAMS,
                       "timeline": C.TIMELINE_PARAMS, "wh": [C.WORK_START_HOUR, C.WORK_END_HOUR],
                       "url": C.URL_CATEGORY_KEYWORDS}, sort_keys=True)
    check(hashlib.sha256(blob.encode()).hexdigest() == FROZEN_RULES_SHA256,
          "rule parameters changed without a new SEQUENCE_RULES_VERSION")
    return C.SEQUENCE_RULES_VERSION


@R.test("P1: removable-media copy inside an observed USB window matches with typed conditions")
def _():
    p = pats(usb_copy(), pid="P1")
    check(len(p) == 1 and p[0].relation == "inferred_temporal_association", p)
    check("removable_media_copies_observed=1" in p[0].matched_conditions)
    check({"device_identifier", "file_sensitivity", "authorization_status"} <= set(p[0].missing_conditions))
    check(any("causation" in x for x in p[0].limitations))


@R.test("P1: isolated USB use (no copy) or a copy outside any window does not match")
def _():
    check(not pats([ev("device", "2010-01-06T10:00"), ev("device", "2010-01-06T10:10", "Disconnect")], pid="P1"))
    check(not pats([ev("device", "2010-01-06T10:00"), ev("device", "2010-01-06T10:10", "Disconnect"),
                    ev("file", "2010-01-06T10:30")], pid="P1"))


@R.test("P2: after-hours session with device activity matches; a daytime session with USB does not")
def _():
    night = [ev("logon", "2010-01-06T20:30")] + usb_copy() + [ev("logon", "2010-01-06T22:00", "Logoff")]
    p = pats(night, pid="P2")
    check(len(p) == 1 and p[0].relation == "temporal_containment", p)
    day = [ev("logon", "2010-01-06T08:00")] + usb_copy("2010-01-06T10:00", "2010-01-06T10:05", "2010-01-06T10:20") + \
          [ev("logon", "2010-01-06T17:00", "Logoff")]
    check(not pats(day, pid="P2"))


@R.test("P2: working late without device activity does not match (ordinary activity)")
def _():
    late = [ev("logon", "2010-01-06T19:00"), ev("email", "2010-01-06T21:00"), ev("logon", "2010-01-06T22:30", "Logoff")]
    check(not pats(late))


@R.test("P3 boundary: cloud visit exactly 60 min from a copy matches; 61 min does not")
def _():
    base = usb_copy("2010-01-06T10:00", "2010-01-06T10:05", "2010-01-06T10:20")
    at60 = base + [ev("http", "2010-01-06T11:05", categories=["cloud_storage"])]
    at61 = base + [ev("http", "2010-01-06T11:06", categories=["cloud_storage"])]
    p = pats(at60, pid="P3")
    check(len(p) == 1 and "upload_or_transfer_evidence" in p[0].missing_conditions, p)
    check(not pats(at61, pid="P3"))


@R.test("P3: cloud visits without removable-media activity do not match")
def _():
    check(not pats([ev("http", "2010-01-06T10:00", categories=["cloud_storage"])], pid="P3"))


@R.test("P4 boundary: external attachment email 120 min after device activity matches; 121 min does not")
def _():
    base = usb_copy("2010-01-06T10:00", "2010-01-06T10:05", "2010-01-06T10:20")
    ok = base + [ev("email", "2010-01-06T12:05", n_external=1, attachments=1)]
    late = base + [ev("email", "2010-01-06T12:06", n_external=1, attachments=1)]
    p = pats(ok, pid="P4")
    check(len(p) == 1 and "link_between_copied_files_and_attachments" in p[0].missing_conditions, p)
    # 12:05 is exactly 120 min after the 10:05 copy (inclusive); at 12:06 the copy (121 min) and the
    # window start (10:00, 126 min) are both outside the rule window
    check(not pats(late, pid="P4"))


@R.test("P4: internal-only email, or external email without attachments, does not match")
def _():
    base = usb_copy("2010-01-06T10:00", "2010-01-06T10:05", "2010-01-06T10:20")
    check(not pats(base + [ev("email", "2010-01-06T10:30", n_external=0, attachments=2)], pid="P4"))
    check(not pats(base + [ev("email", "2010-01-06T10:30", n_external=2, attachments=0)], pid="P4"))


@R.test("P4: email BEFORE the device activity does not match (direction matters)")
def _():
    check(not pats([ev("email", "2010-01-06T09:30", n_external=1, attachments=1)] +
                   usb_copy("2010-01-06T10:00", "2010-01-06T10:05", "2010-01-06T10:20"), pid="P4"))


@R.test("P5: two after-hours sessions with device activity match; one does not")
def _():
    s1 = [ev("logon", "2010-01-05T21:00")] + usb_copy("2010-01-05T21:10", "2010-01-05T21:12", "2010-01-05T21:20") + \
         [ev("logon", "2010-01-05T22:00", "Logoff")]
    s2 = [ev("logon", "2010-01-06T21:00")] + usb_copy() + [ev("logon", "2010-01-06T22:00", "Logoff")]
    check(len(pats(s1 + s2, pid="P5")) == 1 and not pats(s2, pid="P5"))


@R.test("detection-time patterns never use events after the cutoff")
def _():
    evs = usb_copy("2010-01-06T23:30", "2010-01-06T23:40", "2010-01-07T00:10") + \
          [ev("http", "2010-01-07T00:20", categories=["cloud_storage"])]
    det = pats(evs, pid="P3")
    ret = pats(evs, mode="retrospective", pid="P3")
    check(not det and len(ret) == 1, (det, ret))


@R.test("retrospective patterns that rely only on later days are post-assessment context")
def _():
    evs = usb_copy("2010-01-08T10:00", "2010-01-08T10:05", "2010-01-08T10:20")
    p = pats(evs, mode="retrospective", pid="P1")
    check(len(p) == 1 and p[0].phase == "after" and p[0].post_assessment_context)


@R.test("every match lists matched and missing conditions, limitations, parameters and capped refs")
def _():
    evs = [ev("logon", "2010-01-06T20:30")] + usb_copy() + [ev("logon", "2010-01-06T22:00", "Logoff"),
                                                            ev("http", "2010-01-06T21:10", categories=["cloud_storage"]),
                                                            ev("email", "2010-01-06T21:30", n_external=1, attachments=1)]
    ps = pats(evs)
    check({p.pattern_id for p in ps} == {"P1", "P2", "P3", "P4"}, [p.pattern_id for p in ps])
    for p in ps:
        check(p.matched_conditions and p.missing_conditions and p.limitations and p.parameters is not None, p)
        check(len(p.refs) <= C.TIMELINE_PARAMS["max_refs_per_item"] and p.pattern_version == C.SEQUENCE_RULES_VERSION)


R.save({"frozen_rules_sha256": FROZEN_RULES_SHA256})
