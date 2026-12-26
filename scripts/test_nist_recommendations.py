"""Phase 8 tests: curated NIST knowledge base and the NistRecommender."""

from __future__ import annotations

import json
import shutil
import tempfile
from datetime import date
from pathlib import Path
from unittest import mock

from phase8_test_common import FakeStore, Recorder, check, ev, expect_raises

from backend.services.frameworks import nist_knowledge_base as NK
from backend.services.frameworks.attack_mapper import AttackMapper
from backend.services.frameworks.contracts import Recommendation
from backend.services.frameworks.nist_recommender import RULES, NistRecommender, check_language
from backend.services.timeline.timeline_builder import TimelineBuilder

R = Recorder("nist_recommendations")
KB = NK.load_nist_kb()
REC = NistRecommender(KB)
MAP = AttackMapper()
D = date(2010, 1, 6)


def run(events, alert_open=False):
    tl = TimelineBuilder(FakeStore(events)).build("SYN0001", D, "detection_time")
    ms = MAP.map(tl)
    return tl, ms, REC.recommend(tl, ms, alert_open=alert_open)


def usb_copy():
    return [ev("device", "2010-01-06T10:00"), ev("file", "2010-01-06T10:05"), ev("device", "2010-01-06T10:20", "Disconnect")]


@R.test("KB entries are copied verbatim from the pinned official sources (34 entries, hashes verified)")
def _():
    check(len(KB.entries) == len(NK.CURATED) == 34)
    s53, ver = NK._sp80053_index()
    csf, _ = NK._csf_index()
    for e in KB.entries.values():
        if e["source"] == "sp800_53r5":
            check(e["official_text"] == s53[e["identifier"]]["title"] and s53[e["identifier"]]["status"] != "withdrawn")
        else:
            check(e["official_text"] == csf[e["identifier"]]["title"], e)
    check(ver == "5.2.0" and KB.meta["sp800_61r3_cited_outcomes"] >= 100)
    return {"sp800_53_catalog": ver, "entries": len(KB.entries)}


@R.test("SP 800-61r3 entries cite CSF 2.0 outcomes that appear in the publication text")
def _():
    cited = NK._sp80061_ids()
    for e in KB.entries.values():
        if e["source"] == "sp800_61r3":
            check(e["identifier"] in cited and e["source_url"] == "https://doi.org/10.6028/NIST.SP.800-61r3", e)


@R.test("withdrawn, unknown or uncited identifiers are refused at build time")
def _():
    with mock.patch.object(NK, "CURATED", [("sp800_53r5", "MP-7(1)", "withdrawn control")]):
        expect_raises(NK.NistSourceError, NK.build_kb, "withdrawn")
    with mock.patch.object(NK, "CURATED", [("csf2", "DE.XX-99", "unknown")]):
        expect_raises(NK.NistSourceError, NK.build_kb, "missing")
    with mock.patch.object(NK, "CURATED", [("sp800_61r3", "GV.SC-01", "not chosen")]):
        cited = NK._sp80061_ids()
        if "GV.SC-01" in cited:
            NK.build_kb()                          # cited -> accepted (shows the check is real)
    with mock.patch.object(NK, "CURATED", [("sp800_61r3", "RC.CO-99", "uncited")]):
        expect_raises(NK.NistSourceError, NK.build_kb)


@R.test("a modified official source file is refused (hash mismatch)")
def _():
    tmp = Path(tempfile.mkdtemp())
    try:
        for s in NK.SOURCES.values():
            shutil.copy(NK.NIST_DIR / s["file"], tmp / s["file"])
        with open(tmp / NK.SOURCES["csf2"]["file"], "ab") as f:
            f.write(b" ")
        with mock.patch.object(NK, "NIST_DIR", tmp):
            expect_raises(NK.NistSourceError, NK.build_kb, "hash")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@R.test("recommendation rules use no employment, disciplinary, surveillance or revocation language")
def _():
    for rid, r in RULES.items():
        check(not check_language(r["action"]) and not check_language(r["explanation"]), rid)
    for bad in ("Terminate the employee", "start disciplinary action", "revoke their access", "covert surveillance",
                "suspend the account", "the employee should be fired"):
        check(check_language(bad), bad)


@R.test("removable-media copies trigger media-policy and device-logging reviews with verified controls")
def _():
    _, ms, recs = run(usb_copy())
    ids = {(r.recommendation_id, r.control_id) for r in recs}
    check(("REC-MEDIA-POLICY", "MP-7") in ids and ("REC-MEDIA-POLICY", "AC-20(2)") in ids, ids)
    check(("REC-DEVICE-LOGGING", "AU-3") in ids and ("REC-DEVICE-LOGGING", "PR.PS-04") in ids)
    check(any(r.recommendation_id == "REC-TRIAGE" for r in recs))        # T1052.001 candidate -> triage


@R.test("triage/preservation only with a candidate mapping or an open alert")
def _():
    _, ms, recs = run([ev("logon", "2010-01-06T08:00"), ev("logon", "2010-01-06T17:00", "Logoff")])
    check(not any(r.recommendation_id in ("REC-TRIAGE", "REC-PRESERVE") for r in recs))
    _, _, recs2 = run([ev("logon", "2010-01-06T08:00"), ev("logon", "2010-01-06T17:00", "Logoff")], alert_open=True)
    tri = [r for r in recs2 if r.recommendation_id == "REC-TRIAGE"]
    check(tri and tri[0].trigger["codes"] == ["alert_open"])


@R.test("data gaps trigger logging/coverage reviews (unpaired records, missing time zone, URL categories)")
def _():
    _, _, recs = run([ev("logon", "2010-01-06T08:00"), ev("logon", "2010-01-06T17:00", "Logoff", pc="PC-7"),
                      ev("http", "2010-01-06T10:00", categories=["job_site"])])
    by = {r.recommendation_id: r for r in recs}
    check("REC-AUDIT-COVERAGE" in by and by["REC-AUDIT-COVERAGE"].trigger["type"] == "data_gap")
    check("REC-TIMESTAMPS" in by and "REC-FEATURE-MAPPING" in by)


@R.test("cloud-site or attachment patterns trigger DLP coverage + correlation reviews, not findings")
def _():
    _, _, recs = run(usb_copy() + [ev("http", "2010-01-06T10:30", categories=["cloud_storage"])])
    by = {r.recommendation_id for r in recs}
    check({"REC-DLP-COVERAGE", "REC-CORRELATE"} <= by, by)
    dlp = next(r for r in recs if r.recommendation_id == "REC-DLP-COVERAGE")
    check("not evidence that data was transferred" in " ".join(dlp.limitations))


@R.test("every recommendation: id, trigger, framework+version, control id, official text, explanation, action, "
        "DOI source URL, limitations, disclaimer")
def _():
    _, _, recs = run(usb_copy() + [ev("http", "2010-01-06T10:30", categories=["cloud_storage"]),
                                   ev("email", "2010-01-06T10:40", n_external=1, attachments=1)], alert_open=True)
    check(len(recs) >= 20)
    for r in recs:
        check(isinstance(r, Recommendation) and r.trigger["type"] in ("evidence", "data_gap"))
        check(r.source_url.startswith("https://doi.org/10.6028/NIST.") and r.official_text and r.limitations)
        check(r.framework in ("NIST SP 800-53 Rev. 5", "NIST CSF 2.0", "NIST SP 800-61 Rev. 3") and r.disclaimer)
        check(KB.get(f"{ {'NIST SP 800-53 Rev. 5': 'sp800_53r5', 'NIST CSF 2.0': 'csf2', 'NIST SP 800-61 Rev. 3': 'sp800_61r3'}[r.framework]}:{r.control_id}")["official_text"] == r.official_text)
        check(not check_language(r.organizational_action))
    return len(recs)


@R.test("the recommender returns data only: no side effects on files, network or the database")
def _():
    from phase8_test_common import ROOT
    import inspect
    from backend.services.frameworks import nist_recommender as NR
    src = inspect.getsource(NR)
    for word in ("requests.", "socket", "subprocess", ".insert(", ".update(", ".delete(", "open(", "supabase"):
        check(word not in src, word)
    check(json.dumps([r.__dict__ for r in run(usb_copy())[2]], default=str))


R.save()
