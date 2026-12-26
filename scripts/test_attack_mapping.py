"""Phase 8 tests: pinned ATT&CK knowledge base and the evidence-grounded AttackMapper."""

from __future__ import annotations

import inspect
import json
import shutil
import tempfile
from datetime import date
from pathlib import Path

from phase8_test_common import FakeStore, Recorder, check, ev, expect_raises

from backend.services.frameworks import attack_knowledge_base as AK
from backend.services.frameworks.attack_mapper import RULES, AttackMapper
from backend.services.frameworks.contracts import EVIDENCE_STRENGTHS, MAPPING_STATUSES
from backend.services.timeline.timeline_builder import TimelineBuilder

R = Recorder("attack_mapping")
KB = AK.load_attack_kb()
MAPPER = AttackMapper(KB)
D = date(2010, 1, 6)


def tl_of(events, mode="detection_time"):
    return TimelineBuilder(FakeStore(events)).build("SYN0001", D, mode, 3, 3)


def maps(events, mode="detection_time"):
    return {m.technique_id: m for m in MAPPER.map(tl_of(events, mode))}


def usb_copy(t0="2010-01-06T10:00", tc="2010-01-06T10:05", t1="2010-01-06T10:20"):
    return [ev("device", t0), ev("file", tc), ev("device", t1, "Disconnect")]


@R.test("pinned bundle: SHA-256, ATT&CK version 20.1, counts, revoked/deprecated handling")
def _():
    m = KB.meta
    check(m["sha256"] == AK.ATTACK_SHA256 and KB.version == "20.1" and "v20.1" in m["source_url"], m)
    c = m["counts"]
    check(c["active_techniques"] == 227 and c["active_subtechniques"] == 479 and c["revoked"] == 149
          and c["deprecated"] == 12, c)
    return c


@R.test("a modified bundle is refused (hash mismatch), never silently used")
def _():
    tmp = Path(tempfile.mkdtemp())
    try:
        p = tmp / "enterprise-attack-20.1.json"
        shutil.copy(AK.ATTACK_FILE, p)
        with open(p, "ab") as f:
            f.write(b" ")
        expect_raises(AK.FrameworkSourceError, lambda: AK.build_index(p), "hash mismatch")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@R.test("revoked techniques resolve to their replacement; revoked/deprecated are never usable targets")
def _():
    rev = next(t for t in KB._t.values() if t.revoked and t.revoked_by)
    dep = next(t for t in KB._t.values() if t.deprecated and not t.revoked)
    check(KB.resolve(rev.technique_id).technique_id == rev.revoked_by and KB.resolve(rev.technique_id).usable)
    expect_raises(AK.FrameworkSourceError, lambda: KB.require_usable(rev.technique_id, rev.name), "revoked")
    expect_raises(AK.FrameworkSourceError, lambda: KB.require_usable(dep.technique_id, dep.name), "deprecated")
    return {"revoked": f"{rev.technique_id}->{rev.revoked_by}", "deprecated": dep.technique_id}


@R.test("mapping table techniques exist, are active and carry their official names in v20.1")
def _():
    for rid, r in RULES.items():
        t = KB.require_usable(r["technique_id"], r["technique_name"])
        check(t.url.startswith("https://attack.mitre.org/techniques/"), t.url)
    expect_raises(AK.FrameworkSourceError, lambda: KB.require_usable("T1052.001", "Exfiltration Over USB Drive"),
                  "name")
    return {r["technique_id"]: r["technique_name"] for r in RULES.values()}


@R.test("T1052.001: copies inside a USB window -> candidate_mapping, limited; never 'unauthorised' asserted")
def _():
    m = maps(usb_copy())["T1052.001"]
    check(m.status == "candidate_mapping" and m.evidence_strength == "limited" and m.supporting_patterns == ("P1",))
    check("authorisation status of the copy" in m.required_unobserved)
    check(not any("unauthori" in x.lower() and "not" not in x.lower() for x in m.observed_behavior), m.observed_behavior)


@R.test("T1052.001: the same copies inside an after-hours session -> moderate (still a candidate only)")
def _():
    evs = [ev("logon", "2010-01-06T20:30")] + usb_copy("2010-01-06T21:00", "2010-01-06T21:05", "2010-01-06T21:20") + \
          [ev("logon", "2010-01-06T22:00", "Logoff")]
    m = maps(evs)["T1052.001"]
    check(m.status == "candidate_mapping" and m.evidence_strength == "moderate" and "P2" in m.supporting_patterns)


@R.test("isolated USB use (no copies) -> T1052.001 no_mapping (ordinary activity)")
def _():
    m = maps([ev("device", "2010-01-06T10:00"), ev("device", "2010-01-06T10:10", "Disconnect")])["T1052.001"]
    check(m.status == "no_mapping" and m.evidence_strength == "none")


@R.test("T1074.001 requires staging evidence: ordinary copying always yields no_mapping")
def _():
    m = maps(usb_copy())["T1074.001"]
    check(m.status == "no_mapping" and any("local" in x for x in m.required_unobserved), m)


@R.test("T1567.002: cloud-site visits alone -> no_mapping; near a copy -> context_only, never candidate")
def _():
    alone = maps([ev("http", "2010-01-06T10:00", categories=["cloud_storage"])])["T1567.002"]
    check(alone.status == "no_mapping")
    near = maps(usb_copy() + [ev("http", "2010-01-06T10:30", categories=["cloud_storage"])])["T1567.002"]
    check(near.status == "context_only" and near.evidence_strength == "weak" and near.supporting_patterns == ("P3",))
    check("an upload or transfer to the service" in near.required_unobserved)


@R.test("T1048: external email with attachments alone -> no_mapping; after device activity -> context_only")
def _():
    alone = maps([ev("email", "2010-01-06T10:00", n_external=2, attachments=3)])["T1048"]
    check(alone.status == "no_mapping")
    after = maps(usb_copy() + [ev("email", "2010-01-06T10:40", n_external=1, attachments=1)])["T1048"]
    check(after.status == "context_only" and after.evidence_strength == "weak")


@R.test("T1078: after-hours logons or several computers -> no_mapping, never a candidate")
def _():
    evs = [ev("logon", "2010-01-06T05:00", pc="PC-1"), ev("logon", "2010-01-06T06:00", "Logoff", pc="PC-1"),
           ev("logon", "2010-01-06T09:00", pc="PC-2"), ev("logon", "2010-01-06T10:00", "Logoff", pc="PC-2")]
    m = maps(evs)["T1078"]
    check(m.status == "no_mapping" and len(m.observed_behavior) == 2, m.observed_behavior)


@R.test("ordinary activity (working late, job-site browsing, email) produces no candidate or context mapping")
def _():
    evs = [ev("logon", "2010-01-06T19:00"), ev("http", "2010-01-06T21:00", categories=["job_site"]),
           ev("email", "2010-01-06T21:10", n_external=1, attachments=1), ev("logon", "2010-01-06T23:00", "Logoff")]
    ms = maps(evs)
    check(all(m.status == "no_mapping" for m in ms.values()), {k: m.status for k, m in ms.items()})


@R.test("mapper inputs are only the timeline: no risk score, agent strength, alert or label parameters")
def _():
    check(list(inspect.signature(AttackMapper.map).parameters) == ["self", "tl"])
    src = inspect.getsource(AttackMapper)
    for word in ("daily_score", "signal_strength", "risk_band", "ground_truth", "label"):
        check(word not in src, word)


@R.test("every mapping: id, name, version, rule, status, qualitative strength, refs, observed, unobserved, "
        "limitations, official URL, disclaimer")
def _():
    evs = [ev("logon", "2010-01-06T20:30")] + usb_copy("2010-01-06T21:00", "2010-01-06T21:05", "2010-01-06T21:20") + \
          [ev("logon", "2010-01-06T22:00", "Logoff"), ev("http", "2010-01-06T21:10", categories=["cloud_storage"]),
           ev("email", "2010-01-06T21:30", n_external=1, attachments=1)]
    for m in MAPPER.map(tl_of(evs)):
        check(m.status in MAPPING_STATUSES and m.evidence_strength in EVIDENCE_STRENGTHS, m)
        check(m.attack_version == "20.1" and m.rule_version and m.mapping_table_version == "attack_mapping_table_v1.1")
        check(m.reference_url == KB.get(m.technique_id).url and m.disclaimer and m.required_unobserved and m.limitations)
        check(m.event_refs and m.observed_behavior)
        check("strong" not in m.evidence_strength and "%" not in json.dumps(m.__dict__, default=str))


@R.test("retrospective-only evidence yields post-assessment-context mappings")
def _():
    m = maps(usb_copy("2010-01-08T10:00", "2010-01-08T10:05", "2010-01-08T10:20"), mode="retrospective")["T1052.001"]
    check(m.status == "candidate_mapping" and m.phase == "after" and m.post_assessment_context)


# ------------------------------- CERT ---------------------------------------
B = TimelineBuilder()


@R.test("CERT CCL0068 2010-11-29: email-volume change does not produce an exfiltration mapping", "cert_integration")
def _():
    out = {}
    for mode in ("detection_time", "retrospective"):
        ms = {m.technique_id: m for m in MAPPER.map(B.build("CCL0068", date(2010, 11, 29), mode))}
        for t in ("T1048", "T1567.002", "T1052.001"):
            if t in ms:
                check(ms[t].status != "candidate_mapping" or t == "T1052.001", (mode, t, ms[t].status))
        if "T1048" in ms:
            check(ms["T1048"].status in ("no_mapping", "context_only"), ms["T1048"].status)
        out[mode] = {k: (v.status, v.evidence_strength) for k, v in ms.items()}
    check(all(v[0] != "candidate_mapping" for k, v in out["detection_time"].items() if k in ("T1048", "T1567.002")))
    return out


@R.test("CERT BDV0168 2010-07-30: removable-media copies give a T1052.001 candidate (strength qualitative)",
        "cert_integration")
def _():
    ms = {m.technique_id: m for m in MAPPER.map(B.build("BDV0168", date(2010, 7, 30)))}
    check(ms["T1052.001"].status == "candidate_mapping" and ms["T1074.001"].status == "no_mapping")
    return {k: (v.status, v.evidence_strength) for k, v in ms.items()}



@R.test("mapping phase: assessed_day if any supporting pattern is on the assessed day; post-assessment only if all are")
def _():
    both = usb_copy("2010-01-04T10:00", "2010-01-04T10:05", "2010-01-04T10:20") + usb_copy()
    m = maps(both)["T1052.001"]
    check(m.status == "candidate_mapping" and m.phase == "assessed_day" and not m.post_assessment_context, m.phase)
    only_before = usb_copy("2010-01-04T10:00", "2010-01-04T10:05", "2010-01-04T10:20")
    m = maps(only_before)["T1052.001"]
    check(m.phase == "before" and not m.post_assessment_context, m.phase)
    later = usb_copy("2010-01-07T10:00", "2010-01-07T10:05", "2010-01-07T10:20")
    m = maps(later, "retrospective")["T1052.001"]
    check(m.phase == "after" and m.post_assessment_context, m.phase)
    check("T1052.001" not in maps(later) or maps(later)["T1052.001"].status != "candidate_mapping")

R.save()
