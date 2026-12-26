"""Phase 8 tests: timeline/framework persistence (migration 006 mirror), invariance, live status."""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import subprocess
import sys
from datetime import date
from pathlib import Path

from phase8_test_common import ROOT, FakeStore, Recorder, check, ev, expect_raises

from backend.services.frameworks.attack_mapper import AttackMapper
from backend.services.frameworks.nist_knowledge_base import load_nist_kb
from backend.services.frameworks.nist_recommender import NistRecommender
from backend.services.timeline.persistence import LocalTimelineStore, TimelinePersistenceError, to_rows
from backend.services.timeline.timeline_builder import TimelineBuilder

R = Recorder("timeline_persistence")
D = date(2010, 1, 6)
EMP, OTHER, ASSESS, ALERT = "e-1", "e-2", "a-1", "al-1"
REC = NistRecommender(load_nist_kb())
PROTECTED = [ROOT / "data/processed/agent_results/per_day_summary.json",
             ROOT / "data/processed/agent_results/agent_results_cert.jsonl",
             ROOT / "data/processed/local_db/aura_local_db.json",
             ROOT / "data/processed/risk_eval/signals.parquet",
             ROOT / "models/risk_scoring/scoring_config_v1.json",
             ROOT / "models/risk_scoring/normalization_tables.json",
             ROOT / "models/tabular/model_metadata.json"]


def sha(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


BEFORE = {str(p.relative_to(ROOT)): sha(p) for p in PROTECTED if p.exists()}


def bundle(mode="retrospective", emp=EMP, **kw):
    events = [ev("logon", "2010-01-06T21:00"), ev("device", "2010-01-06T21:10"), ev("file", "2010-01-06T21:15"),
              ev("device", "2010-01-06T22:00", "Disconnect"), ev("logon", "2010-01-06T23:00", "Logoff"),
              ev("file", "2010-01-07T09:00")]
    tl = TimelineBuilder(FakeStore(events)).build("SYN0001", D, mode)
    ms = AttackMapper().map(tl)
    return tl, ms, REC.recommend(tl, ms), to_rows(tl, ms, REC.recommend(tl, ms), emp, **kw)


def store():
    return LocalTimelineStore({EMP: {"source_dataset": "cert_r4.2"}, OTHER: {"source_dataset": "cert_r4.2"}},
                              {ASSESS: {"employee_id": EMP, "activity_date": "2010-01-06"}},
                              {ALERT: {"employee_id": EMP}})


@R.test("rows: deterministic ids, versions, mode/window/cutoff in identity, no raw URLs or addresses")
def _():
    _, _, _, (t1, m1, r1) = bundle()
    _, _, _, (t2, _, _) = bundle()
    _, _, _, (t3, _, _) = bundle("detection_time")
    check(t1["id"] == t2["id"] and t1["timeline_key"] == t2["timeline_key"])
    check(t3["id"] != t1["id"] and t3["window_end"] == "2010-01-06" and t3["cutoff"] == "2010-01-07T00:00:00")
    for k in ("normalization_version", "index_version", "builder_version", "sequence_rules_version",
              "url_category_version"):
        check(t1[k], k)
    check(all(m["attack_version"] == "20.1" and len(m["framework_source_sha256"]) == 64 for m in m1))
    check(all(r["kb_version"] and r["rule_version"] for r in r1))
    return {"timeline_id": t1["id"], "mappings": len(m1), "recommendations": len(r1)}


@R.test("idempotent persistence: a second insert creates nothing; versions are not overwritten")
def _():
    s = store()
    _, _, _, rows = bundle(risk_assessment_id=ASSESS, alert_id=ALERT)
    a = s.insert_bundle(*rows)
    b = s.insert_bundle(*copy.deepcopy(rows))
    check(a["timeline_created"] and not b["timeline_created"] and b["mappings_created"] == 0
          and b["recommendations_created"] == 0, (a, b))
    t, m, r = copy.deepcopy(rows)
    t["stats"] = {"changed": True}
    c = s.insert_bundle(t, m, r)
    check(not c["timeline_created"] and next(iter(s.tables["investigation_timelines"].values()))["stats"] != {"changed": True})
    return s.counts()


@R.test("rejected: detection-time window with future days, span > 30 days, cutoff != window end")
def _():
    _, _, _, (t, m, r) = bundle("detection_time")
    for field, val, code in (("window_end", "2010-01-07", "it_detection_time_no_future"),
                             ("window_start", "2009-12-01", "it_window_span"),
                             ("cutoff", "2010-01-08T00:00:00", "it_cutoff_is_window_end")):
        bad = copy.deepcopy(t)
        bad[field] = val
        if field == "window_end":
            bad["cutoff"] = "2010-01-08T00:00:00"
        expect_raises(TimelinePersistenceError, lambda bad=bad: store().insert_bundle(bad, [], []), code)


@R.test("rejected: wrong employee/dataset, another employee's assessment or alert, cross-employee children")
def _():
    _, _, _, (t, m, r) = bundle()
    s = LocalTimelineStore({EMP: {"source_dataset": "cert_r6.2"}})
    expect_raises(TimelinePersistenceError, lambda: s.insert_bundle(t, m, r), "it_employee_dataset")
    _, _, _, (t2, m2, r2) = bundle(emp=OTHER, risk_assessment_id=ASSESS)
    expect_raises(TimelinePersistenceError, lambda: store().insert_bundle(t2, m2, r2), "it_assessment_consistent")
    _, _, _, (t3, m3, r3) = bundle(emp=OTHER, alert_id=ALERT)
    expect_raises(TimelinePersistenceError, lambda: store().insert_bundle(t3, m3, r3), "it_alert_same_employee")
    mm = copy.deepcopy(m)
    mm[0]["employee_id"] = OTHER
    expect_raises(TimelinePersistenceError, lambda: store().insert_bundle(t, mm, r), "am_timeline_same_employee")
    rr = copy.deepcopy(r)
    rr[0]["employee_id"] = OTHER
    expect_raises(TimelinePersistenceError, lambda: store().insert_bundle(t, m, rr), "sr_timeline_same_employee")


@R.test("rejected: URL/address in items, status/strength mismatch, mapping without pattern, bad URLs, "
        "employment actions")
def _():
    _, _, _, (t, m, r) = bundle()
    bad = copy.deepcopy(t)
    bad["items"][0]["summary"]["note"] = "see https://wikileaks.org or a@b.com"
    expect_raises(TimelinePersistenceError, lambda: store().insert_bundle(bad, m, r), "it_no_urls_or_addresses")
    cand = next(x for x in m if x["status"] == "candidate_mapping")
    for change, code in (({"evidence_strength": "none"}, "am_strength_status"),
                         ({"supporting_patterns": []}, "am_mapping_needs_pattern"),
                         ({"reference_url": "https://example.org/T1052"}, "reference_url"),
                         ({"status": "confirmed"}, "status")):
        mm = [dict(cand, **change)]
        expect_raises(TimelinePersistenceError, lambda mm=mm: store().insert_bundle(t, mm, []), code)
    for change, code in (({"organizational_action": "Terminate the employee's contract."}, "sr_no_employment_actions"),
                         ({"organizational_action": "Revoke access automatically."}, "sr_no_employment_actions"),
                         ({"source_url": "https://blog.example/nist"}, "source_url"),
                         ({"trigger": {"type": "risk_score"}}, "sr_trigger_typed")):
        rr = [dict(r[0], **change)]
        expect_raises(TimelinePersistenceError, lambda rr=rr: store().insert_bundle(t, [], rr), code)


@R.test("migration 006 validated on local PostgreSQL 17 (fresh validator run)", category="sql_local")
def _():
    p = subprocess.run([sys.executable, str(ROOT / "scripts/validate_migrations_local.py")], cwd=ROOT,
                       capture_output=True, text=True, timeout=900)
    d = json.loads((ROOT / "reports/migration_validation_local.json").read_text(encoding="utf-8"))
    by = {}
    for x in d["results"]:
        g = by.setdefault(x["group"], [0, 0])
        g[0 if x["passed"] else 1] += 1
    check(p.returncode == 0 and d["n_failed"] == 0 and by.get("006", [0, 1]) == [73, 0], (p.returncode, by))
    return {"total": d["n_tests"], "failed": d["n_failed"], "by_group": by, "pgvector_validated": d["pgvector_validated"]}


@R.test("Phase 8 code never reads ground truth, risk writers or agent writers (static check)")
def _():
    bad = ("ground_truth", "datasets/answers", "insiders.csv", "scoring_config", "seed_risk", "risk_scoring.engine",
           "agents.persistence", "repositories")
    for pkg in ("backend/services/timeline", "backend/services/frameworks"):
        for f in (ROOT / pkg).glob("*.py"):
            tree = ast.parse(f.read_text(encoding="utf-8"))
            code_strings = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                            and not (n.col_offset == 4 or n.col_offset == 0)]
            imports = [getattr(n, "module", "") or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
            imports += [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
            for b in bad:
                check(not any(b in i for i in imports), f"{f.name} imports {b}")
                if b != "repositories":       # an English word inside official NIST text; imports suffice
                    check(not any(b in s for s in code_strings), f"{f.name} references {b}")


@R.test("existing risk scores, agent results and model metadata are byte-identical after the Phase 8 runs")
def _():
    after = {str(p.relative_to(ROOT)): sha(p) for p in PROTECTED if p.exists()}
    check(after == BEFORE and len(after) == len(PROTECTED), set(BEFORE.items()) ^ set(after.items()))
    return {k: v[:12] for k, v in after.items()}


LIVE_GROUPS = {"live migration 006 schema / RLS / grants": ("[schema]", "[security]"),
               "live timeline persistence and idempotency": ("[persistence]", "[idempotency]", "[identity]",
                                                            "[temporal]", "[ambiguity]", "[grounding]"),
               "live immutability (UPDATE/DELETE refused for service_role)": ("[immutability]", "[constraint]"),
               "live 006 audit triggers": ("[audit]",)}
if "--live" in sys.argv:
    # executes the live checks against Supabase (writes only the six approved investigations, insert-if-absent)
    proc = subprocess.run([sys.executable, str(ROOT / "scripts/persist_investigations_live.py"), "--runs", "2"],
                          capture_output=True, text=True, encoding="utf-8", timeout=900)
    live = json.loads((ROOT / "reports/phase8_live_test_results.json").read_text(encoding="utf-8")) \
        if proc.returncode == 0 else {"tests": []}
    for gname, prefixes in LIVE_GROUPS.items():
        sub = [t for t in live["tests"] if t["test"].startswith(prefixes)]

        @R.test(gname, "supabase_live")
        def _(sub=sub, rc=proc.returncode, err=proc.stderr[-400:]):
            check(rc == 0, err)
            check(sub and all(t["status"] == "PASS" for t in sub),
                  [(t["test"], t["status"]) for t in sub if t["status"] != "PASS"])
            return {"checks": len(sub), "source": "reports/phase8_live_test_results.json"}
else:
    for gname in LIVE_GROUPS:
        R.blocked(gname, "live check not executed in this offline run (use --live)")
R.blocked("11 identity-based authorization tests (analyst / senior analyst / auditor / outsider sessions)",
          "deferred by the user: no Supabase Auth test accounts", status="DEFERRED")
R.save()
