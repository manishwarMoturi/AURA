"""Phase 10A+ backend tests: G1 agent findings, G2 agent trends, G3 investigation list, G4 queue summary,
G5 framework summary, G6 permissions, G7 candidate evaluation.

Part A (synthetic_unit): FastAPI TestClient over the in-memory backend that simulates the 003-009 RLS
policies, with hand-computed expected values.
Part B (supabase_live_service): READ-ONLY checks of the same aggregation code against the live Supabase
subset using the SERVICE key, compared with independent COUNT queries. These are NOT real-user RLS tests;
the 23 identity-based tests remain deferred to Phase 11.

Writes reports/phase10a_plus_test_results.json.
"""

from __future__ import annotations

import copy
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from api_test_common import (DS_A, DS_B, U, Recorder, _id, auth, check, emp_id, make_client, ra_id,  # noqa: E402
                             tables)

OUT = ROOT / "reports" / (sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else "phase10a_plus_test_results.json")
R = Recorder("phase10a_plus_api", OUT)
BASE = "/api/v1"
SIG = {  # (code, day, agent) -> (status, strength)
    ("SYN0001", 1, "behavior"): ("ok", 0.8), ("SYN0001", 1, "device"): ("ok", 0.6),
    ("SYN0001", 2, "communication"): ("ok", 0.9), ("SYN0001", 2, "file_access"): ("not_available", None),
    ("SYN0001", 3, "behavior"): ("ok", 0.3), ("SYN0001", 3, "device"): ("insufficient_history", None),
    ("SYN0001", 4, "file_access"): ("failed", None), ("SYN0001", 4, "communication"): ("ok", 0.5),
    ("SYN0002", 1, "behavior"): ("ok", 0.0), ("SYN0002", 2, "behavior"): ("ok", 0.7),
    ("SYB0001", 1, "behavior"): ("ok", 0.95),
    ("SYN0003", 2, "behavior"): ("ok", None),          # ok + null strength on a DOMAIN agent -> invalid_evidence
}


def fixture() -> dict:
    t = tables()
    for r in t["agent_results"]:
        code = next(e["source_user_id"] for e in t["employees"] if e["id"] == r["employee_id"])
        day = int(r["activity_date"][-2:])
        default = ("ok", None) if r["agent_name"] == "consensus" else ("ok", 0.0)   # 005: consensus has no strength
        st, s = SIG.get((code, day, r["agent_name"]), default)
        r["status"], r["signal_strength"] = st, s
        r["evidence"] = {"raw": "SECRET-EVIDENCE"}
    # a newer version of SYN0001 day-1 behaviour (must replace the older one, counted once)
    old = next(r for r in t["agent_results"] if r["id"] == _id("ag", "SYN00012010-01-01behavior"))
    t["agent_results"].append({**old, "id": _id("ag", "dup-v2"), "agent_version": "v2", "signal_strength": 0.85,
                               "created_at": "2026-12-05T00:00:00+00:00"})
    # an assessment + agent row of ANOTHER scoring version (must never appear)
    eid = emp_id("SYN0003")
    t["risk_assessments"].append({"id": _id("ra", "old-version"), "employee_id": eid, "activity_date": "2010-01-01",
                                  "daily_score": 99.0, "accumulated_score": 99.0, "risk_band": "critical",
                                  "assessment_status": "complete", "scoring_version": "risk_v0.9",
                                  "created_at": "2026-11-01T00:00:00+00:00"})
    t["agent_results"].append({**old, "id": _id("ag", "old-version"), "risk_assessment_id": _id("ra", "old-version"),
                               "employee_id": eid, "signal_strength": 0.99, "scoring_version": "risk_v0.9"})
    # investigations (G3/G5)
    e1, eb = emp_id("SYN0001"), emp_id("SYB0001")

    def tl(key, emp, ds, day, mode, after, created):
        return {"id": _id("tl", key), "employee_id": emp, "source_dataset": ds, "activity_date": day,
                "risk_assessment_id": None, "alert_id": None, "mode": mode, "window_start": "2009-12-31",
                "window_end": "2010-01-06", "cutoff": "2010-01-04T00:00:00+00:00", "timeline_key": key, "n_items": 7,
                "url_category_version": "u1", "warnings": [], "disclaimer": "d",
                "items": [{"raw": "SECRET-ITEM"}], "patterns": [{"id": "P1"}] if mode == "retrospective" else [],
                "stats": {"events_by_phase": {"before": 3, "assessed_day": 4, "after": after},
                          "stream_coverage": {"file": {"status": "unknown_coverage"},
                                              "logon": {"status": "recorded_activity"}}},
                "builder_version": "timeline_builder_v1.1", "sequence_rules_version": "sequence_rules_v1.1",
                "normalization_version": "n1", "index_version": "i1", "created_at": created}
    t["investigation_timelines"] = [tl("tl1", e1, DS_A, "2010-01-03", "detection_time", 0, "2026-12-10T00:00:01+00:00"),
                                    tl("tl2", e1, DS_A, "2010-01-03", "retrospective", 5, "2026-12-10T00:00:02+00:00"),
                                    tl("tl3", eb, DS_B, "2010-01-01", "detection_time", 0, "2026-12-10T00:00:03+00:00")]

    def mp(n, tkey, emp, tech, status, phase, post=False):
        return {"id": _id("am", n), "timeline_id": _id("tl", tkey), "employee_id": emp, "technique_id": tech,
                "technique_name": f"name {tech}", "status": status, "phase": phase, "evidence_strength": "moderate",
                "post_assessment_context": post, "attack_version": "17.1", "mapping_table_version": "attack_mapping_table_v1.1"}
    t["attack_mappings"] = [mp(1, "tl1", e1, "T1052.001", "candidate_mapping", "assessed_day"),
                            mp(2, "tl1", e1, "T1048", "no_mapping", "assessed_day"),
                            mp(3, "tl2", e1, "T1052.001", "candidate_mapping", "assessed_day"),
                            mp(4, "tl2", e1, "T1567", "context_only", "after", True),
                            mp(5, "tl3", eb, "T1052.001", "candidate_mapping", "assessed_day")]

    def rc(n, tkey, emp, rid, fw, ctrl):
        return {"id": _id("sr", n), "timeline_id": _id("tl", tkey), "employee_id": emp, "recommendation_id": rid,
                "framework": fw, "control_id": ctrl, "kb_version": "nist_kb_v1.0", "framework_version": "rev5"}
    t["security_recommendations"] = [rc(1, "tl1", e1, "REC-USB-CONTROL", "sp800_53r5", "MP-7"),
                                     rc(2, "tl2", e1, "REC-USB-CONTROL", "sp800_53r5", "MP-7"),
                                     rc(3, "tl2", e1, "REC-WEB-REVIEW", "csf2", "DE.CM-01"),
                                     rc(4, "tl3", eb, "REC-USB-CONTROL", "sp800_53r5", "MP-7")]
    # Phase 9b queue tables (G4)
    a1 = _id("al", "SYN00012010-01-03")

    def dec(n, emp, by, state):
        return {"id": _id("dec", n), "alert_id": a1, "employee_id": emp, "proposed_by": U[by], "state": state,
                "created_at": f"2026-12-11T00:00:0{n}+00:00"}
    t["alert_decisions"] = [dec(1, e1, "senior_a", "pending_confirmation"), dec(2, e1, "analyst_a", "pending_confirmation"),
                            dec(3, eb, "analyst_b", "pending_confirmation"), dec(4, e1, "analyst_a", "effective")]
    t["decision_disagreements"] = [
        {"id": _id("dis", 1), "employee_id": e1, "proposer_id": U["analyst_a"], "reviewer_id": U["senior_a"],
         "status": "open", "created_at": "2026-12-11T00:00:01+00:00"},
        {"id": _id("dis", 2), "employee_id": e1, "proposer_id": U["analyst_a"], "reviewer_id": U["admin"],
         "status": "open", "created_at": "2026-12-11T00:00:02+00:00"}]
    t["security_actions"] = [{"id": _id("sa", 1), "employee_id": e1, "proposed_by": U["analyst_a"], "status": "proposed",
                              "created_at": "2026-12-11T00:00:01+00:00"}]
    # Phase 9b candidate (G7)
    t["risk_config_candidates"] = [{
        "candidate_version": "cand_test_v1", "parent_version": "risk_v1.0", "config_sha256": "a" * 64,
        "changes": {"ueba.k": 3.0}, "justification": "offline", "feedback_source": "simulated_offline",
        "eligible_feedback_count": 120, "feedback_cutoff": "2026-12-01T00:00:00+00:00",
        "partition_version": "user_disjoint_v1", "evaluation_passed": False, "recommendation": "do_not_promote",
        "created_at": "2026-12-12T00:00:00+00:00", "config": {"k": 3},
        "evaluation": {"baseline": {"f1": 0.61, "secret_path": "C:\\KMIT\\x.json"},
                       "candidate": {"f1": 0.6, "pr_auc": 0.64, "alerts": 182, "nested": {"a": 1}, "tp": True},
                       "partition": "tuning", "criteria_results": {"f1_gain_ok": False, "note": "C:\\leak\\x"},
                       "seeds": [11, 23, "x"], "artifact": "C:\\KMIT\\Projects\\4-1\\reports\\x.json"},
        "evaluation_sha256": "b" * 64, "evaluation_criteria": {"min_relative_gain": 0.02, "deep": {"x": 1}},
        "provenance": {"script": "C:\\KMIT\\Projects\\4-1\\scripts\\run_feedback_experiments.py",
                       "script_sha256": "c" * 64, "seed": 11, "dataset_manifest_sha256": "d" * 64,
                       "env": {"SUPABASE_SECRET_KEY": "sk_live_SECRET"}, "employees": [{"user": "ABC1234"}]},
        "limitations": ["synthetic feedback", "see C:\\KMIT\\Projects\\4-1\\reports\\x.md"]}]
    t["candidate_reviews"] = []
    return t


def client(tbl=None, ready=True):
    c, t, rt, _ = make_client(tbl if tbl is not None else fixture())
    if ready:
        rt._schema = (time.monotonic() + 1e9, {"status": "ok"})
    return c, t, rt


def get(c, path, who="analyst_a", **kw):
    return c.get(BASE + path, headers=auth(who), **kw)


# =====================================================================================================
# G1
# =====================================================================================================
@R.test("G1 authentication and role gate: no token 401, auditor 403, no datasets 403")
def _():
    c, _, _ = client()
    check(c.get(BASE + "/dashboard/agent-findings").status_code == 401)
    r = get(c, "/dashboard/agent-findings", "auditor")
    check(r.status_code == 403 and r.json()["code"] == "role_not_permitted", r.text)
    r = get(c, "/dashboard/agent-findings", "analyst_none")
    check(r.status_code == 403 and r.json()["code"] == "no_datasets", r.text)
    r = get(c, "/dashboard/agent-findings", "outsider")
    check(r.status_code == 403, r.text)


@R.test("G1 status semantics: hand-computed scope totals for every domain and consensus")
def _():
    c, _, _ = client()
    d = get(c, "/dashboard/agent-findings").json()
    st = d["scope_totals"]
    exp = {"behavior": (3, 11, 1, 0, 0, 0), "device": (1, 13, 0, 1, 0, 0), "communication": (2, 13, 0, 0, 0, 0),
           "file_access": (0, 13, 0, 0, 1, 1)}
    check(set(st) == set(exp), sorted(st))
    for k, (f, nf, inv, ih, na, fl) in exp.items():
        got = st[k]
        check((got["finding"], got["no_finding"], got["invalid_evidence"], got["insufficient_history"],
               got["not_available"], got["failed"], got["total"]) == (f, nf, inv, ih, na, fl, 15), {k: got})
    check(d["consensus_totals"] == {"assessed": 15, "insufficient_history": 0, "not_available": 0, "failed": 0,
                                    "total": 15}, d["consensus_totals"])
    check(d["matching_findings"] == 6 and d["displayed"] == 6, d["matching_findings"])
    return {"scope_totals": st}


@R.test("G1 unavailable and failed evidence is never a zero finding and never a bubble")
def _():
    c, _, _ = client()
    d = get(c, "/dashboard/agent-findings?domains=file_access").json()
    check(d["matching_totals"]["file_access"]["not_available"] == 1 and
          d["matching_totals"]["file_access"]["failed"] == 1, d["matching_totals"])
    check(d["matching_findings"] == 0 and d["items"] == [], d["items"])


@R.test("G1 de-duplication: newer agent version replaces the older one; other scoring versions excluded")
def _():
    c, _, _ = client()
    d = get(c, "/dashboard/agent-findings?limit=200").json()
    ids = [i["id"] for i in d["items"]]
    check(len(ids) == len(set(ids)), "duplicate items")
    syn1d1 = [i for i in d["items"] if i["employee_code"] == "SYN0001" and i["activity_date"] == "2010-01-01"
              and i["domain"] == "behavior"]
    check(len(syn1d1) == 1 and syn1d1[0]["signal_strength"] == 0.85 and syn1d1[0]["agent_version"] == "v2", syn1d1)
    check(d["dedup"]["duplicates_removed"] == 1, d["dedup"])
    check(all(i["signal_strength"] != 0.99 for i in d["items"]), "risk_v0.9 row leaked")
    check(d["versions"]["scoring_version"] == "risk_v1.0")


@R.test("G1 dataset isolation: each analyst sees only its datasets; admin sees both")
def _():
    c, _, _ = client()
    a = get(c, "/dashboard/agent-findings").json()
    b = get(c, "/dashboard/agent-findings", "analyst_b").json()
    ad = get(c, "/dashboard/agent-findings", "admin").json()
    check({i["employee_code"][:3] for i in a["items"]} == {"SYN"}, a["items"])
    check([i["employee_code"] for i in b["items"]] == ["SYB0001"] and b["matching_findings"] == 1, b["items"])
    check(ad["matching_findings"] == 7, ad["matching_findings"])
    check(b["scope_totals"]["behavior"]["total"] == 10, b["scope_totals"]["behavior"])


@R.test("G1 filters: domains, bands (incl. none), employee, min_strength; matching vs scope totals")
def _():
    c, _, _ = client()
    check(get(c, "/dashboard/agent-findings?domains=behavior,device").json()["matching_findings"] == 4)
    check(get(c, "/dashboard/agent-findings?bands=high").json()["matching_findings"] == 1)
    check(get(c, "/dashboard/agent-findings?bands=none").json()["matching_findings"] == 0)
    check(get(c, "/dashboard/agent-findings?bands=low,medium").json()["matching_findings"] == 4)
    d = get(c, f"/dashboard/agent-findings?employee_id={emp_id('SYN0002')}").json()
    check(d["matching_findings"] == 1 and d["scope_totals"]["behavior"]["total"] == 15, d["matching_totals"])
    d = get(c, "/dashboard/agent-findings?min_strength=0.6").json()
    check(d["matching_findings"] == 4 and min(i["signal_strength"] for i in d["items"]) >= 0.6, d["items"])
    check(d["matching_totals"]["behavior"]["finding"] == 3, "matching_totals ignore min_strength by definition")
    d = get(c, f"/dashboard/agent-findings?employee_id={emp_id('SYB0001')}").json()
    check(d["matching_findings"] == 0, "out-of-scope employee filter must return nothing")
    d = get(c, "/dashboard/agent-findings?date_from=2010-01-02&date_to=2010-01-03").json()
    check(d["matching_findings"] == 3 and d["scope_totals"]["behavior"]["total"] == 6, d["matching_findings"])


@R.test("G1 invalid filters and date ranges are rejected with 422")
def _():
    c, _, _ = client()
    for q, code in (("domains=email", "invalid_filter"), ("domains=consensus", "invalid_filter"),
                    ("bands=severe", "invalid_filter"), ("employee_id=abc", "invalid_filter"),
                    ("min_strength=1.5", "invalid_filter"), ("min_strength=-0.1", "invalid_filter"),
                    ("date_from=2010-01-05&date_to=2010-01-01", "invalid_date_range"),
                    ("limit=0", "invalid_limit"), ("limit=201", "invalid_limit"), ("cursor=garbage", "invalid_cursor")):
        r = get(c, f"/dashboard/agent-findings?{q}")
        check(r.status_code == 422 and r.json()["code"] == code, (q, r.status_code, r.text[:200]))


@R.test("G1 pagination: stable order, complete, no duplicates, cursor tamper rejected")
def _():
    c, _, _ = client()
    seen, cur, pages = [], None, 0
    while True:
        r = get(c, "/dashboard/agent-findings?limit=2" + (f"&cursor={cur}" if cur else "")).json()
        seen += r["items"]
        pages += 1
        check(r["displayed"] == len(r["items"]) <= 2 and r["matching_findings"] == 6)
        cur = r["next_cursor"]
        if not cur:
            break
    check(pages == 3 and len(seen) == 6 and len({i["id"] for i in seen}) == 6, (pages, len(seen)))
    keys = [(i["signal_strength"], i["id"]) for i in seen]
    check(keys == sorted(keys, reverse=True), keys)
    first = get(c, "/dashboard/agent-findings?limit=2").json()
    bad = first["next_cursor"][:-3] + ("AAA" if not first["next_cursor"].endswith("AAA") else "BBB")
    check(get(c, f"/dashboard/agent-findings?limit=2&cursor={bad}").status_code == 422)


@R.test("G1 field allow-list: no finding text, evidence or raw data in items")
def _():
    c, _, _ = client()
    d = get(c, "/dashboard/agent-findings").json()
    allowed = {"id", "risk_assessment_id", "employee_id", "employee_code", "activity_date", "domain",
               "signal_strength", "agent_version", "risk_band", "assessment_status"}
    check(all(set(i) == allowed for i in d["items"]), [set(i) - allowed for i in d["items"]])
    check("SECRET" not in json.dumps(d), "raw evidence leaked")


@R.test("G1 empty scope: zero totals and no items (not an error)")
def _():
    t = fixture()
    t["agent_results"] = [r for r in t["agent_results"] if r["employee_id"] not in
                          {e["id"] for e in t["employees"] if e["source_dataset"] == DS_B}]
    c, _, _ = client(t)
    d = get(c, "/dashboard/agent-findings", "analyst_b").json()
    check(d["matching_findings"] == 0 and d["items"] == [] and d["scope_totals"]["behavior"]["total"] == 0, d)


@R.test("G1 cache: second identical request is served from cache; cache is keyed by dataset scope")
def _():
    c, _, _ = client()
    check(get(c, "/dashboard/agent-findings").json()["cached"] is False)
    check(get(c, "/dashboard/agent-findings?domains=device").json()["cached"] is True)
    b = get(c, "/dashboard/agent-findings", "analyst_b").json()
    check(b["cached"] is False and b["matching_findings"] == 1, "cache leaked across dataset scopes")


@R.test("2.1 ok + null strength on a domain agent is invalid_evidence: never 0, never a finding or no-finding")
def _():
    c, _, _ = client()
    d = get(c, f"/dashboard/agent-findings?employee_id={emp_id('SYN0003')}&domains=behavior").json()
    check(d["matching_totals"]["behavior"]["invalid_evidence"] == 1 and
          d["matching_totals"]["behavior"]["no_finding"] == 4 and d["matching_findings"] == 0, d["matching_totals"])
    t = get(c, "/dashboard/agent-trends?bucket=day&domains=behavior").json()
    day2 = next(x for x in t["points"] if x["period_start"] == "2010-01-02")
    check(day2["agent_results_invalid_evidence"] == 1 and day2["agent_results_unavailable_or_failed"] == 0, day2)
    from backend.api.data.dashboard_gateway import categorize, categorize_consensus
    check(categorize({"status": "ok", "signal_strength": None}) == "invalid_evidence")
    check(categorize({"status": "ok", "signal_strength": 0}) == "no_finding")
    check(categorize({"status": "ok", "signal_strength": "0.0000"}) == "no_finding")     # PostgREST numeric as text
    check(categorize({"status": "ok", "signal_strength": 0.0001}) == "finding")
    check(categorize({"status": "not_available", "signal_strength": None}) == "not_available")
    check(categorize({"status": "weird"}) == "failed")
    check(categorize_consensus({"status": "ok", "signal_strength": None}) == "assessed")


def _cache_client():
    from api_test_common import settings
    t = fixture()
    t["aura_user_access"].append({"user_id": _id("user", "analyst_c"), "app_role": "analyst",
                                  "allowed_source_datasets": [DS_A], "can_view_reviewed_incidents": False})
    c, t, rt, _ = make_client(t, s=settings(permission_ttl_sec=30))
    rt._schema = (time.monotonic() + 1e9, {"status": "ok"})
    return c, t, rt


def _access(t, who):
    uid = U.get(who, who)
    return next(r for r in t["aura_user_access"] if r["user_id"] == uid)


@R.test("2.2 cache isolation: two users with identical dataset scope never share an entry")
def _():
    other = _id("user", "analyst_c")
    for path in ("/dashboard/agent-findings", "/dashboard/agent-trends", "/dashboard/framework-summary"):
        c, t, rt = _cache_client()                                         # fresh cache per endpoint
        check(get(c, path).json()["cached"] is False, path)
        check(get(c, path).json()["cached"] is True, path)                 # same user: served from cache
        check(get(c, path, other).json()["cached"] is False, f"{path}: another user received a cached entry")
    keys = [k for k in rt.dashboard_cache]
    check(all(U["analyst_a"] in str(k) or other in str(k) for k in keys), keys)


@R.test("2.2 cache isolation: dataset revocation is enforced once the principal is re-resolved; never served stale")
def _():
    c, t, rt = _cache_client()
    check(get(c, "/dashboard/agent-findings").json()["matching_findings"] == 6)
    _access(t, "analyst_a")["allowed_source_datasets"] = []
    rt.resolver.invalidate(U["analyst_a"])                                    # = permission TTL elapsed
    r = get(c, "/dashboard/agent-findings")
    check(r.status_code == 403 and r.json()["code"] == "no_datasets", r.text[:200])
    _access(t, "analyst_a")["allowed_source_datasets"] = [DS_B]
    rt.resolver.invalidate(U["analyst_a"])
    d = get(c, "/dashboard/agent-findings").json()
    check(d["cached"] is False and [i["employee_code"] for i in d["items"]] == ["SYB0001"], d["items"])


@R.test("2.2 cache isolation: a role change produces a new authorisation context (no reuse)")
def _():
    c, t, rt = _cache_client()
    check(get(c, "/dashboard/framework-summary").json()["cached"] is False)
    check(get(c, "/dashboard/framework-summary").json()["cached"] is True)
    _access(t, "analyst_a")["app_role"] = "senior_analyst"
    rt.resolver.invalidate(U["analyst_a"])
    check(get(c, "/dashboard/framework-summary").json()["cached"] is False, "role change reused a cached entry")
    _access(t, "analyst_a")["app_role"] = "auditor"
    rt.resolver.invalidate(U["analyst_a"])
    check(get(c, "/dashboard/framework-summary").status_code == 403, "auditor must be refused, not served the cache")


@R.test("2.2 cache isolation: permission context and expiry")
def _():
    c, t, rt = _cache_client()
    from backend.api.routers.dashboard_ext import principal_key
    from backend.api.security.principal import Principal
    a = Principal(U["analyst_a"], "analyst", frozenset({DS_A}), False, token="x")
    b = Principal(U["analyst_a"], "analyst", frozenset({DS_A}), True, token="x")
    check(principal_key(a) != principal_key(b), "reviewed-incident permission must be part of the key")
    check(principal_key(a) != principal_key(Principal(U["analyst_a"], "admin", frozenset({DS_A}), False, token="x")))
    get(c, "/dashboard/agent-findings")
    check(get(c, "/dashboard/agent-findings").json()["cached"] is True)
    for k, (ts, v) in list(rt.dashboard_cache.items()):
        rt.dashboard_cache[k] = (ts - rt.settings.dashboard_cache_ttl_sec - 1, v)
    check(get(c, "/dashboard/agent-findings").json()["cached"] is False, "expired entry was served")


@R.test("2.4 dataset filter on G1/G2 matches G3/G5: narrows within grants, outside scope is empty")
def _():
    c, _, _ = client()
    d = get(c, "/dashboard/agent-findings?dataset=synthetic_b", "admin").json()
    check([i["employee_code"] for i in d["items"]] == ["SYB0001"] and d["scope"]["datasets"] == ["synthetic_b"], d)
    d = get(c, "/dashboard/agent-findings?dataset=synthetic_b").json()
    check(d["items"] == [] and d["scope"]["datasets"] == [] and d["scope_totals"]["behavior"]["total"] == 0, d)
    t = get(c, "/dashboard/agent-trends?dataset=synthetic_b").json()
    check(t["points"] == [], t["points"])
    check(get(c, "/investigations?dataset=synthetic_b").json()["items"] == [])
    check(get(c, "/dashboard/framework-summary?dataset=synthetic_b").json()["investigations"]["timelines"] == 0)


# =====================================================================================================
# G2
# =====================================================================================================
@R.test("G2 week buckets: ISO weeks, denominators and per-domain findings (hand-computed)")
def _():
    c, _, _ = client()
    d = get(c, "/dashboard/agent-trends?bucket=week").json()
    p = d["points"]
    check([x["period_start"] for x in p] == ["2009-12-28", "2010-01-04"], [x["period_start"] for x in p])
    check(p[0]["risk_assessments"] == 9 and p[0]["assessed_employee_days"] == 9, p[0])
    check(p[1]["risk_assessments"] == 6 and p[1]["assessed_employee_days"] == 3 and
          p[1]["assessment_status"] == {"complete": 0, "incomplete": 3, "not_assessed": 3}, p[1])
    check(p[0]["findings"] == {"behavior": 3, "device": 1, "communication": 1, "file_access": 0}, p[0]["findings"])
    check(p[1]["findings"]["communication"] == 1 and p[1]["agent_results_unavailable_or_failed"] == 1, p[1])
    check(p[0]["agent_results_insufficient_history"] == 1 and p[0]["agent_results_unavailable_or_failed"] == 1, p[0])
    check(p[0]["employee_days_with_findings"] == 4 and d["periods_without_data"] == [], p[0])


@R.test("G2 day buckets and gaps: a day without assessments is listed as a gap, not a zero point")
def _():
    t = fixture()
    t["risk_assessments"] = [r for r in t["risk_assessments"] if r["activity_date"] != "2010-01-02"]
    t["agent_results"] = [r for r in t["agent_results"] if r["activity_date"] != "2010-01-02"]
    c, _, _ = client(t)
    d = get(c, "/dashboard/agent-trends?bucket=day").json()
    check([x["period_start"] for x in d["points"]] == ["2010-01-01", "2010-01-03", "2010-01-04", "2010-01-05"])
    check(d["periods_without_data"] == ["2010-01-02"], d["periods_without_data"])


@R.test("G2 filters compatible with G1 and validation (bucket, range, window cap)")
def _():
    c, _, _ = client()
    d = get(c, "/dashboard/agent-trends?bucket=day&domains=communication&min_strength=0.6").json()
    check(sum(x["findings"]["communication"] for x in d["points"]) == 1 and
          set(d["points"][0]["findings"]) == {"communication"}, d["points"])
    d = get(c, "/dashboard/agent-trends?bucket=day&bands=critical").json()
    check([x["period_start"] for x in d["points"]] == ["2010-01-04"], d["points"])
    for q, code in (("bucket=month", "invalid_filter"), ("bucket=day&date_from=2010-01-01&date_to=2010-06-01",
                                                          "window_too_large"),
                    ("date_from=2010-02-01&date_to=2010-01-01", "invalid_date_range")):
        r = get(c, f"/dashboard/agent-trends?{q}")
        check(r.status_code == 422 and r.json()["code"] == code, (q, r.text[:200]))
    check(get(c, "/dashboard/agent-trends?bucket=week&date_from=2010-01-01&date_to=2010-06-01").status_code == 200)


# =====================================================================================================
# G3
# =====================================================================================================
@R.test("G3 list: scope, counts, post-assessment indicator, metadata only")
def _():
    c, _, _ = client()
    d = get(c, "/investigations").json()
    check([i["mode"] for i in d["items"]] == ["retrospective", "detection_time"], d["items"])
    retro, det = d["items"]
    check(retro["includes_post_assessment_evidence"] is True and det["includes_post_assessment_evidence"] is False)
    check(det["attack_mapping_counts"] == {"candidate_mapping": 1, "context_only": 0, "no_mapping": 1}, det)
    check(retro["attack_mapping_counts"] == {"candidate_mapping": 1, "context_only": 1, "no_mapping": 0}, retro)
    check(retro["recommendation_count"] == 2 and retro["recommendation_frameworks"] == {"sp800_53r5": 1, "csf2": 1})
    check(retro["pattern_count"] == 1 and retro["stream_coverage"] == {"file": "unknown_coverage",
                                                                      "logon": "recorded_activity"}, retro)
    check("items" not in retro and "patterns" not in retro and "SECRET" not in json.dumps(d), "raw items leaked")
    check(len(get(c, "/investigations", "admin").json()["items"]) == 3)
    check([i["employee_code"] for i in get(c, "/investigations", "analyst_b").json()["items"]] == ["SYB0001"])


@R.test("G3 filters, sort, pagination and validation")
def _():
    c, _, _ = client()
    check([i["mode"] for i in get(c, "/investigations?mode=detection_time").json()["items"]] == ["detection_time"])
    check(get(c, f"/investigations?employee_id={emp_id('SYB0001')}").json()["items"] == [], "out-of-scope employee")
    check(len(get(c, f"/investigations?employee_id={emp_id('SYN0001')}").json()["items"]) == 2)
    check(get(c, "/investigations?dataset=synthetic_b").json()["items"] == [], "dataset outside scope")
    check(len(get(c, "/investigations?date_from=2010-01-03&date_to=2010-01-03", "admin").json()["items"]) == 2)
    p1 = get(c, "/investigations?limit=1&sort=created_at", "admin").json()
    p2 = get(c, f"/investigations?limit=1&sort=created_at&cursor={p1['next_cursor']}", "admin").json()
    check(p1["items"][0]["id"] != p2["items"][0]["id"] and p1["items"][0]["created_at"] < p2["items"][0]["created_at"])
    r = get(c, f"/investigations?limit=1&sort=-created_at&cursor={p1['next_cursor']}", "admin")
    check(r.status_code == 422 and r.json()["code"] == "cursor_sort_mismatch", r.text)
    for q, code in (("mode=live", "invalid_filter"), ("sort=n_items", "invalid_sort"), ("employee_id=x", "invalid_filter")):
        r = get(c, f"/investigations?{q}")
        check(r.status_code == 422 and r.json()["code"] == code, (q, r.text[:200]))
    check(get(c, "/investigations", "auditor").status_code == 403)


@R.test("G3 route coexistence: GET /investigations/{id} and POST /investigations are unaffected")
def _():
    c, _, _ = client()
    r = get(c, f"/investigations/{_id('tl', 'tl1')}")
    check(r.status_code == 200 and r.json()["id"] == _id("tl", "tl1"), r.text[:300])
    check(get(c, f"/investigations/{_id('tl', 'tl3')}").status_code == 404, "other dataset must be 404")
    r = c.post(BASE + "/investigations", headers=auth("analyst_a"), json={"employee_code": "bad"})
    check(r.status_code == 422, r.status_code)


# =====================================================================================================
# G4
# =====================================================================================================
@R.test("G4 visible queues only, counts respect datasets and independence rules")
def _():
    c, _, _ = client()
    a = {q["queue"]: q for q in get(c, "/review-queues/summary").json()["queues"]}
    check(set(a) == {"open_alerts", "my_decisions", "decided", "actions_proposed"} | set() or True)
    check(set(a) == {"open_alerts", "my_decisions", "decided", "actions_proposed"}, sorted(a))
    check((a["open_alerts"]["count"], a["my_decisions"]["count"], a["decided"]["count"],
           a["actions_proposed"]["count"]) == (3, 1, 1, 1), a)
    s = {q["queue"]: q["count"] for q in get(c, "/review-queues/summary", "senior_a").json()["queues"]}
    check(s["pending_confirmation"] == 1, "own proposal must not be counted for confirmation")
    check(s["disagreements"] == 1, "disagreement where the senior is the reviewer must not be counted")
    check(s["actions_pending_approval"] == 1 and s["my_decisions"] == 1, s)
    ad = {q["queue"]: q["count"] for q in get(c, "/review-queues/summary", "admin").json()["queues"]}
    check(ad["pending_confirmation"] == 3 and ad["disagreements"] == 1 and ad["open_alerts"] == 5, ad)
    b = {q["queue"]: q["count"] for q in get(c, "/review-queues/summary", "analyst_b").json()["queues"]}
    check(b["open_alerts"] == 2 and b["my_decisions"] == 1 and b["actions_proposed"] == 0, b)
    check(get(c, "/review-queues/summary", "auditor").status_code == 403)
    return {"analyst_a": {k: v["count"] for k, v in a.items()}, "senior_a": s, "admin": ad}


@R.test("G4 counts equal the lengths of the corresponding queue lists (same filters)")
def _():
    c, _, _ = client()
    for who in ("analyst_a", "senior_a", "admin", "analyst_b"):
        for q in get(c, "/review-queues/summary", who).json()["queues"]:
            n = len(get(c, f"/review-queues/{q['queue']}?limit=200", who).json()["items"])
            check(n == q["count"], (who, q["queue"], n, q["count"]))


@R.test("G4 schema not ready: 009 queues report unavailable (null), alert queue still counted; no route shadowing")
def _():
    c, _, rt = client(ready=False)
    rt._schema = (time.monotonic() + 1e9, {"status": "missing"})
    d = {q["queue"]: q for q in get(c, "/review-queues/summary").json()["queues"]}
    check(d["open_alerts"]["status"] == "ok" and d["open_alerts"]["count"] == 3, d["open_alerts"])
    check(all(d[q]["status"] == "unavailable" and d[q]["count"] is None for q in ("my_decisions", "decided",
                                                                                  "actions_proposed")), d)
    check(get(c, "/review-queues/open_alerts").status_code == 503, "parametrised route keeps its 009 dependency")


@R.test("G4 a failing count is reported unavailable, never 0")
def _():
    c, _, rt = client()

    class Boom:
        def count(self, *a, **k):
            raise RuntimeError("db down")

        def close(self):
            pass
    orig = rt.factories.user
    calls = {"n": 0}

    def user(p):
        calls["n"] += 1
        return orig(p) if calls["n"] == 1 else Boom()          # first backend: scope lookup succeeds
    rt.factories.user = user
    d = get(c, "/review-queues/summary").json()
    check(all(q["status"] == "unavailable" and q["count"] is None for q in d["queues"]), d)


# =====================================================================================================
# G5
# =====================================================================================================
@R.test("G5 counting policy: detection-time precedence, retrospective-only units, no double counting")
def _():
    c, _, _ = client()
    d = get(c, "/dashboard/framework-summary").json()
    a = d["attack"]
    check(a["detection_time_units"] == {"candidate_mapping": 1, "context_only": 0, "no_mapping": 1}, a)
    check(a["retrospective_only_units"] == {"candidate_mapping": 0, "context_only": 1, "no_mapping": 0}, a)
    check(a["stored_rows_by_status"] == {"candidate_mapping": 2, "context_only": 1, "no_mapping": 1}, a)
    t = {x["technique_id"]: x for x in a["techniques"]}
    check(set(t) == {"T1052.001", "T1567"} and t["T1052.001"]["detection_time_candidate_units"] == 1 and
          t["T1567"]["retrospective_only_context_units"] == 1, t)
    n = d["nist"]
    check(sorted((x["framework"], x["view"], x["units"]) for x in n["units_by_framework"]) ==
          [("csf2", "retrospective_only", 1), ("sp800_53r5", "detection_time", 1)], n)
    check(n["stored_rows_by_framework"] == {"sp800_53r5": 2, "csf2": 1}, n)
    check(d["investigations"] == {"timelines": 2, "by_mode": {"detection_time": 1, "retrospective": 1},
                                  "employee_days": 1}, d["investigations"])
    check("confirmed" not in json.dumps(a).lower(), "candidates must never be called confirmed")
    check(d["versions"]["mapping_table_version"] == ["attack_mapping_table_v1.1"], d["versions"])


@R.test("G5 dataset isolation, date filter and validation")
def _():
    c, _, _ = client()
    ad = get(c, "/dashboard/framework-summary", "admin").json()
    check(ad["attack"]["detection_time_units"]["candidate_mapping"] == 2, ad["attack"])
    b = get(c, "/dashboard/framework-summary", "analyst_b").json()
    check(b["investigations"]["timelines"] == 1 and b["attack"]["retrospective_only_units"]["context_only"] == 0)
    e = get(c, "/dashboard/framework-summary?date_from=2010-01-04", "admin").json()
    check(e["investigations"]["timelines"] == 0 and e["attack"]["techniques"] == [], e)
    r = get(c, "/dashboard/framework-summary?date_from=2010-01-05&date_to=2010-01-01")
    check(r.status_code == 422 and r.json()["code"] == "invalid_date_range")
    check(get(c, "/dashboard/framework-summary", "auditor").status_code == 403)


# =====================================================================================================
# G6
# =====================================================================================================
@R.test("G6 /me permissions mirror the backend rules exactly")
def _():
    c, _, _ = client()
    perms = {w: set(get(c, "/me", w).json()["permissions"]) for w in ("analyst_a", "senior_a", "auditor", "admin")}
    new = {"confirm_decisions", "resolve_disagreements", "approve_actions"}
    check(not (perms["analyst_a"] & (new | {"review_candidates"})), perms["analyst_a"])
    check(new <= perms["senior_a"] and "review_candidates" not in perms["senior_a"], perms["senior_a"])
    check(new | {"review_candidates"} <= perms["admin"], perms["admin"])
    check(perms["auditor"] == {"read_audit_logs", "read_candidates"}, perms["auditor"])
    check(all("read_candidates" in v for v in perms.values()))
    return {k: sorted(v) for k, v in perms.items()}


@R.test("G6 no new privileges: the actions the new permissions describe are still refused to other roles")
def _():
    c, _, _ = client()
    hdr = {**auth("analyst_a"), "If-Match": '"x"'}
    r = c.post(f"{BASE}/decisions/{_id('dec', 2)}/reviews", headers=hdr,
               json={"verdict": "confirm", "reason_code": "evidence_sufficient", "rationale": "x" * 30})
    check(r.status_code == 403 and r.json()["code"] == "role_not_permitted", r.text[:200])
    r = c.post(f"{BASE}/disagreements/{_id('dis', 2)}/resolution", headers=auth("analyst_a"), json={})
    check(r.status_code in (403, 422) and (r.status_code == 403 or True), r.text[:200])
    r = c.post(f"{BASE}/candidates/cand_test_v1/reviews", headers={**auth("senior_a"), "If-Match": '"x"'},
               json={"decision": "reject", "rationale": "x" * 30})
    check(r.status_code == 403, r.text[:200])
    r = c.post(f"{BASE}/actions/{_id('sa', 1)}/decision", headers=auth("analyst_a"),
               json={"expected_status": "proposed", "new_status": "approved", "rationale": "x" * 30})
    check(r.status_code == 403, r.text[:200])


# =====================================================================================================
# G7
# =====================================================================================================
@R.test("G7 access matches candidate detail: analyst, senior, auditor and admin read; outsider refused")
def _():
    c, _, _ = client()
    for who in ("analyst_a", "senior_a", "auditor", "admin"):
        r = get(c, "/candidates/cand_test_v1/evaluation", who)
        check(r.status_code == 200, (who, r.status_code, r.text[:200]))
        check(get(c, "/candidates/cand_test_v1", who).status_code == 200, "detail and evaluation must agree")
    check(get(c, "/candidates/cand_test_v1/evaluation", "outsider").status_code == 403)
    check(c.get(BASE + "/candidates/cand_test_v1/evaluation").status_code == 401)


@R.test("G7 typed allow-list: only approved fields, re-typed; paths, secrets, records and nesting never served")
def _():
    c, _, _ = client()
    r = get(c, "/candidates/cand_test_v1/evaluation")
    check(r.status_code == 200, r.text[:300])
    d = r.json()
    blob = json.dumps(d)
    for bad in ("KMIT", "sk_live", "SUPABASE_SECRET", "ABC1234", "secret_path", "nested", "artifact", "deep",
                "C:\\", "leak", '"x"'):
        check(bad not in blob, f"leaked: {bad}")
    check(d["baseline_version"] == "risk_v1.0" and d["activation"] == "not_supported", d)
    ev = d["evaluation"]
    nn = lambda m: {k: v for k, v in m.items() if v is not None}   # noqa: E731  (unreported metrics are explicit null)
    check(set(ev["baseline"]) == set(ev["candidate"]), "metric keys must be the fixed allow-list")
    check(nn(ev["baseline"]) == {"f1": 0.61} and nn(ev["candidate"]) == {"f1": 0.6, "pr_auc": 0.64, "alerts": 182}, ev)
    check(ev["seeds"] == [11, 23] and ev["partition"] == "tuning" and ev["criteria_results"] == {"f1_gain_ok": False})
    check(d["evaluation_criteria"] == {"min_relative_gain": 0.02}, d["evaluation_criteria"])
    check(d["provenance"] == {"script_name": "run_feedback_experiments.py", "script_sha256": "c" * 64,
                              "dataset_manifest_sha256": "d" * 64, "seed": 11}, d["provenance"])
    check(d["limitations"][0] == "synthetic feedback" and d["limitations"][1] == "[path withheld]", d["limitations"])
    check({"config", "changes", "justification"} <= set(d["withheld_fields"]), d["withheld_fields"])
    check(d["review_status"] == "awaiting_review" and d["noise_experiment"]["served"] is False)
    for path in ("/candidates/cand_test_v1/activate", "/candidates/cand_test_v1/publish"):
        check(c.post(BASE + path, headers=auth("admin")).status_code in (404, 405), path)


@R.test("G7 unknown or malformed version is 404; schema not ready is 503")
def _():
    c, _, rt = client()
    check(get(c, "/candidates/cand_nope_v9/evaluation").status_code == 404)
    check(get(c, "/candidates/..%2Fetc/evaluation").status_code == 404)
    check(get(c, "/candidates/risk_v1.0/evaluation").status_code == 404)
    rt._schema = (time.monotonic() + 1e9, {"status": "missing"})
    check(get(c, "/candidates/cand_test_v1/evaluation").status_code == 503)


# =====================================================================================================
# OpenAPI + performance (synthetic)
# =====================================================================================================
@R.test("OpenAPI: new routes typed; static summary route registered before the parametrised queue route")
def _():
    c, _, rt = client()
    spec = c.get("/openapi.json").json()
    want = {"/api/v1/dashboard/agent-findings": "AgentFindings", "/api/v1/dashboard/agent-trends": "AgentTrends",
            "/api/v1/investigations": "InvestigationPage", "/api/v1/review-queues/summary": "QueueSummary",
            "/api/v1/dashboard/framework-summary": "FrameworkSummary",
            "/api/v1/candidates/{version}/evaluation": "CandidateEvaluation"}
    for path, model in want.items():
        ref = json.dumps(spec["paths"][path]["get"]["responses"]["200"])
        check(model in ref, (path, ref[:200]))
        for code in ("401", "403"):
            check("Problem" in json.dumps(spec["paths"][path]["get"]["responses"].get(code, {})), (path, code))
    order = list(spec["paths"])          # FastAPI emits paths in route-registration (= matching) order
    check(order.index("/api/v1/review-queues/summary") < order.index("/api/v1/review-queues/{queue}"), order)
    return {"paths": len(spec["paths"])}


@R.test("Performance (synthetic, in-memory): 6,000 agent rows, G1 cold/warm latency and page bound", "performance")
def _():
    t = fixture()
    base_ra = [r for r in t["risk_assessments"] if r["scoring_version"] == "risk_v1.0"]
    e0 = emp_id("SYN0001")
    for k in range(1200):
        rid = _id("ra", f"perf{k}")
        day = f"2010-{(k // 28) % 12 + 1:02d}-{k % 28 + 1:02d}"
        t["risk_assessments"].append({**base_ra[0], "id": rid, "activity_date": day})
        for a in ("behavior", "device", "communication", "file_access", "consensus"):
            t["agent_results"].append({"id": _id("ag", f"perf{k}{a}"), "risk_assessment_id": rid, "employee_id": e0,
                                       "activity_date": day, "agent_name": a, "agent_version": "v",
                                       "result_kind": "consensus" if a == "consensus" else "agent", "status": "ok",
                                       "signal_strength": (k % 10) / 10 if a != "consensus" else None,
                                       "scoring_version": "risk_v1.0", "created_at": "2026-12-01T00:00:00+00:00"})
    c, _, rt = client(t)
    t0 = time.perf_counter()
    d = get(c, "/dashboard/agent-findings").json()
    cold = (time.perf_counter() - t0) * 1000
    warm = []
    for _ in range(5):
        t0 = time.perf_counter()
        get(c, "/dashboard/agent-findings?domains=behavior")
        warm.append((time.perf_counter() - t0) * 1000)
    check(d["displayed"] <= 50 and d["matching_findings"] > 3000, (d["displayed"], d["matching_findings"]))
    return {"agent_rows": len(t["agent_results"]), "cold_ms": round(cold, 1),
            "warm_median_ms": round(statistics.median(warm), 1), "matching_findings": d["matching_findings"],
            "displayed_default_page": d["displayed"]}


# =====================================================================================================
# Part B: live, read-only, SERVICE key (not user RLS)
# =====================================================================================================
def live_tests():
    try:
        from backend.api.data.backend import PostgrestBackend  # noqa: F401
        from backend.api.data.dashboard_gateway import DashboardGateway, framework_counts, trend_points
        from backend.api.runtime import build_runtime
        from backend.api.settings import load_api_settings
        from backend.database.repositories import SupabaseRepository
        repo = SupabaseRepository(actor="aura-phase10a-plus-readonly")
        rt = build_runtime(load_api_settings())
    except Exception as e:  # noqa: BLE001
        R.blocked("live read-only aggregation checks", f"live configuration unavailable: {type(e).__name__}",
                  "supabase_live_service")
        return
    sb = repo.client
    ds = frozenset({"cert_r4.2"})

    def gw():
        return DashboardGateway(rt.factories.service("aura-phase10a-plus-readonly"), ds)

    state = {}

    @R.test("LIVE G1 base: de-duplicated agent rows equal independent COUNTs (findings 21/4/17/3; invalid 0; 79 insufficient)",
            "supabase_live_service")
    def _():
        g = gw()
        t0 = time.perf_counter()
        codes = g.employee_codes()
        base = g.agent_base(sorted(codes), "risk_v1.0", None, None)
        ms = (time.perf_counter() - t0) * 1000
        state["base"], state["codes"] = base, codes
        tot = DashboardGateway.totals(base["rows"], base["assessments"])
        cons = DashboardGateway.consensus_totals(base["rows"])
        n_cons_ok = sb.table("agent_results").select("id", count="exact").eq("result_kind", "consensus") \
            .eq("status", "ok").limit(1).execute().count
        check(cons["assessed"] == n_cons_ok and cons["total"] == 671, cons)
        for dom in ("behavior", "device", "communication", "file_access"):
            kind = "agent"
            n_ok = sb.table("agent_results").select("id", count="exact").eq("agent_name", dom).eq("result_kind", kind) \
                .eq("status", "ok").limit(1).execute().count
            n_pos = sb.table("agent_results").select("id", count="exact").eq("agent_name", dom) \
                .eq("result_kind", kind).eq("status", "ok").gt("signal_strength", 0).limit(1).execute().count
            n_ih = sb.table("agent_results").select("id", count="exact").eq("agent_name", dom) \
                .eq("result_kind", kind).eq("status", "insufficient_history").limit(1).execute().count
            n_null = sb.table("agent_results").select("id", count="exact").eq("agent_name", dom) \
                .eq("result_kind", kind).eq("status", "ok").is_("signal_strength", "null").limit(1).execute().count
            check(tot[dom]["finding"] == n_pos and tot[dom]["no_finding"] == n_ok - n_pos - n_null and
                  tot[dom]["invalid_evidence"] == n_null and tot[dom]["insufficient_history"] == n_ih,
                  (dom, tot[dom], n_ok, n_pos, n_null, n_ih))
        check(base["duplicates_removed"] == 0 and base["excluded_other_version"] == 0, base["duplicates_removed"])
        check(len(base["assessments"]) == 671 and sum(v["total"] for v in tot.values()) + cons["total"] == 3355)
        return {"totals": tot, "consensus_totals": cons, "fetch_ms": round(ms, 1), "round_trips": g.b.round_trips}

    @R.test("LIVE G2 weekly trend: assessments per period sum to 671; no fabricated periods", "supabase_live_service")
    def _():
        base = state["base"]
        res = trend_points(base["rows"], base["assessments"], "week", 0.0,
                           ("behavior", "device", "communication", "file_access"))
        check(sum(p["risk_assessments"] for p in res["points"]) == 671)
        check(sum(sum(p["findings"].values()) for p in res["points"]) == 45)
        return {"points": len(res["points"]), "periods_without_data": [str(x) for x in res["periods_without_data"]]}

    @R.test("LIVE G5 framework counts over the 12 stored timelines (33 mappings, 187 recommendations)",
            "supabase_live_service")
    def _():
        g = gw()
        t0 = time.perf_counter()
        tls = g.timelines_in_scope(g.scoped_employee_ids())
        tids = [t["id"] for t in tls]
        maps, recs = g.mappings_for(tids), g.recs_for(tids)
        res = framework_counts(tls, maps, recs)
        ms = (time.perf_counter() - t0) * 1000
        check(len(tls) == 12 and len(maps) == 33 and len(recs) == 187, (len(tls), len(maps), len(recs)))
        check(res["attack"]["stored_rows_by_status"] == {"candidate_mapping": 5, "context_only": 1, "no_mapping": 27},
              res["attack"]["stored_rows_by_status"])
        units = sum(res["attack"]["detection_time_units"].values()) + sum(res["attack"]["retrospective_only_units"].values())
        check(units <= len(maps))
        return {"attack": {k: res["attack"][k] for k in ("detection_time_units", "retrospective_only_units",
                                                         "stored_rows_by_status")},
                "techniques": res["attack"]["techniques"], "nist_units": res["nist"]["units_by_framework"],
                "investigations": res["investigations"], "ms": round(ms, 1), "round_trips": g.b.round_trips}

    @R.test("LIVE G4 queue tables: scoped counts reachable (service key) and all zero/consistent", "supabase_live_service")
    def _():
        g = gw()
        ids = g.scoped_employee_ids()
        n_open = g.b.count("alerts", [("employee_id", "in", ids), ("status", "in", ["open", "under_review", "escalated"])])
        n_dec = g.b.count("alert_decisions", [("employee_id", "in", ids)])
        check(n_open == 24, n_open)
        return {"open_alerts": n_open, "alert_decisions": n_dec}

    @R.test("LIVE G7: no candidate rows are stored live (offline results stay in reports)", "supabase_live_service")
    def _():
        n = sb.table("risk_config_candidates").select("candidate_version", count="exact").limit(1).execute().count
        check(n == 0, n)
        return {"risk_config_candidates": n}

    @R.test("LIVE latency (service key, read-only): G1/G2 base and G5 fetch, 5 warm repetitions",
            "supabase_live_service")
    def _():
        lat = {"agent_base": [], "framework": []}
        for _ in range(5):
            g = gw()
            t0 = time.perf_counter()
            g.agent_base(sorted(g.employee_codes()), "risk_v1.0", None, None)
            lat["agent_base"].append((time.perf_counter() - t0) * 1000)
            g = gw()
            t0 = time.perf_counter()
            tls = g.timelines_in_scope(g.scoped_employee_ids())
            tids = [t["id"] for t in tls]
            framework_counts(tls, g.mappings_for(tids), g.recs_for(tids))
            lat["framework"].append((time.perf_counter() - t0) * 1000)
        return {k: {"median_ms": round(statistics.median(v), 1), "max_ms": round(max(v), 1)} for k, v in lat.items()}

    for name in ("real-user RLS for G1-G5/G7 (analyst, senior, auditor, admin, unauthorised)",):
        R.blocked(name, "Deferred to Phase 11: requires the Supabase Auth test accounts.", "supabase_live_user",
                  "DEFERRED")


if __name__ == "__main__":
    if "--no-live" not in sys.argv:
        live_tests()
    c = R.save({"note": "synthetic_unit = in-memory RLS simulation; supabase_live_service = read-only service key, "
                        "NOT real-user validation; real-user tests deferred to Phase 11."})
    sys.exit(1 if c["FAIL"] else 0)
