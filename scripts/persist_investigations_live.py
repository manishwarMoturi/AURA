"""Phase 8 live integration: persist the six demonstration investigations (detection_time + retrospective)
with their ATT&CK mappings and NIST recommendations into Supabase (migration 006), twice, and run the live
006 checks.

* Only the six approved cases are persisted (12 timelines). Timelines stay on-demand; raw CERT logs and the
  Parquet event index stay local -- only bounded, validated timeline rows are sent.
* Every row is computed by the existing InvestigationService under a service AccessContext and validated by
  persistence.to_rows (the application-layer mirror of migration 006) before insertion.
* Inserts are insert-if-absent on the 006 UNIQUE keys; existing immutable rows are never updated.
* No ground truth is read. No LLM is called. No existing risk / agent / alert row is written.

Usage:  python scripts/persist_investigations_live.py [--runs 2]
Writes reports/phase8_live_test_results.json (merged with any earlier content) and
reports/phase8_live_persistence.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import sys
import time
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
sys.stdout.reconfigure(encoding="utf-8")

import psutil  # noqa: E402

from backend.core.access import AccessContext  # noqa: E402
from backend.core.config import SOURCE_DATASET_R42, load_settings  # noqa: E402
from backend.database.repositories import SupabaseRepository  # noqa: E402
from backend.services.timeline.investigation_service import InvestigationService  # noqa: E402
from backend.services.timeline.persistence import SupabaseTimelineStore, UNIQUE, to_rows  # noqa: E402
from persist_agents_live import count_agent_rows, live_state  # noqa: E402

REPORTS = ROOT / "reports"
PROC = psutil.Process()
SCORING_VERSION = "risk_v1.0"
EXPECTED_VERSIONS = {"builder": "timeline_builder_v1.1", "sequence_rules": "sequence_rules_v1.1"}
REVIEW_ALERT_DAYS = {("BDV0168", "2010-08-03"), ("BTL0226", "2010-10-08"), ("CCL0068", "2010-11-29")}
CASES = [
    ("normal_day", "JCR0921", "2010-08-12"),
    ("cold_start", "RJB0088", "2010-08-02"),
    ("bdv0168_incident_day", "BDV0168", "2010-07-30"),
    ("btl0226_xgboost_missed", "BTL0226", "2010-10-08"),
    ("ccl0068_critical_false_positive", "CCL0068", "2010-11-29"),
    ("xgboost_flag_without_agent_finding", "BDV0168", "2010-08-10"),
]
MODES = ("detection_time", "retrospective")
TABLES = tuple(UNIQUE)


def rss_mb() -> float:
    return round(PROC.memory_info().rss / 2**20, 1)


def fp(rows, keys) -> str:
    h = hashlib.sha256()
    for r in sorted(rows, key=lambda r: str(r.get("id"))):
        h.update(json.dumps([r.get(k) for k in keys], sort_keys=True, default=str).encode())
    return h.hexdigest()


def read_all(client, table, cols):
    out, start = [], 0
    while True:
        page = client.table(table).select(cols).order("id").range(start, start + 999).execute().data or []
        out += page
        if len(page) < 1000:
            return out
        start += 1000


def snapshot(live, emps) -> dict:
    c = live.client
    tl = read_all(c, "investigation_timelines", "id,timeline_key,employee_id,activity_date,mode,cutoff,created_at")
    am = read_all(c, "attack_mappings", "id,timeline_id,technique_id,status,evidence_strength,phase,"
                                        "post_assessment_context,mapping_rule_version,created_at")
    sr = read_all(c, "security_recommendations", "id,timeline_id,recommendation_id,control_id,created_at")
    audit = {t: c.table("audit_logs").select("id", count="exact").eq("resource_type", t).limit(1).execute().count
             for t in TABLES}
    return {"counts": live.table_counts(), "state": live_state(live, emps), "agent_rows": count_agent_rows(live),
            "audit_by_table": audit,
            "fp": {"investigation_timelines": fp(tl, ["id", "timeline_key", "created_at"]),
                   "attack_mappings": fp(am, ["id", "timeline_id", "technique_id", "status", "evidence_strength",
                                              "phase", "created_at"]),
                   "security_recommendations": fp(sr, ["id", "timeline_id", "recommendation_id", "created_at"])},
            "rows": {"investigation_timelines": tl, "attack_mappings": am, "security_recommendations": sr}}


def case_links(live, emp_id, day):
    ras = live.get_risk_assessments(emp_id, scoring_version=SCORING_VERSION)
    ra = next((r for r in ras if r["activity_date"] == day), None)
    dets = {d["id"]: d["activity_date"] for d in live.get_detections(emp_id)}
    alert = next((a for a in live.get_alerts(employee_id=emp_id) if dets.get(a["detection_id"]) == day), None)
    return ra, alert


def persist_run(live, store, svc, emps, run_no) -> dict:
    ctx = AccessContext.service("aura-phase8-live-persist")
    out = []
    for name, user, day in CASES:
        emp = emps[user]
        ra, alert = case_links(live, emp["id"], day)
        if ra is None:
            raise SystemExit(f"no {SCORING_VERSION} assessment for {user} {day}")
        xgb_alert = alert is not None and alert.get("alert_source") == "xgboost_threshold"
        alert_open = xgb_alert or (user, day) in REVIEW_ALERT_DAYS
        for mode in MODES:
            t0 = time.perf_counter()
            res = svc.investigate(ctx, user, date.fromisoformat(day), mode, alert_open=alert_open)
            t_build = (time.perf_counter() - t0) * 1000
            tl = res["timeline"]
            for k, v in EXPECTED_VERSIONS.items():
                if tl.versions[k] != v:
                    raise SystemExit(f"version mismatch {k}: {tl.versions[k]} != {v}")
            trow, mrows, rrows = to_rows(tl, res["mappings"], res["recommendations"], emp["id"],
                                         risk_assessment_id=ra["id"], alert_id=alert["id"] if alert else None)
            t1 = time.perf_counter()
            made = store.insert_bundle(trow, mrows, rrows)
            t_persist = (time.perf_counter() - t1) * 1000
            out.append({"run": run_no, "case": name, "employee": user, "date": day, "mode": mode,
                        "timeline_id": trow["id"], "timeline_key": trow["timeline_key"],
                        "risk_assessment_id": ra["id"], "risk_band": ra.get("risk_band"),
                        "alert_id": alert["id"] if alert else None,
                        "alert_source": alert.get("alert_source") if alert else None, "alert_open_flag": alert_open,
                        "n_items": trow["n_items"], "n_patterns": len(trow["patterns"]),
                        "n_mappings": len(mrows), "n_recommendations": len(rrows),
                        "mappings": [(m["technique_id"], m["status"], m["evidence_strength"], m["phase"])
                                     for m in mrows],
                        "build_ms": round(t_build, 1), "persist_ms": round(t_persist, 1), **made})
            print(f"  run{run_no} {name:36s} {mode:15s} items={trow['n_items']:5d} map={len(mrows)} "
                  f"rec={len(rrows):2d} created t={made['timeline_created']!s:5} m={made['mappings_created']} "
                  f"r={made['recommendations_created']}  persist={t_persist:6.0f} ms", flush=True)
    return {"rows": out}


# ----------------------------------------------------------------------------
# live 006 checks
# ----------------------------------------------------------------------------
class Checks:
    def __init__(self):
        self.tests = []

    def add(self, name, ok, detail=None, status=None):
        st = status or ("PASS" if ok else "FAIL")
        self.tests.append({"test": name, "status": st, "detail": detail})
        print(f"  [{st}] {name}" + (f" -- {json.dumps(detail, default=str)[:300]}" if st != "PASS" else ""),
              flush=True)


def expect_refused(fn):
    try:
        res = fn()
    except Exception as e:  # noqa: BLE001
        return True, type(e).__name__ + ": " + str(e)[:200]
    data = getattr(res, "data", None)
    return (not data), f"no exception; rows affected={len(data or [])}"


def schema_checks(live, ck: Checks):
    rep = live.client.rpc("aura_timeline_schema_report", {}).execute().data
    counts = live.table_counts()
    all17 = [t for t, v in counts.items() if t != "aura_user_access"] + ["aura_user_access"]
    ck.add("[schema] all 17 AURA tables reachable through PostgREST",
           len(counts) == 17 and all(v is not None for v in counts.values()), {"tables": len(counts)})
    tables = rep.get("tables") or {}
    ck.add("[schema] RLS enabled on the three 006 tables",
           set(tables) == set(TABLES) and all(tables.values()), tables)
    cons = set(rep.get("constraints") or [])
    need = {"it_employee_dataset", "it_assessment_consistent", "it_alert_same_employee", "it_window_contains_day"}
    ck.add("[schema] 006 composite FKs / consistency constraints present",
           need <= cons, {"missing": sorted(need - cons), "n_constraints": len(cons)})
    has_007 = "am_post_assessment_phase" in cons
    ck.add("[schema] corrective migration 007 constraint am_post_assessment_phase present", has_007,
           None if has_007 else "007 not yet run in the SQL Editor", status=None if has_007 else "BLOCKED")
    ck.add("[schema] anon has no grants on the 006 tables", rep.get("anon_grants") == 0,
           {"anon_grants": rep.get("anon_grants")})
    svc = set(rep.get("service_role_privileges") or [])
    ok = svc and all(p.split(":")[1] in ("SELECT", "INSERT") for p in svc)
    ck.add("[schema] service_role limited to SELECT/INSERT on the 006 tables", bool(ok), sorted(svc))
    trig = set(rep.get("triggers") or [])
    ck.add("[schema] immutability, no-truncate and audit triggers present", len(trig) >= 9, sorted(trig))
    return rep


def anon_check(ck: Checks):
    s = load_settings()
    import os
    from supabase import create_client
    pk = os.environ.get("SUPABASE_PUBLISHABLE_KEY")
    if not pk:
        ck.add("[security] anon (publishable key) cannot read the 006 tables", False,
               "SUPABASE_PUBLISHABLE_KEY missing", status="BLOCKED")
        return
    anon = create_client(s.supabase_url, pk)
    res = {}
    for t in TABLES + ("risk_assessments", "agent_results", "alerts"):
        try:
            d = anon.table(t).select("id").limit(1).execute().data
            res[t] = f"rows={len(d or [])}"
        except Exception as e:  # noqa: BLE001
            res[t] = "denied:" + type(e).__name__
    ok = all(v == "rows=0" or v.startswith("denied") for v in res.values())
    ck.add("[security] anon (publishable key) gets no rows from 006 or earlier AURA tables", ok, res)


def immutability_checks(live, ck: Checks, tid):
    c = live.client
    ok, d = expect_refused(lambda: c.table("investigation_timelines").update({"n_items": 0}).eq("id", tid).execute())
    ck.add("[immutability] UPDATE of a persisted timeline refused for service_role", ok, d)
    ok, d = expect_refused(lambda: c.table("investigation_timelines").delete().eq("id", tid).execute())
    ck.add("[immutability] DELETE of a persisted timeline refused for service_role", ok, d)
    m = c.table("attack_mappings").select("id").eq("timeline_id", tid).limit(1).execute().data
    if m:
        ok, d = expect_refused(lambda: c.table("attack_mappings").update({"status": "no_mapping"})
                               .eq("id", m[0]["id"]).execute())
        ck.add("[immutability] UPDATE of an ATT&CK mapping refused", ok, d)
    r = c.table("security_recommendations").select("id").eq("timeline_id", tid).limit(1).execute().data
    if r:
        ok, d = expect_refused(lambda: c.table("security_recommendations").delete().eq("id", r[0]["id"]).execute())
        ck.add("[immutability] DELETE of a NIST recommendation refused", ok, d)
    still = c.table("investigation_timelines").select("id,n_items").eq("id", tid).execute().data
    ck.add("[immutability] the timeline row is still present and unchanged after the refused writes",
           bool(still) and still[0]["n_items"] != 0, still)


def constraint_checks(live, ck: Checks, emps, good_trow_src, has_007):
    """Rows the database itself must reject (sent raw, bypassing the application validator)."""
    c = live.client
    (user_a, user_b) = ("JCR0921", "CCL0068")
    ras_b = live.get_risk_assessments(emps[user_b]["id"], scoring_version=SCORING_VERSION)
    ra_b = next((r for r in ras_b if r["activity_date"] == good_trow_src["activity_date"]), ras_b[0])
    bad = dict(good_trow_src)
    bad.update({"id": "00000000-0000-5000-8000-00000000c0de", "employee_id": emps[user_a]["id"],
                "risk_assessment_id": ra_b["id"], "alert_id": None,
                # distinct window so the UNIQUE key cannot fire first: only the composite FK can reject it
                "window_start": (date.fromisoformat(good_trow_src["window_start"]) - timedelta(days=1)).isoformat(),
                "timeline_key": hashlib.sha256(("selftest-cross-employee-" + ra_b["id"]).encode()).hexdigest()})
    ok, d = expect_refused(lambda: c.table("investigation_timelines").insert(bad).execute())
    ck.add("[constraint] timeline linked to ANOTHER employee's risk assessment rejected by the database",
           ok and "it_assessment_consistent" in d, d)
    tl = c.table("investigation_timelines").select("id,employee_id").eq("mode", "retrospective").limit(1) \
        .execute().data[0]
    post_bad = {"timeline_id": tl["id"], "employee_id": tl["employee_id"], "technique_id": "T1052.001",
                "technique_name": "Exfiltration over USB", "tactics": ["exfiltration"], "attack_version": "20.1",
                "framework_source_sha256": "0" * 64, "mapping_rule_id": "selftest_post_phase",
                "mapping_rule_version": "0.0", "mapping_table_version": "selftest", "status": "context_only",
                "evidence_strength": "limited", "supporting_patterns": ["P1"], "event_refs": [], "observed_behavior": [],
                "required_unobserved": [], "limitations": [], "reference_url": "https://attack.mitre.org/",
                "phase": "assessed_day", "post_assessment_context": True,
                "disclaimer": "decision support only"}
    if not has_007:
        # without 007 the insert would SUCCEED and leave an immutable bogus row: do not attempt it
        ck.add("[constraint] post-assessment mapping labelled as assessed_day rejected by the database (007)",
               False, "migration 007 not deployed; enforced only by persistence.validate_mapping_row",
               status="BLOCKED")
        return
    ok, d = expect_refused(lambda: c.table("attack_mappings").insert(post_bad).execute())
    ck.add("[constraint] post-assessment mapping labelled as assessed_day rejected by the database (007)",
           ok and "am_post_assessment_phase" in d, d)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=2)
    args = ap.parse_args()
    t_all = time.perf_counter()
    live = SupabaseRepository(actor="aura-phase8-live-persist")
    emps = {e["source_user_id"]: e for e in live.list_employees(SOURCE_DATASET_R42)}
    ck = Checks()
    print("schema checks", flush=True)
    schema_rep = schema_checks(live, ck)
    anon_check(ck)
    before = snapshot(live, emps)
    svc = InvestigationService(cache_size=0)
    store = SupabaseTimelineStore(live.client)
    runs, snaps = [], [before]
    for r in range(1, args.runs + 1):
        print(f"persistence run {r}", flush=True)
        runs.append(persist_run(live, store, svc, emps, r))
        snaps.append(snapshot(live, emps))
    after = snaps[-1]
    rows1 = runs[0]["rows"]
    # --- persistence / idempotency checks
    exp_tl = len(CASES) * len(MODES)
    d_tl = after["counts"]["investigation_timelines"] - before["counts"]["investigation_timelines"]
    d_am = after["counts"]["attack_mappings"] - before["counts"]["attack_mappings"]
    d_sr = after["counts"]["security_recommendations"] - before["counts"]["security_recommendations"]
    present = []
    for x in rows1:     # every computed row is in the database (first insert, or present from an earlier run)
        nm = live.client.table("attack_mappings").select("id", count="exact").eq("timeline_id", x["timeline_id"]) \
            .limit(1).execute().count
        nr = live.client.table("security_recommendations").select("id", count="exact") \
            .eq("timeline_id", x["timeline_id"]).limit(1).execute().count
        present.append(nm == x["n_mappings"] and nr == x["n_recommendations"])
    first_insert = d_tl == exp_tl
    ck.add("[persistence] all 12 timelines stored with exactly their computed mappings and recommendations",
           all(present) and len(present) == exp_tl and (first_insert or d_tl == 0),
           {"timelines_inserted_this_execution": d_tl, "mappings": d_am, "recommendations": d_sr,
            "all_present": all(present)})
    for i in range(2, len(snaps)):
        same = all(snaps[i]["fp"][t] == snaps[1]["fp"][t] for t in TABLES) \
            and snaps[i]["counts"] == {**snaps[1]["counts"], "audit_logs": snaps[i]["counts"]["audit_logs"]}
        created = sum(x["timeline_created"] + x["mappings_created"] + x["recommendations_created"]
                      for x in runs[i - 1]["rows"])
        ck.add(f"[idempotency] run {i} created 0 rows and left every 006 row byte-identical (incl. created_at)",
               same and created == 0, {"created": created})
    dup = {}
    for t in TABLES:        # duplicates measured on the exact 006 UNIQUE key of each table
        rows = read_all(live.client, t, "id," + ",".join(UNIQUE[t]))
        keyset = [tuple(str(r[k]) for k in UNIQUE[t]) for r in rows]
        dup[t] = len(keyset) - len(set(keyset))
    ck.add("[idempotency] zero duplicate timelines, mappings and recommendations", not any(dup.values()), dup)
    ids = {}
    for x in rows1:
        ids.setdefault((x["employee"], x["date"]), set()).add((x["mode"], x["timeline_id"], x["timeline_key"]))
    distinct = all(len({m for m, _, _ in v}) == 2 and len({i for _, i, _ in v}) == 2
                   and len({k for _, _, k in v}) == 2 for v in ids.values())
    ck.add("[identity] detection_time and retrospective timelines have distinct ids and keys for every case",
           distinct, {f"{k[0]} {k[1]}": len(v) for k, v in ids.items()})
    # --- temporal integrity read back from the database
    my_ids = {x["timeline_id"] for x in rows1}
    det_ids = {x["timeline_id"] for x in rows1 if x["mode"] == "detection_time"}
    full = live.client.table("investigation_timelines").select("id,mode,cutoff,activity_date,window_end,items,patterns") \
        .in_("id", sorted(my_ids)).execute().data
    leak = []
    for t in full:
        if t["mode"] != "detection_time":
            continue
        if t["window_end"] != t["activity_date"]:
            leak.append((t["id"], "window_end>assessed"))
        for it in t["items"]:
            if it.get("phase") == "after" or it.get("post_assessment_context"):
                leak.append((t["id"], "item"))
        for p in t["patterns"]:
            if p.get("post_assessment_context") or p.get("phase") == "after":
                leak.append((t["id"], "pattern"))
    maps = live.client.table("attack_mappings").select("timeline_id,technique_id,status,evidence_strength,phase,"
                                                       "post_assessment_context,supporting_patterns") \
        .in_("timeline_id", sorted(my_ids)).execute().data
    leak += [(m["timeline_id"], "mapping") for m in maps if m["timeline_id"] in det_ids
             and (m["post_assessment_context"] or m["phase"] == "after")]
    ck.add("[temporal] no post-assessment item, pattern or mapping is stored in any detection_time timeline",
           not leak, leak[:10])
    bad_phase = [m for m in maps if m["post_assessment_context"] and m["phase"] != "after"]
    ck.add("[temporal] every post-assessment mapping stored with phase='after'", not bad_phase, bad_phase[:5])
    # ambiguous USB pairing -> never moderate/strong
    pats = {t["id"]: {p["pattern_id"]: p for p in t["patterns"]} for t in full}
    amb_bad, amb_seen = [], 0
    for m in maps:
        if m["technique_id"] != "T1052.001":
            continue
        p1 = [pats[m["timeline_id"]].get(pid) for pid in m["supporting_patterns"]]
        ambiguous = any(p and "unambiguous_device_pairing" in (p.get("missing_conditions") or []) for p in p1)
        amb_seen += ambiguous
        if ambiguous and m["evidence_strength"] not in ("limited", None):
            amb_bad.append(m)
    ck.add("[ambiguity] mappings resting on ambiguous USB pairing are never above 'limited' strength",
           not amb_bad, {"ambiguous_supported_mappings": amb_seen, "violations": amb_bad[:3]})
    ccl = [m for m in maps if m["timeline_id"] in {x["timeline_id"] for x in rows1
                                                    if x["employee"] == "CCL0068" and x["mode"] == "detection_time"}]
    ck.add("[grounding] CCL0068 detection-time view: no exfiltration candidate from email volume alone",
           not any(m["status"] == "candidate_mapping" for m in ccl), [(m["technique_id"], m["status"]) for m in ccl])
    # --- immutability, constraints, audit
    print("immutability / constraint checks", flush=True)
    immutability_checks(live, ck, rows1[0]["timeline_id"])
    src = next(t for t in after["rows"]["investigation_timelines"] if t["id"] == rows1[0]["timeline_id"])
    good = live.client.table("investigation_timelines").select("*").eq("id", src["id"]).execute().data[0]
    for k in ("created_at",):
        good.pop(k, None)
    constraint_checks(live, ck, emps, good, "am_post_assessment_phase" in set(schema_rep.get("constraints") or []))
    post = snapshot(live, emps)
    d_audit = {t: after["audit_by_table"][t] - before["audit_by_table"][t] for t in TABLES}
    totals_audit = after["audit_by_table"]
    ck.add("[audit] audit entries exist for all three 006 tables, and none were added when nothing was inserted",
           all(v > 0 for v in totals_audit.values())
           and (all(v > 0 for v in d_audit.values()) if first_insert else all(v == 0 for v in d_audit.values())),
           {"added_this_execution": d_audit, "total": totals_audit})
    ck.add("[audit] refused writes left 006 rows unchanged",
           all(post["fp"][t] == after["fp"][t] for t in TABLES), None)
    # --- invariance of everything that existed before
    inv = {"assessments_fp": post["state"]["assessments_fp"] == before["state"]["assessments_fp"],
           "alerts_fp": post["state"]["alerts_fp"] == before["state"]["alerts_fp"],
           "alert_statuses": post["state"]["alert_statuses"] == before["state"]["alert_statuses"],
           "agent_rows": post["agent_rows"] == before["agent_rows"]}
    changed = {t: (before["counts"][t], post["counts"][t]) for t in before["counts"]
               if before["counts"][t] != post["counts"][t]}
    allowed = set(TABLES) | {"audit_logs"}
    ck.add("[invariance] risk assessments, alerts, review statuses and agent/consensus rows unchanged",
           all(inv.values()), inv)
    ck.add("[invariance] only investigation tables and audit_logs changed in row count",
           set(changed) <= allowed, changed)
    ck.add("[deferred] 11 identity-based authorization tests (analyst / senior analyst / auditor / outsider)",
           False, "deferred by the user: no Supabase Auth test accounts", status="DEFERRED")
    # --- storage / latency
    storage = live.storage_usage()
    t0 = time.perf_counter()
    q_lat = []
    for x in rows1:
        t1 = time.perf_counter()
        live.client.table("investigation_timelines").select("id,items,patterns").eq("id", x["timeline_id"]).execute()
        live.client.table("attack_mappings").select("*").eq("timeline_id", x["timeline_id"]).execute()
        live.client.table("security_recommendations").select("*").eq("timeline_id", x["timeline_id"]).execute()
        q_lat.append((time.perf_counter() - t1) * 1000)
    tally = {"PASS": 0, "FAIL": 0, "BLOCKED": 0, "DEFERRED": 0}
    for t in ck.tests:
        tally[t["status"]] += 1

    def lat(vals):
        v = sorted(vals)
        return {"n": len(v), "median_ms": round(statistics.median(v), 1),
                "p95_ms": round(v[max(0, int(round(0.95 * len(v))) - 1)], 1), "max_ms": round(v[-1], 1)}

    result = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "suite": "phase8_live",
        "totals": tally, "tests": ck.tests,
        "versions": {**EXPECTED_VERSIONS, "attack_mapping_table": "attack_mapping_table_v1.1",
                     "nist_kb": "nist_kb_v1.0", "framework_grounding": "framework_grounding_v1.2"},
        "inserted_this_execution": {"investigation_timelines": d_tl, "attack_mappings": d_am, "security_recommendations": d_sr},
        "audit_entries_added_this_execution": d_audit, "audit_entries_total_006": after["audit_by_table"],
        "audit_logs_total": [before["counts"]["audit_logs"], post["counts"]["audit_logs"]],
        "duplicates": dup,
        "counts_before": before["counts"], "counts_after": post["counts"], "count_changes": changed,
        "storage": storage,
        "latency": {"build_ms_run1": lat([x["build_ms"] for x in rows1]),
                    "persist_ms_run1": lat([x["persist_ms"] for x in rows1]),
                    "persist_ms_run2": lat([x["persist_ms"] for x in runs[-1]["rows"]]) if len(runs) > 1 else None,
                    "readback_ms": lat(q_lat)},
        "peak_rss_mb": rss_mb(), "elapsed_sec": round(time.perf_counter() - t_all, 1),
        "schema_report": schema_rep, "external_llm_requests": 0,
    }
    (REPORTS / "phase8_live_test_results.json").write_text(json.dumps(result, indent=1, default=str),
                                                           encoding="utf-8")
    (REPORTS / "phase8_live_persistence.json").write_text(json.dumps({"runs": runs}, indent=1, default=str),
                                                          encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("totals", "inserted_this_execution", "duplicates", "count_changes", "latency",
                                             "peak_rss_mb", "elapsed_sec")}, indent=1, default=str))


if __name__ == "__main__":
    main()
