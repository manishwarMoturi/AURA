"""Phase 8: READ-ONLY live invariance check against the state recorded at the end of Phase 7a.

Reads (never writes) Supabase with the same fingerprint functions used by scripts/persist_agents_live.py:
risk_v1.0 assessments (id + daily/accumulated score, band, status), alerts (id, status, risk_score,
risk_assessment_id, alert_source), alert review statuses, table counts (including audit_logs, whose
count would grow with any write), and the agent/consensus rows. Also fingerprints the full content of
agent_results as a baseline for later phases. Writes reports/live_invariance_phase8.json.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")

from backend.core.config import SOURCE_DATASET_R42  # noqa: E402
from backend.database.repositories import SupabaseRepository  # noqa: E402

sys.path.insert(0, str(ROOT / "scripts"))
from persist_agents_live import count_agent_rows, fingerprint, live_state  # noqa: E402

AGENT_KEYS = ("id", "agent_name", "agent_version", "result_kind", "status", "signal_strength", "finding",
              "risk_assessment_id", "scoring_version", "created_at")


def main():
    t0 = time.perf_counter()
    ref = json.loads((ROOT / "reports/agent_persistence_live.json").read_text(encoding="utf-8"))["live_after"]
    live = SupabaseRepository(actor="aura-phase8-invariance-readonly")
    emps = {e["source_user_id"]: e for e in live.list_employees(SOURCE_DATASET_R42)}
    state = live_state(live, emps)
    counts = live.table_counts()
    by_name = count_agent_rows(live)
    rows, start = [], 0
    while True:
        page = live.client.table("agent_results").select(",".join(AGENT_KEYS)).order("id") \
            .range(start, start + 999).execute().data
        rows += page
        if len(page) < 1000:
            break
        start += 1000
    shared = {k: counts.get(k) for k in ref["counts"]}
    out = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "mode": "read_only",
        "reference": "reports/agent_persistence_live.json -> live_after (end of Phase 7a, 2026-12-16 13:12)",
        "assessments_fp_unchanged": state["assessments_fp"] == ref["state"]["assessments_fp"],
        "alerts_fp_unchanged": state["alerts_fp"] == ref["state"]["alerts_fp"],
        "alert_statuses": state["alert_statuses"],
        "alert_statuses_unchanged": state["alert_statuses"] == ref["state"]["alert_statuses"],
        "counts_unchanged": shared == ref["counts"],
        "count_differences": {k: (ref["counts"][k], shared[k]) for k in ref["counts"] if ref["counts"][k] != shared[k]},
        "agent_rows_by_name": by_name, "agent_rows_unchanged": by_name == ref["agent_rows_by_name"],
        "agent_results_rows_read": len(rows),
        "agent_results_content_fp": fingerprint(rows, AGENT_KEYS),
        "phase8_tables_present": {k: k in counts for k in ("investigation_timelines", "attack_mappings",
                                                            "security_recommendations")},
        "state": state, "counts": counts, "seconds": round(time.perf_counter() - t0, 1),
    }
    # The Phase 7a live 005 test "llm_invocations is append-only" inserts ONE metadata row
    # (actor service_role:aura-agent-selftest, policy_scope aura_selftest) after the reference snapshot.
    selftest = live.client.table("llm_invocations").select("id,invoked_at,actor,policy_scope,status") \
        .eq("policy_scope", "aura_selftest").execute().data
    diff = out["count_differences"]
    # Phase 8 live integration (approved): the six investigations write audit rows for the three 006 tables.
    inv_audit = {t: live.client.table("audit_logs").select("id", count="exact").eq("resource_type", t).limit(1)
                 .execute().count for t in ("investigation_timelines", "attack_mappings", "security_recommendations")}
    out["phase8_investigation_audit_rows"] = inv_audit
    # Phase 9 live API tests (approved temporary fixtures): each run creates the aura_selftest_api employee,
    # activity, detection and alert, one CAS status change and one feedback row, then deletes the fixture by
    # cascade. Deletes of an employee are not audited by row trigger; the inserts/updates remain (by design).
    # The Phase 5 live suite (scripts/test_supabase.py) does the same in its own aura_selftest namespace and
    # verifies the namespace is removed; it is part of every regression run.
    p9_actors = ("service_role:aura-phase9-livetest", "service_role:api-livetest:admin", "service_role:aura-selftest")
    # Count only rows written after the reference snapshot (aura-selftest also ran in earlier phases).
    # `generated` in the reference file is local wall-clock time.
    from datetime import datetime
    ref_doc = json.loads((ROOT / "reports/agent_persistence_live.json").read_text(encoding="utf-8"))
    since = datetime.strptime(ref_doc["generated"], "%Y-%m-%d %H:%M:%S").astimezone().isoformat()
    out["reference_generated_utc_offset"] = since
    p9_audit = {a: live.client.table("audit_logs").select("id", count="exact").eq("actor", a)
                .gt("created_at", since).limit(1).execute().count for a in p9_actors}
    out["phase9_selftest_audit_rows"] = p9_audit
    ok_llm = "llm_invocations" not in diff or diff["llm_invocations"][1] - diff["llm_invocations"][0] == len(selftest)
    ok_audit = "audit_logs" not in diff or diff["audit_logs"][1] - diff["audit_logs"][0] == \
        sum(inv_audit.values()) + sum(p9_audit.values())
    explained = set(diff) <= {"llm_invocations", "audit_logs"} and ok_llm and ok_audit
    out["explained_differences"] = {
        **({"llm_invocations": {"rows": selftest, "source": "Phase 7a live test "
            "'llm_invocations is append-only' (scripts/test_agent_persistence.py --live)"}} if "llm_invocations" in diff else {}),
        **({"audit_logs": {"added": diff["audit_logs"][1] - diff["audit_logs"][0], "by_006_table": inv_audit,
                           "by_phase9_selftest_actor": p9_audit,
                           "source": "Phase 8 live investigation persistence (scripts/persist_investigations_live.py) "
                                     "+ live self-test fixtures, deleted after each run (scripts/test_api_live.py; scripts/test_supabase.py in "
                                     "regression runs)"}}
           if "audit_logs" in diff else {})}
    out["counts_unchanged_except_documented_selftest"] = explained
    out["all_unchanged"] = explained and all(out[k] for k in ("assessments_fp_unchanged", "alerts_fp_unchanged",
                                                 "alert_statuses_unchanged", "agent_rows_unchanged"))
    out_name = "live_invariance_phase9.json" if sum(p9_audit.values()) else "live_invariance_phase8.json"
    (ROOT / "reports" / out_name).write_text(json.dumps(out, indent=1, default=str), encoding="utf-8")
    print(json.dumps({k: v for k, v in out.items() if k not in ("state", "counts")}, indent=1, default=str))


if __name__ == "__main__":
    main()
