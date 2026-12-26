"""Phase 7a: agent result persistence (local repository mirror of migration 005, real CERT days),
migration 005 SQL validation reference, and live-deployment tests (blocked until 005 is deployed)."""

from __future__ import annotations

import copy
import json
import sys
import tempfile
from pathlib import Path

from agent_test_common import Recorder, cert, cert_analysis, cert_assess, check, expect_raises

from backend.core.config import REPORTS_DIR
from backend.database.client import ConstraintViolation
from backend.services.agents.context_loader import AgentContextLoader
from backend.services.agents.orchestrator import AgentOrchestrator
from backend.services.agents.persistence import AgentResultService
from backend.services.llm.configuration import ProviderSettings, load_llm_settings
from backend.services.llm.providers.fake_provider import FakeProvider
from backend.services.llm.rate_limiter import DailyBudget
from backend.services.llm.router import LLMRouter

R = Recorder("agent_persistence")
TMP = Path(tempfile.mkdtemp(prefix="aura_persist_test_"))
DAY = ("BDV0168", "2010-07-30")


def fingerprint(repo, eid):
    a = sorted((str(r["activity_date"])[:10], r["daily_score"], r["accumulated_score"], r["risk_band"],
                r["assessment_status"]) for r in repo.get_risk_assessments(eid, scoring_version="risk_v1.0"))
    al = sorted((x["id"], x["status"], x.get("risk_score"), x.get("risk_assessment_id")) for x in
                repo.get_alerts(employee_id=eid))
    return a, al


def orch(repo, external=False):
    svc = AgentResultService(repo)
    if external:
        s = load_llm_settings(external_allowed=True, allowed_providers=("groq", "gemini"), cache_dir=TMP / "c",
                              providers={"groq": ProviderSettings("groq", "fake-groq", "dummy", 1e5, 1e9),
                                         "gemini": ProviderSettings("gemini", "fake-gemini", "dummy", 1e5, 1e9)})
        router = LLMRouter(s, {"groq": FakeProvider("groq", "fake-groq"), "gemini": FakeProvider("gemini", "fake-gemini")},
                           audit=svc.invocation_sink(), budget=DailyBudget(1000, None))
    else:
        router = LLMRouter(load_llm_settings(external_allowed=False), {}, audit=svc.invocation_sink(),
                           budget=DailyBudget(10, None))
    return AgentOrchestrator(AgentContextLoader(repo), router, persistence=svc)


def run_day(o, user, day):
    c = cert()
    return o.run(c["emps"][user]["id"], day, analysis=copy.deepcopy(cert_analysis(user, day)),
                 assessment=cert_assess(user)[day])


@R.test("persist 4 agent rows + 1 consensus row; repeat run is idempotent", "cert_integration")
def _():
    c = cert()
    cert_assess(DAY[0])
    o = orch(c["repo"])
    p1 = run_day(o, *DAY)["persisted"]
    p2 = run_day(o, *DAY)["persisted"]
    check(p1["stored"] and p1["created"] == 5 and p1["existing"] == 0, p1)
    check(p2["created"] == 0 and p2["existing"] == 5 and p1["ids"] == p2["ids"], p2)
    rows = c["repo"].get_agent_results(risk_assessment_id=cert_assess(DAY[0])[DAY[1]]["id"])
    check(len(rows) == 5 and sum(r["result_kind"] == "consensus" for r in rows) == 1)
    return {"run1": p1["created"], "run2_existing": p2["existing"]}


@R.test("template narratives are not stored (reconstructible); offline result does not block a later narrative",
        "cert_integration")
def _():
    c = cert()
    p = run_day(orch(c["repo"]), *DAY)["persisted"]
    check(p["narratives_created"] == 0)
    p2 = run_day(orch(c["repo"], external=True), *DAY)["persisted"]
    check(p2["existing"] == 5 and p2["narratives_created"] >= 1, p2)
    narr = c["repo"].tables["agent_narratives"].values()
    check(all(n["provider"] in ("groq", "gemini") and n["grounding"]["passed"] for n in narr))
    check(all("handles" not in n["narrative"] for n in narr))
    return f"{p2['narratives_created']} FakeProvider narratives stored next to the existing findings"


@R.test("stored rows carry versions, disclaimer and no strength for non-ok agents", "cert_integration")
def _():
    c = cert()
    rows = c["repo"].get_agent_results(employee_id=c["emps"][DAY[0]]["id"])
    for r in rows:
        check(r["agent_version"] and r["schema_version"] and r["scoring_version"] == "risk_v1.0")
        check(r["disclaimer"].startswith("Decision support"), r["disclaimer"][:40])
        check(r["status"] == "ok" or r["signal_strength"] is None)
    return f"{len(rows)} rows checked"


@R.test("assessment consistency: a row for another employee / day / version is refused")
def _():
    c = cert()
    row = copy.deepcopy(c["repo"].get_agent_results(employee_id=c["emps"][DAY[0]]["id"])[0])
    row.pop("id", None)
    row["agent_version"] = "agent_x"
    for k, v in (("employee_id", c["emps"]["JCR0921"]["id"]), ("activity_date", "2010-07-29"),
                 ("model_version", "xgb_other")):
        bad = dict(row, **{k: v})
        expect_raises(ConstraintViolation, lambda b=bad: c["repo"].insert_agent_result(b))
    return "3 refused"


@R.test("signal strength on a failed / unavailable row and on consensus is refused")
def _():
    c = cert()
    row = copy.deepcopy(c["repo"].get_agent_results(employee_id=c["emps"][DAY[0]]["id"])[0])
    row.pop("id", None)
    expect_raises(ConstraintViolation, lambda: c["repo"].insert_agent_result(dict(row, status="failed",
                                                                                   signal_strength=0.0)))
    expect_raises(ConstraintViolation, lambda: c["repo"].insert_agent_result(
        dict(row, agent_name="consensus", result_kind="consensus", signal_strength=0.1)))
    expect_raises(ConstraintViolation, lambda: c["repo"].insert_agent_result(dict(row, result_kind="consensus")))
    return "3 refused"


@R.test("ungrounded or template narratives are refused at the repository")
def _():
    c = cert()
    ar = c["repo"].get_agent_results(employee_id=c["emps"][DAY[0]]["id"])[0]
    base = {"agent_result_id": ar["id"], "employee_id": ar["employee_id"], "task": "agent_narrative",
            "provider": "groq", "model": "m", "prompt_version": "p", "schema_version": "s", "sanitizer_version": "z",
            "policy_scope": "x", "payload_sha256": "0" * 64, "narrative": {}, "grounding": {"passed": True}}
    expect_raises(ConstraintViolation, lambda: c["repo"].insert_agent_narrative(dict(base, grounding={"passed": False})))
    expect_raises(ConstraintViolation, lambda: c["repo"].insert_agent_narrative(dict(base, provider="template")))
    expect_raises(ConstraintViolation, lambda: c["repo"].insert_agent_narrative(
        dict(base, employee_id=c["emps"]["JCR0921"]["id"])))
    return "3 refused"


@R.test("invocation log is metadata only (prompt/response/text/actor refused)")
def _():
    c = cert()
    n = len(c["repo"].llm_invocations)
    check(n > 0, "router audit sink wrote nothing")
    for k in ("prompt", "response", "text", "content", "payload", "actor"):
        expect_raises(ConstraintViolation, lambda k=k: c["repo"].log_llm_invocation(
            {"status": "ok", "provider": "groq", k: "x"}))
    for r in c["repo"].llm_invocations:
        check(not ({"prompt", "response", "text", "content", "payload"} & set(r)) and len(r["payload_sha256"]) == 64)
    statuses = sorted({r["status"] for r in c["repo"].llm_invocations})
    return f"{n} rows, statuses {statuses}"


@R.test("no stored assessment -> nothing persisted (no orphan agent rows)")
def _():
    c = cert()
    from backend.services.agents.contracts import AgentResult
    import dataclasses
    ctx = AgentContextLoader(c["repo"]).load(c["emps"][DAY[0]]["id"], DAY[1],
                                             analysis=copy.deepcopy(cert_analysis(*DAY)),
                                             assessment=cert_assess(DAY[0])[DAY[1]])
    ctx = dataclasses.replace(ctx, risk_assessment_id=None)
    n0 = len(c["repo"].tables["agent_results"])
    out = AgentResultService(c["repo"]).persist(ctx, {}, AgentResult("consensus", "ok", "x"), {})
    check(out["stored"] is False and len(c["repo"].tables["agent_results"]) == n0)
    return out["reason"]


@R.test("risk scores, bands, alerts and review statuses unchanged by agent persistence", "cert_integration")
def _():
    c = cert()
    eid = c["emps"]["JCR0921"]["id"]
    cert_assess("JCR0921")
    before = fingerprint(c["repo"], eid), fingerprint(c["repo"], c["emps"][DAY[0]]["id"])
    o = orch(c["repo"], external=True)
    for d in sorted(cert_assess("JCR0921"))[-5:]:
        run_day(o, "JCR0921", d)
    run_day(o, *DAY)
    after = fingerprint(c["repo"], eid), fingerprint(c["repo"], c["emps"][DAY[0]]["id"])
    check(before == after, "risk data changed")
    return f"{len(before[0][0])} + {len(before[1][0])} assessments, {len(before[0][1]) + len(before[1][1])} alerts unchanged"


@R.test("migration 005 validated on local PostgreSQL 17 (0 failures; 56/56 005 checks)", "sql_local")
def _():
    d = json.loads((REPORTS_DIR / "migration_validation_local.json").read_text(encoding="utf-8"))
    # the validator also covers later migrations (006 added 71 checks), so the total is not pinned
    g005 = d["by_group"].get("005")
    check(d["n_failed"] == 0 and d["n_tests"] == d["n_passed"] and g005 == {"passed": 56, "failed": 0},
          (d["n_tests"], d["n_failed"], g005))
    groups = {k: v for k, v in d["by_group"].items()}
    return groups


LIVE = "--live" in sys.argv
if LIVE:
    from backend.core.config import SOURCE_DATASET_R42
    from backend.database.client import create_supabase_client
    from backend.database.repositories import SupabaseRepository
    LREPO = SupabaseRepository(actor="aura-agent-selftest")

    def _err(fn):
        try:
            fn()
            return None
        except Exception as exc:  # noqa: BLE001
            return f"{type(exc).__name__}: {str(exc)[:120]}"

    @R.test("live: migration 005 applied (3 tables with RLS, triggers, constraints, no anon grants)", "supabase_live")
    def _():
        rep = LREPO.client.rpc("aura_agent_schema_report", {}).execute().data
        check(rep["tables"] == {"agent_results": True, "agent_narratives": True, "llm_invocations": True}, rep["tables"])
        need_tr = {"trg_ar_immutable", "trg_ar_no_truncate", "trg_an_immutable", "trg_an_no_truncate",
                   "trg_audit_ar_ins", "trg_audit_an_ins", "trg_llm_inv_actor", "trg_llm_inv_append_only",
                   "trg_llm_inv_no_truncate"}
        check(need_tr <= set(rep["triggers"]), need_tr - set(rep["triggers"]))
        need_c = {"ar_assessment_consistent", "ar_unique", "ar_signal_only_when_ok", "ar_consensus_has_no_signal",
                  "ar_kind_matches_name", "an_grounding_passed", "an_result_same_employee", "an_unique"}
        check(need_c <= set(rep["constraints"]), need_c - set(rep["constraints"]))
        check(rep["anon_grants"] == 0)
        privs = set(rep.get("service_role_privileges") or [])
        check(not any(x.endswith(":DELETE") or x.endswith(":UPDATE") for x in privs), privs)
        check(len(rep["policies"]) == 3)
        return {"policies": rep["policies"], "service_role_privileges": sorted(privs)}

    @R.test("live: RLS/grants/immutability -- anon reads nothing; UPDATE and DELETE on agent rows refused", "supabase_live")
    def _():
        from backend.core.config import load_settings
        st = load_settings()
        anon_out = {}
        if st.supabase_publishable_key:
            anon = create_supabase_client(st, use_publishable_key=True)
            for t in ("agent_results", "agent_narratives", "llm_invocations"):
                e = _err(lambda t=t: anon.table(t).select("id").limit(1).execute().data and (_ for _ in ()).throw(
                    AssertionError("anon read rows")))
                anon_out[t] = e or "0 rows"
            check(all(v == "0 rows" or "APIError" in v or "Permission" in v for v in anon_out.values()), anon_out)
        row = LREPO.client.table("agent_results").select("id,finding").limit(1).execute().data[0]
        up = _err(lambda: LREPO.client.table("agent_results").update({"finding": "tampered"}).eq("id", row["id"]).execute())
        de = _err(lambda: LREPO.client.table("agent_results").delete().eq("id", row["id"]).execute())
        still = LREPO.client.table("agent_results").select("finding").eq("id", row["id"]).execute().data
        check(up and de and still and still[0]["finding"] == row["finding"], (up, de))
        return {"anon": anon_out or "no publishable key", "update": up[:80], "delete": de[:80]}

    @R.test("live: 671 x 5 agent rows, duplicate ignored, mismatched employee refused by the database", "supabase_live")
    def _():
        n = {}
        for name in ("behavior", "device", "communication", "file_access", "consensus"):
            n[name] = LREPO.client.table("agent_results").select("id", count="exact").eq("agent_name", name).limit(1).execute().count
        check(all(v == 671 for v in n.values()), n)
        row = LREPO.client.table("agent_results").select("*").eq("agent_name", "device").limit(1).execute().data[0]
        dup = {k: v for k, v in row.items() if k not in ("id", "created_at")}
        res = LREPO.insert_agent_results_batch([dup])
        check(res["created"] == 0 and res["existing"] == 1, res)
        other = next(e["id"] for e in LREPO.list_employees(SOURCE_DATASET_R42) if e["id"] != row["employee_id"])
        bad = dict(dup, employee_id=other, agent_version="agent_selftest")
        e = _err(lambda: LREPO.client.table("agent_results").insert(bad).execute())
        check(e is not None and ("23503" in e or "foreign" in e.lower() or "APIError" in e), e)
        cons = LREPO.client.table("agent_results").select("signal_strength").eq("agent_name", "consensus").not_.is_(
            "signal_strength", "null").limit(1).execute().data
        check(not cons, "a consensus row carries a strength")
        return {"per_agent": n, "duplicate": res, "mismatch": e[:90]}

    @R.test("live: llm_invocations is append-only (one metadata test row; UPDATE/DELETE refused)", "supabase_live")
    def _():
        import hashlib
        row = {"task": "agent_narrative", "provider": "template", "model": "template_selftest",
               "prompt_version": "selftest", "schema_version": "selftest", "sanitizer_version": "selftest",
               "policy_scope": "aura_selftest", "payload_sha256": hashlib.sha256(b"aura_selftest").hexdigest(),
               "attempt": 0, "status": "policy_blocked"}
        LREPO.log_llm_invocation(row)
        got = LREPO.client.table("llm_invocations").select("id,actor,status").eq("policy_scope", "aura_selftest") \
            .order("id", desc=True).limit(1).execute().data[0]
        check(got["actor"].startswith("service_role"), got["actor"])
        up = _err(lambda: LREPO.client.table("llm_invocations").update({"status": "ok"}).eq("id", got["id"]).execute())
        de = _err(lambda: LREPO.client.table("llm_invocations").delete().eq("id", got["id"]).execute())
        still = LREPO.client.table("llm_invocations").select("status").eq("id", got["id"]).execute().data
        check(up and de and still and still[0]["status"] == "policy_blocked", (up, de))
        spoof = _err(lambda: LREPO.client.table("llm_invocations").insert(dict(row, actor="analyst:x")).execute())
        check(spoof is not None, "client-supplied actor accepted")
        return {"actor": got["actor"], "update": up[:70], "delete": de[:70], "actor_spoof": spoof[:70]}
else:
    for name in ("migration 005 applied on Supabase (agent_results, agent_narratives, llm_invocations)",
                 "live RLS / grants / immutability triggers on the 005 tables",
                 "live idempotent insert of agent results for the 671 stored assessments",
                 "live invocation log is append-only (UPDATE/DELETE refused)"):
        R.blocked(name, "run with --live (migration 005 deployed 2026-12-16)", "supabase_live")
R.blocked("11 identity-based authorization tests (analyst / senior / auditor / admin accounts)",
          "deferred by the user: no Supabase Auth test accounts", "supabase_live")

if __name__ == "__main__":
    c = R.save()
    raise SystemExit(1 if c["FAIL"] else 0)
