"""Phase 9b schema readiness (schema_009) regression tests.

Two groups:
  unit          synthetic reports against a synthetic manifest (no database, no network)
  live_readonly the deployed report from Supabase (service-only, read-only RPC aura_feedback_schema_report())
                compared with reports/migration_009_expected_local.json, plus tampered copies of that live report

Proves that the two documented environment differences (line endings of function bodies; the local real[] stand-in
for extensions.vector) are accepted, and that every security-relevant difference is still drift or incompatible.
Writes reports/schema_readiness_test_results.json. Nothing is written to the database.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.api.schema_check import EXPECTED, RPCS, TABLES, compare_with_manifest, evaluate  # noqa: E402

RESULTS = ROOT / "reports" / "schema_readiness_test_results.json"
OUT = {"tests": [], "PASS": 0, "FAIL": 0, "BLOCKED": 0}


def md5(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest()


def test(name, layer):
    def deco(fn):
        try:
            detail = fn()
            OUT["tests"].append({"name": name, "layer": layer, "status": "PASS", "detail": detail})
            OUT["PASS"] += 1
            print(f"PASS  [{layer}] {name}")
        except _Blocked as b:
            OUT["tests"].append({"name": name, "layer": layer, "status": "BLOCKED", "detail": str(b)})
            OUT["BLOCKED"] += 1
            print(f"BLOCK [{layer}] {name}: {b}")
        except Exception as e:  # noqa: BLE001
            OUT["tests"].append({"name": name, "layer": layer, "status": "FAIL", "detail": repr(e)[:800]})
            OUT["FAIL"] += 1
            print(f"FAIL  [{layer}] {name}: {e!r}"[:900])
        return fn
    return deco


class _Blocked(Exception):
    pass


def expect(cond, msg):
    if not cond:
        raise AssertionError(msg)


# ---------------------------------------------------------------- synthetic manifest / report -------------------
BODY_LF = "\n  select 1;\n"
BODY_CRLF = BODY_LF.replace("\n", "\r\n")
ATTR = {"security_definer": True, "config": ["search_path=public, pg_temp"], "authenticated_execute": True,
        "anon_execute": False, "service_execute": False}


def synthetic():
    funcs = {f"{r}(uuid)": dict(ATTR) for r in RPCS}
    funcs["aura_is_service()"] = {**ATTR, "authenticated_execute": False}
    funcs["match_behavioral_memory(real[],text,date)"] = dict(ATTR)
    manifest_funcs = {}
    for sig, f in funcs.items():
        manifest_funcs[sig] = {**f, "body_md5": md5(BODY_LF), "body_md5_lf": md5(BODY_LF), "body_md5_crlf": md5(BODY_CRLF)}
    manifest = {"functions": manifest_funcs, "tables": {t: True for t in TABLES}, "policies": ["alerts.alerts_select"],
                "n_templates": 10, "status_maintenance_guard": True, "config_publication_frozen": True}
    live_funcs = {}
    for sig, f in funcs.items():
        live_sig = sig.replace("real[]", "extensions.vector")
        live_funcs[live_sig] = {**f, "body_md5": md5(BODY_CRLF)}          # as stored by the SQL Editor on Windows
    report = {"functions": live_funcs, "tables": {t: True for t in TABLES}, "policies": ["alerts.alerts_select"],
              "n_templates": 10, "status_maintenance_guard": True, "config_publication_frozen": True,
              "effective_privileges": {"authenticated_alerts_update_any_column": False}, "anon_grants": 0}
    return manifest, report


def run(report, manifest, tmp=ROOT / "reports" / ".schema_readiness_tmp_manifest.json"):
    tmp.write_text(json.dumps(manifest), encoding="utf-8")
    try:
        return evaluate(report, expected_path=tmp)
    finally:
        tmp.unlink(missing_ok=True)


@test("CRLF-stored bodies and the extensions.vector signature are accepted", "unit")
def _():
    m, r = synthetic()
    res = run(r, m)
    expect(res["status"] == "ok", res)
    return res["status"]


@test("LF-stored bodies are accepted too", "unit")
def _():
    m, r = synthetic()
    for f in r["functions"].values():
        f["body_md5"] = md5(BODY_LF)
    res = run(r, m)
    expect(res["status"] == "ok", res)
    return res["status"]


@test("a one-character body change is drift even with CRLF line endings", "unit")
def _():
    m, r = synthetic()
    r["functions"]["aura_submit_decision(uuid)"]["body_md5"] = md5(BODY_CRLF.replace("1", "2"))
    res = run(r, m)
    expect(res["status"] == "drift" and res["drift"] == ["body differs aura_submit_decision(uuid)"], res)
    return res["drift"]


@test("mixed line endings (not an all-LF or all-CRLF form of the reviewed body) are drift", "unit")
def _():
    m, r = synthetic()
    r["functions"]["aura_is_service()"]["body_md5"] = md5("\r\n  select 1;\n")
    res = run(r, m)
    expect(res["status"] == "drift", res)
    return res["drift"]


@test("a live function that still takes real[] (not extensions.vector) is drift", "unit")
def _():
    m, r = synthetic()
    f = r["functions"].pop("match_behavioral_memory(extensions.vector,text,date)")
    r["functions"]["match_behavioral_memory(real[],text,date)"] = f
    res = run(r, m)
    expect(res["status"] == "drift"
           and "missing match_behavioral_memory(extensions.vector,text,date)" in res["drift"]
           and "unexpected function match_behavioral_memory(real[],text,date)" in res["drift"], res)
    return res["drift"]


@test("SECURITY DEFINER, search_path and EXECUTE privilege changes on any function are drift", "unit")
def _():
    out = {}
    for attr, val in (("security_definer", False), ("config", None), ("anon_execute", True),
                      ("service_execute", True), ("authenticated_execute", True)):
        m, r = synthetic()
        r["functions"]["aura_is_service()"][attr] = val
        res = run(r, m)
        expect(res["status"] in ("drift", "incompatible") and any(d.startswith(attr) for d in res["drift"]), (attr, res))
        out[attr] = res["status"]
    return out


@test("an unexpected extra function, missing policy, extra policy or RLS change is drift", "unit")
def _():
    out = {}
    m, r = synthetic()
    r["functions"]["aura_backdoor(uuid)"] = dict(ATTR, body_md5=md5("x"))
    out["extra_function"] = run(r, m)["drift"]
    m, r = synthetic()
    r["policies"] = []
    out["missing_policy"] = run(r, m)["drift"]
    m, r = synthetic()
    r["policies"] = r["policies"] + ["alerts.alerts_update_anything"]
    out["extra_policy"] = run(r, m)["drift"]
    for k, v in out.items():
        expect(v, (k, v))
    m, r = synthetic()
    r["tables"]["alert_decisions"] = False
    res = run(r, m)
    expect(res["status"] == "incompatible", res)
    out["rls_disabled"] = res["problems"]
    return out


@test("missing security controls are incompatible regardless of the manifest", "unit")
def _():
    out = {}
    for k, v in (("status_maintenance_guard", False), ("config_publication_frozen", False)):
        m, r = synthetic()
        r[k] = v
        res = run(r, m)
        expect(res["status"] == "incompatible", (k, res))
        out[k] = res["status"]
    m, r = synthetic()
    r["effective_privileges"]["authenticated_alerts_update_any_column"] = True
    res = run(r, m)
    expect(res["status"] == "incompatible", res)
    out["open_privilege"] = res["status"]
    m, r = synthetic()
    del r["functions"]["aura_submit_decision(uuid)"]
    res = run(r, m)
    expect(res["status"] == "incompatible", res)
    out["missing_rpc"] = res["status"]
    return out


@test("a manifest without line-ending variants still requires the exact recorded md5", "unit")
def _():
    m, r = synthetic()
    for f in m["functions"].values():
        f.pop("body_md5_lf"), f.pop("body_md5_crlf")
    res = run(r, m)
    expect(res["status"] == "drift", res)               # CRLF live vs LF-only record: not silently accepted
    return len(res["drift"])


# ---------------------------------------------------------------- live (read-only) -------------------------------
LIVE = {}


def live_report():
    if "r" not in LIVE:
        try:
            from backend.database.repositories import SupabaseRepository
            LIVE["r"] = SupabaseRepository(actor="aura-schema-readiness").client.rpc(
                "aura_feedback_schema_report", {}).execute().data
        except Exception as e:  # noqa: BLE001
            LIVE["r"] = None
            LIVE["err"] = type(e).__name__
    if LIVE["r"] is None:
        raise _Blocked(f"live report unavailable ({LIVE.get('err')})")
    return copy.deepcopy(LIVE["r"])


@test("live Supabase report vs the reviewed local manifest: ok", "live_readonly")
def _():
    res = evaluate(live_report())
    expect(res["status"] == "ok" and res["compared_with_local_manifest"], res)
    return res


@test("live report: the CRLF acceptance is what makes it pass (raw md5 comparison would not)", "live_readonly")
def _():
    rep = live_report()
    man = json.loads(EXPECTED.read_text(encoding="utf-8"))
    from backend.api.schema_check import deployed_signature
    raw_diff = [s for s, f in man["functions"].items()
                if (rep["functions"].get(deployed_signature(s)) or {}).get("body_md5") != f["body_md5"]]
    crlf = [s for s in raw_diff if rep["functions"][deployed_signature(s)]["body_md5"] == man["functions"][s]["body_md5_crlf"]]
    expect(raw_diff and set(crlf) == set(raw_diff), {"raw_diff": raw_diff, "crlf": crlf})
    return {"functions_differing_only_in_line_endings": len(crlf), "examples": crlf[:5]}


@test("tampered copies of the live report are refused (body, definer, anon grant, guard, extra function)", "live_readonly")
def _():
    out = {}
    base = live_report()
    sig = next(s for s in base["functions"] if s.startswith("aura_submit_decision("))
    helper = "aura_can_access_employee(uuid)"
    cases = {
        "rpc_body": lambda r: r["functions"][sig].update(body_md5="0" * 32),
        "helper_body_001_008": lambda r: r["functions"][helper].update(body_md5="0" * 32),
        "rpc_not_definer": lambda r: r["functions"][sig].update(security_definer=False),
        "helper_anon_execute": lambda r: r["functions"][helper].update(anon_execute=True),
        "guard_missing": lambda r: r.update(status_maintenance_guard=False),
        "extra_function": lambda r: r["functions"].update({"aura_extra()": {**r["functions"][helper]}}),
        "policy_removed": lambda r: r.update(policies=[p for p in r["policies"] if p != "alert_decisions.alert_decisions_select"]),
    }
    for k, mutate in cases.items():
        r = copy.deepcopy(base)
        mutate(r)
        res = evaluate(r)
        expect(res["status"] in ("drift", "incompatible"), (k, res))
        out[k] = res["status"]
    return out


if __name__ == "__main__":
    RESULTS.write_text(json.dumps(OUT, indent=1, default=str), encoding="utf-8")
    print(f"\n{OUT['PASS']} pass / {OUT['FAIL']} fail / {OUT['BLOCKED']} blocked -> {RESULTS.relative_to(ROOT)}")
    sys.exit(1 if OUT["FAIL"] else 0)
