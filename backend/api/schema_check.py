"""Migration 009 compatibility check for the Phase 9b API.

`evaluate(report)` takes the output of the service-only RPC `aura_feedback_schema_report()` and decides whether
the workflow endpoints may run. Required facts (all must hold, otherwise status 'incompatible' and the
endpoints answer 503 schema_not_ready):
  * the 12 tables exist with RLS enabled
  * the 11 workflow RPCs exist, are executable by `authenticated` and not by `anon`
  * the direct write paths are closed (effective privileges all false)
  * scoring-configuration publication is frozen
If `reports/migration_009_expected_local.json` exists (written by the local SQL integration test), the live
report is compared with it and any difference is reported as 'drift' (still blocking: the deployed objects are
not the reviewed ones). Compared: the exact function set (missing AND unexpected functions), each function's
SECURITY DEFINER flag, fixed search_path and anon/authenticated/service_role EXECUTE privileges, its body md5,
the RLS table set and the policy set.

Two environment differences are accepted, and only these (see reports/phase9b_schema_readiness_fix.md):
  * Line endings. `aura_feedback_schema_report()` hashes the raw `prosrc`, which keeps the line endings the SQL
    client sent. Pasting a file into the Supabase SQL Editor on Windows stores CRLF; the local harness may store
    LF. The manifest records, per function, the md5 of the reviewed body with all-LF and all-CRLF line endings;
    a live md5 must equal one of them. Any other change to a body (a single character) is still drift.
  * The pgvector stand-in. Locally `extensions.vector` is replaced with `real[]` (documented harness
    transformation, validate_migrations_local.py). Expected signatures are mapped back with exactly that
    substitution; a live function that takes `real[]` would not match and is still drift.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXPECTED = ROOT / "reports" / "migration_009_expected_local.json"
TABLES = ("alert_decisions", "decision_reviews", "decision_disagreements", "decision_resolutions", "decision_events",
          "alert_status_events", "urgent_review_requests", "security_action_templates", "security_actions",
          "security_action_events", "risk_config_candidates", "candidate_reviews")
# the one documented harness type substitution (local stand-in -> deployed type)
HARNESS_TYPE_SUBSTITUTIONS = (("real[]", "extensions.vector"),)
COMPARED_ATTRIBUTES = ("security_definer", "config", "authenticated_execute", "anon_execute", "service_execute")
RPCS = ("aura_submit_decision", "aura_review_decision", "aura_resolve_disagreement", "aura_withdraw_decision",
        "aura_void_stale_decision", "aura_request_urgent_review", "aura_change_alert_status", "aura_propose_action",
        "aura_decide_action", "aura_review_candidate", "match_reviewed_incidents")


def _name(sig: str) -> str:
    return sig.split("(")[0].split(".")[-1]


def evaluate(report, expected_path: Path = EXPECTED, environment: str = "deployed") -> dict:
    """environment: 'deployed' (Supabase; the default) or 'local_harness' (the throwaway local cluster, whose
    functions really take the real[] stand-in). Only 'deployed' applies HARNESS_TYPE_SUBSTITUTIONS."""
    if environment not in ("deployed", "local_harness"):
        raise ValueError(f"unknown schema environment {environment!r}")
    problems = []
    if not isinstance(report, dict):
        return {"status": "unknown", "problems": ["no report"]}
    tables = report.get("tables") or {}
    for t in TABLES:
        if t not in tables:
            problems.append(f"missing table {t}")
        elif tables[t] is not True:
            problems.append(f"rls disabled on {t}")
    funcs = report.get("functions") or {}
    by_name = {}
    for sig, f in funcs.items():
        by_name.setdefault(_name(sig), []).append((sig, f))
    for r in RPCS:
        entries = by_name.get(r, [])
        if not entries:
            problems.append(f"missing rpc {r}")
            continue
        if not any(f.get("authenticated_execute") for _, f in entries):
            problems.append(f"rpc {r} not executable by authenticated")
        if any(f.get("anon_execute") for _, f in entries):
            problems.append(f"rpc {r} executable by anon")
    for k, v in (report.get("effective_privileges") or {"missing": True}).items():
        if v is not False:
            problems.append(f"privilege open: {k}")
    if report.get("config_publication_frozen") is not True:
        problems.append("configuration publication not frozen")
    if report.get("status_maintenance_guard") is not True:          # Revision 4 service-role status guard
        problems.append("service-role status maintenance guard missing (migration 009 revision < 4)")
    drift = []
    if expected_path.exists():
        drift = compare_with_manifest(report, json.loads(expected_path.read_text(encoding="utf-8")),
                                      deployed=environment == "deployed")
    status = "ok" if not problems and not drift else ("drift" if not problems else "incompatible")
    return {"status": status, "problems": problems[:50], "drift": drift[:50],
            "compared_with_local_manifest": expected_path.exists(), "environment": environment}


def deployed_signature(expected_sig: str) -> str:
    """Map a signature recorded by the local harness to its deployed form (documented substitution only)."""
    name, _, args = expected_sig.partition("(")
    parts = [a.strip() for a in args.rstrip(")").split(",")] if args.rstrip(")") else []
    for local, deployed in HARNESS_TYPE_SUBSTITUTIONS:
        parts = [deployed if a == local else a for a in parts]
    return f"{name}({','.join(parts)})"


def accepted_md5s(f: dict) -> set:
    """The reviewed body's md5 as recorded, plus its all-LF and all-CRLF forms when the manifest has them."""
    return {m for m in (f.get("body_md5"), f.get("body_md5_lf"), f.get("body_md5_crlf")) if m}


def compare_with_manifest(report: dict, manifest: dict, deployed: bool = True) -> list:
    drift = []
    live = report.get("functions") or {}
    expected = {(deployed_signature(sig) if deployed else sig): f for sig, f in (manifest.get("functions") or {}).items()}
    for sig, f in sorted(expected.items()):
        lf = live.get(sig)
        if lf is None:
            drift.append(f"missing {sig}")
            continue
        for a in COMPARED_ATTRIBUTES:
            if a in f and lf.get(a) != f.get(a):
                drift.append(f"{a} differs {sig}: expected {f.get(a)!r}, live {lf.get(a)!r}")
        if lf.get("body_md5") not in accepted_md5s(f):
            drift.append(f"body differs {sig}")
    for sig in sorted(set(live) - set(expected)):
        drift.append(f"unexpected function {sig}")
    if "tables" in manifest and (report.get("tables") or {}) != manifest["tables"]:
        drift.append("table/RLS set differs")
    if "policies" in manifest:
        lp, ep = set(report.get("policies") or []), set(manifest["policies"])
        drift += [f"unexpected policy {p}" for p in sorted(lp - ep)] + [f"missing policy {p}" for p in sorted(ep - lp)]
    for k in ("n_templates", "status_maintenance_guard", "config_publication_frozen"):
        if k in manifest and report.get(k) != manifest[k]:
            drift.append(f"{k} differs: expected {manifest[k]!r}, live {report.get(k)!r}")
    return drift
