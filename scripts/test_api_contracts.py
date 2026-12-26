"""Phase 9: OpenAPI contract checks; saves reports/phase9_openapi.json."""

from __future__ import annotations

import json

from api_test_common import ROOT, Recorder, check, make_client

R = Recorder("api_contracts")
C, _, _, _ = make_client()
SPEC = C.get("/openapi.json").json()
(ROOT / "reports" / "phase9_openapi.json").write_text(json.dumps(SPEC, indent=1), encoding="utf-8")   # current spec
(ROOT / "reports" / "phase9b_openapi.json").write_text(json.dumps(SPEC, indent=1), encoding="utf-8")  # same, 9b name
S = SPEC["components"]["schemas"]
OPS = [(p, m, o) for p, ops in SPEC["paths"].items() for m, o in ops.items()]


@R.test("OpenAPI generated and saved; every /api/v1 path versioned")
def _():
    check(SPEC["openapi"].startswith("3.") and all(p.startswith("/api/v1/") for p, _, _ in OPS))
    return {"paths": len(SPEC["paths"]), "operations": len(OPS), "schemas": len(S)}


@R.test("every non-health operation declares the SupabaseBearer security requirement")
def _():
    missing = [f"{m} {p}" for p, m, o in OPS if "/health/" not in p and o.get("security") != [{"SupabaseBearer": []}]]
    check(not missing and S and "SupabaseBearer" in SPEC["components"]["securitySchemes"], missing)


@R.test("input models forbid unknown fields; decision inputs carry no identity fields; access input has no user_id")
def _():
    names = ("StatusChangeV2", "DecisionIn", "ReviewIn", "ResolutionIn", "RationaleIn", "ActionIn", "ActionDecisionIn",
             "CandidateReviewIn", "InvestigationIn", "EvidenceIn", "UserAccessIn")
    for name in names:
        check(S[name].get("additionalProperties") is False, name)
    for name in names[:8]:
        check(not {"analyst_id", "proposed_by", "reviewer_id", "decided_by"} & set(S[name]["properties"]), name)
    check("user_id" not in S["UserAccessIn"]["properties"])


@R.test("output models exclude sensitive fields (directory_snapshot, supporting_event_refs, audit details)")
def _():
    blob = json.dumps(S)
    check("directory_snapshot" not in blob and "supporting_event_refs" not in blob and
          "details" not in S["AuditEntry"]["properties"])


@R.test("assessment schemas carry versions and the decision-support disclaimer; mappings carry limitations")
def _():
    for name in ("RiskDetail", "RiskPage", "AlertDetail", "DashboardSummary", "Trends"):
        check("disclaimer" in S[name]["properties"], name)
    for f in ("scoring_version", "model_version", "feature_extraction_version", "baseline_version"):
        check(f in S["RiskSummary"]["properties"], f)
    for f in ("threshold_value", "threshold_version", "model_version"):
        check(f in S["Detection"]["properties"], f)
    m = S["Mapping"]["properties"]
    for f in ("status", "evidence_strength", "required_unobserved", "limitations", "phase", "post_assessment_context",
              "disclaimer"):
        check(f in m, f)
    check("post_assessment_items" in S["Investigation"]["properties"] and
          "attack_disclaimer" in S["Investigation"]["properties"])
    d = S["RiskDetail"]["properties"]["disclaimer"]["default"]
    check("not probabilities of malicious intent" in d, d)


@R.test("list endpoints share the pagination contract {items, next_cursor, limit}")
def _():
    for name in ("EmployeePage", "AlertPage", "RiskPage", "AuditPage"):
        check({"items", "next_cursor", "limit"} <= set(S[name]["properties"]), name)


@R.test("error responses documented with the problem+json model on protected detail endpoints")
def _():
    check("Problem" in S)
    with_problem = [f"{m} {p}" for p, m, o in OPS if any("Problem" in json.dumps(r) for r in o["responses"].values())]
    check(len(with_problem) >= 10, with_problem)
    return {"operations_with_problem_schema": len(with_problem)}


@R.test("synthetic request examples only (no CERT employee codes in examples)")
def _():
    blob = json.dumps(SPEC)
    import re
    ex = re.findall(r'"employee_code": "([A-Z]{3}\d{4})"', blob)
    check(all(e.startswith("SYN") for e in ex), ex)


@R.test("no scoring-configuration mutation, retraining, rescoring or deletion endpoints exist")
def _():
    bad = [f"{m} {p}" for p, m, o in OPS if m in ("post", "put", "patch", "delete") and
           any(k in p for k in ("scoring", "config", "retrain", "rescore", "risk-assessments", "detections",
                                "audit"))]
    deletes = [p for p, m, _ in OPS if m == "delete"]
    check(not bad and deletes == ["/api/v1/admin/users/{user_id}/access"], (bad, deletes))


@R.test("Phase 9b surface: review/decision/action/candidate/analytics routes exist and are authenticated; no "
        "scoring-activation or publication route exists")
def _():
    want = {("post", "/api/v1/alerts/{alert_id}/decisions"), ("get", "/api/v1/alerts/{alert_id}/decisions"),
            ("get", "/api/v1/alerts/{alert_id}/history"), ("get", "/api/v1/decisions"),
            ("get", "/api/v1/decisions/{decision_id}"), ("post", "/api/v1/decisions/{decision_id}/reviews"),
            ("post", "/api/v1/decisions/{decision_id}/withdraw"), ("post", "/api/v1/decisions/{decision_id}/void-stale"),
            ("post", "/api/v1/alerts/{alert_id}/urgent-review"), ("get", "/api/v1/disagreements"),
            ("get", "/api/v1/disagreements/{disagreement_id}"),
            ("post", "/api/v1/disagreements/{disagreement_id}/resolution"), ("get", "/api/v1/review-queues/{queue}"),
            ("get", "/api/v1/action-templates"), ("post", "/api/v1/alerts/{alert_id}/actions"), ("get", "/api/v1/actions"),
            ("get", "/api/v1/actions/{action_id}"), ("post", "/api/v1/actions/{action_id}/decision"),
            ("get", "/api/v1/alerts/{alert_id}/similar-reviewed"), ("get", "/api/v1/feedback/analytics"),
            ("get", "/api/v1/candidates"), ("get", "/api/v1/candidates/{version}"),
            ("post", "/api/v1/candidates/{version}/reviews"), ("patch", "/api/v1/alerts/{alert_id}/status")}
    have = {(m, p) for p, m, _ in OPS}
    missing = sorted(want - have)
    forbidden = [p for p, m, _ in OPS if any(w in p for w in ("activate", "publish", "scoring-config", "rescore"))]
    no_sec = [p for p, m, o in OPS if (m, p) in want and o.get("security") != [{"SupabaseBearer": []}]]
    check(not missing and not forbidden and not no_sec, (missing, forbidden, no_sec))
    return {"phase9b_operations": len(want), "total_paths": len(SPEC["paths"])}


R.save()
