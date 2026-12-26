"""
Builds sanitized LLM requests from VALIDATED deterministic agent results and runs
them through the LLMRouter. Individual narratives and the case summary pass the
same sanitizer; the case summary is built from deterministic facts, never from
another provider's text. Without external authorization the router returns the
deterministic template, so narratives are always available offline.
"""

from __future__ import annotations

from backend.services.agents.contracts import AgentContext, AgentResult
from backend.services.llm.contracts import LLMRequest, LLMTask
from backend.services.llm.prompts import (AGENT_NARRATIVE_PROMPT_VERSION, AGENT_NARRATIVE_SYSTEM,
                                          CASE_SUMMARY_PROMPT_VERSION, CASE_SUMMARY_SYSTEM)
from backend.services.llm.sanitizer import SanitizerBlocked, sanitize_agent_evidence, sanitize_case_evidence

MAX_FACTS_PER_AGENT = 8


def _rank(facts):
    order = {"deviation": 0, "feature": 1, "evidence_count": 2, "extension_class": 3, "shap": 4}
    return sorted(facts, key=lambda f: (not f.get("notable", False), order.get(f.get("kind"), 9)))


def agent_request(res: AgentResult, ctx: AgentContext, max_input_tokens: int = 2000,
                  max_output_tokens: int = 500) -> LLMRequest:
    sp = sanitize_agent_evidence(res.agent, res.status, ctx.day_type, _rank(res.facts)[:MAX_FACTS_PER_AGENT],
                                 res.gaps, max_input_tokens)
    return LLMRequest(task=LLMTask.AGENT_NARRATIVE, prompt_version=AGENT_NARRATIVE_PROMPT_VERSION,
                      system=AGENT_NARRATIVE_SYSTEM, sanitized=sp, max_output_tokens=max_output_tokens,
                      agent_result_ref=None)   # findings are persisted after narration


def case_request(ctx: AgentContext, results: dict, details: dict, max_input_tokens: int = 3000,
                 max_output_tokens: int = 700) -> LLMRequest:
    agents = [{"agent": n, "status": r.status, "facts": _rank(r.facts)[:5], "gaps": r.gaps}
              for n, r in sorted(results.items())]
    cons = {"domains_with_findings": details.get("domains_with_findings", []),
            "shared_domains": details.get("shared_domains", []),
            "disagreements": details.get("disagreements", []),
            "failed_agents": details.get("failed_agents", []),
            "missing_agents": [n for n, s in (details.get("missing") or {}).items() if s == "not_available"],
            "completeness": details.get("assessment_completeness", "complete")}
    sp = sanitize_case_evidence(ctx.day_type, agents, cons, max_input_tokens)
    return LLMRequest(task=LLMTask.CASE_SUMMARY, prompt_version=CASE_SUMMARY_PROMPT_VERSION,
                      system=CASE_SUMMARY_SYSTEM, sanitized=sp, max_output_tokens=max_output_tokens,
                      agent_result_ref=None)


def narrate(router, build) -> tuple[dict | None, dict, LLMRequest | None]:
    """Returns (validated narrative or None, provenance, request)."""
    try:
        req = build()
    except SanitizerBlocked as exc:
        return None, {"status": "sanitizer_blocked", "reason": exc.reason, "provider": None, "attempts": 0,
                      "generated_by_llm": False}, None
    res = router.run(req)
    prov = res.provenance()
    prov.update({"prompt_version": req.prompt_version, "schema_version": req.schema_version,
                 "sanitizer_version": req.sanitized.sanitizer_version, "policy_scope": req.sanitized.policy_scope,
                 "payload_sha256": req.sanitized.payload_sha256, "grounding_passed": res.grounding.get("passed")})
    out = res.output.model_dump(mode="json") if res.grounding.get("passed") else None
    if out is not None:
        out = {**out, "handles": dict(req.sanitized.handles)}     # handle -> local evidence key (local only)
    return out, {**prov, "grounding": res.grounding}, req
