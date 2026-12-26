"""
Persists agent findings (migration 005). Deterministic findings and the consensus
go to agent_results (insert-if-absent, immutable); a narrative is stored in
agent_narratives ONLY when an external provider generated it and it passed
grounding, so an offline/template run never blocks a later authorised narrative.
Never touches risk_assessments or alerts.
"""

from __future__ import annotations

from backend.services.agents.contracts import AgentContext, AgentResult


class AgentResultService:
    def __init__(self, repo):
        self.repo = repo

    def invocation_sink(self):
        """Callable for LLMRouter(audit=...): metadata rows only."""
        def sink(row: dict):
            self.repo.log_llm_invocation({k: v for k, v in row.items()
                                          if k not in ("prompt", "response", "text", "content", "payload")})
        return sink

    def _narrative_row(self, stored: dict, res: AgentResult, task: str) -> dict | None:
        prov = res.llm or {}
        if not prov.get("generated_by_llm") or res.narrative is None or prov.get("provider") not in ("groq", "gemini"):
            return None
        return {"agent_result_id": stored["id"], "employee_id": stored["employee_id"], "task": task,
                "provider": prov["provider"], "model": prov.get("model") or "unknown",
                "prompt_version": prov["prompt_version"], "schema_version": prov["schema_version"],
                "sanitizer_version": prov["sanitizer_version"], "policy_scope": prov["policy_scope"],
                "payload_sha256": prov["payload_sha256"],
                "narrative": {k: v for k, v in res.narrative.items() if k != "handles"},
                "grounding": {"passed": True, "version": (prov.get("grounding") or {}).get("version")}}

    def persist(self, ctx: AgentContext, results: dict, consensus: AgentResult, consensus_details: dict) -> dict:
        if not ctx.risk_assessment_id:
            return {"stored": False, "reason": "no stored risk assessment for this employee-day"}
        out = {"created": 0, "existing": 0, "narratives_created": 0, "ids": {}}
        for name, res in sorted(results.items()):
            stored = self.repo.insert_agent_result(res.to_row(ctx))
            out["created" if stored["created"] else "existing"] += 1
            out["ids"][name] = stored["id"]
            nrow = self._narrative_row(stored, res, "agent_narrative")
            if nrow and self.repo.insert_agent_narrative(nrow)["created"]:
                out["narratives_created"] += 1
        stored = self.repo.insert_agent_result(consensus.to_row(ctx, details=consensus_details))
        out["created" if stored["created"] else "existing"] += 1
        out["ids"]["consensus"] = stored["id"]
        nrow = self._narrative_row(stored, consensus, "case_summary")
        if nrow and self.repo.insert_agent_narrative(nrow)["created"]:
            out["narratives_created"] += 1
        out["stored"] = True
        return out
