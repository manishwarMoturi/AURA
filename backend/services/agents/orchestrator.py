"""
LangGraph orchestration of the four agents (FR-21; NFR-03 parallelism).

    START -> load_context -> {behavior, device, communication, file_access}  (parallel fan-out)
          -> validate (fan-in) -> consensus -> case_summary -> persist -> END

* The context is loaded ONCE and shared read-only; agents never repeat ML
  inference, SHAP, database queries or semantic retrieval.
* Each agent node is isolated: an exception becomes that agent's `failed`
  result; the other agents still return their findings (BR-03).
* `results` uses a merge reducer so parallel branches combine safely.
* Parallelism is bounded by `max_concurrency`; LLM calls are additionally bounded
  by the router's semaphore, rate limits, budget and deadline.
* Nothing here reads or writes risk scores, bands or alerts except to COPY the
  stored assessment into the read-only consensus context.
"""

from __future__ import annotations

import operator
import time
from typing import Annotated, Any, TypedDict

from langgraph.graph import END, START, StateGraph

from backend.services.agents.behavior_agent import BehaviorAgent
from backend.services.agents.communication_agent import CommunicationAgent
from backend.services.agents.consensus import build_consensus
from backend.services.agents.contracts import AGENT_NAMES, AgentResult
from backend.services.agents.device_agent import DeviceAgent
from backend.services.agents.file_access_agent import FileAccessAgent
from backend.services.agents.narrative import agent_request, case_request, narrate
from backend.services.llm.configuration import enforce_no_tracing

ORCHESTRATOR_VERSION = "agent_graph_v1.0"


def _merge(a: dict, b: dict) -> dict:
    out = dict(a or {})
    for k, v in (b or {}).items():
        if k in out:
            raise ValueError(f"state key {k!r} written by two branches")
        out[k] = v
    return out


def _merge_timings(a: dict, b: dict) -> dict:
    return {**(a or {}), **(b or {})}


class AgentState(TypedDict, total=False):
    request: dict
    ctx: Any
    results: Annotated[dict, _merge]
    timings: Annotated[dict, _merge_timings]
    errors: Annotated[list, operator.add]
    validation: dict
    consensus: Any
    consensus_details: dict
    case_summary: dict
    persisted: dict


def default_agents() -> dict:
    return {a.name: a for a in (BehaviorAgent(), DeviceAgent(), CommunicationAgent(), FileAccessAgent())}


class AgentOrchestrator:
    def __init__(self, loader=None, router=None, agents: dict | None = None, persistence=None,
                 narratives: bool = True, case_summary: bool = True, max_concurrency: int = 4):
        enforce_no_tracing()
        self.loader = loader
        self.router = router
        self.agents = agents or default_agents()
        if set(self.agents) != set(AGENT_NAMES):
            raise ValueError("exactly the four agents behavior, device, communication, file_access are required")
        self.persistence = persistence
        self.narratives = narratives and router is not None
        self.case_summary_enabled = case_summary and router is not None
        self.max_concurrency = max_concurrency
        self.graph = self._build()

    # -- nodes -----------------------------------------------------------
    def _load_context(self, state: AgentState) -> dict:
        t0 = time.perf_counter()
        if state.get("ctx") is not None:
            return {"timings": {"load_context_ms": 0.0}}
        r = state["request"]
        ctx = self.loader.load(r["employee_id"], r["activity_date"], analysis=r.get("analysis"),
                               assessment=r.get("assessment"))
        return {"ctx": ctx, "timings": {"load_context_ms": (time.perf_counter() - t0) * 1000}}

    def _agent_node(self, name: str):
        agent = self.agents[name]

        def node(state: AgentState) -> dict:
            t0 = time.perf_counter()
            ctx = state["ctx"]
            try:
                res = agent.run(ctx)
                if self.narratives and res.facts:
                    res.narrative, res.llm, _ = narrate(self.router, lambda: agent_request(res, ctx))
                errors = []
            except Exception as exc:  # noqa: BLE001 - isolate: this agent fails, others continue
                res = AgentResult(agent=name, status="failed",
                                  finding=f"{name} agent failed ({type(exc).__name__}); no finding is implied.",
                                  error=f"{type(exc).__name__}: {str(exc)[:200]}",
                                  gaps=[{"code": "agent_failed", "agent": name}],
                                  missing_information=[f"{name} analysis did not complete"])
                errors = [f"{name}: {type(exc).__name__}"]
            res.latency_ms = (time.perf_counter() - t0) * 1000
            return {"results": {name: res}, "timings": {f"{name}_ms": res.latency_ms}, "errors": errors}
        return node

    def _validate(self, state: AgentState) -> dict:
        results = dict(state.get("results") or {})
        report = {}
        for name in AGENT_NAMES:
            r = results.get(name)
            issues = []
            if r is None:
                results[name] = AgentResult(agent=name, status="failed", finding=f"{name} agent returned nothing.",
                                            gaps=[{"code": "agent_failed", "agent": name}])
                report[name] = ["missing_result"]
                continue
            owned = set(self.agents[name].ueba_metrics) | set(self.agents[name].features)
            owned_extra = {f["metric"] for f in r.facts if f.get("kind") in ("evidence_count", "extension_class")}
            foreign = [f["metric"] for f in r.facts if f["metric"] not in owned | owned_extra
                       and f.get("kind") != "shap"]
            if foreign:
                issues.append(f"facts outside agent ownership: {foreign}")
            if any(m not in self.agents[name].ueba_metrics for m in r.notable_metrics):
                issues.append("notable metric outside agent ownership")
            if r.narrative is not None and not (r.llm or {}).get("grounding_passed"):
                issues.append("narrative without passed grounding")
            if issues:
                results[name] = AgentResult(agent=name, status="failed", finding=f"{name} result failed validation.",
                                            error="; ".join(issues), gaps=[{"code": "agent_failed", "agent": name}])
            report[name] = issues or ["ok"]
        # validated results travel in consensus_details (the merge reducer on `results`
        # forbids rewriting a branch's entry, by design)
        return {"validation": report, "consensus_details": {"_validated_results": results}}

    def _consensus(self, state: AgentState) -> dict:
        t0 = time.perf_counter()
        results = state["consensus_details"]["_validated_results"]
        cons, details = build_consensus(state["ctx"], results)
        details["_validated_results"] = results
        return {"consensus": cons, "consensus_details": details,
                "timings": {"consensus_ms": (time.perf_counter() - t0) * 1000}}

    def _case_summary(self, state: AgentState) -> dict:
        if not self.case_summary_enabled:
            return {"case_summary": None}
        t0 = time.perf_counter()
        results = state["consensus_details"]["_validated_results"]
        out, prov, _ = narrate(self.router, lambda: case_request(state["ctx"], results, state["consensus_details"]))
        cons = state["consensus"]
        cons.narrative, cons.llm = out, prov
        return {"case_summary": {"narrative": out, "provenance": prov},
                "timings": {"case_summary_ms": (time.perf_counter() - t0) * 1000}}

    def _persist(self, state: AgentState) -> dict:
        if self.persistence is None:
            return {"persisted": None}
        t0 = time.perf_counter()
        results = state["consensus_details"]["_validated_results"]
        details = {k: v for k, v in state["consensus_details"].items() if k != "_validated_results"}
        out = self.persistence.persist(state["ctx"], results, state["consensus"], details)
        return {"persisted": out, "timings": {"persist_ms": (time.perf_counter() - t0) * 1000}}

    def _build(self):
        g = StateGraph(AgentState)
        g.add_node("load_context", self._load_context)
        for n in AGENT_NAMES:
            g.add_node(n, self._agent_node(n))
        g.add_node("validate", self._validate)
        g.add_node("consensus", self._consensus)
        g.add_node("case_summary", self._case_summary)
        g.add_node("persist", self._persist)
        g.add_edge(START, "load_context")
        for n in AGENT_NAMES:
            g.add_edge("load_context", n)
        g.add_edge(list(AGENT_NAMES), "validate")
        g.add_edge("validate", "consensus")
        g.add_edge("consensus", "case_summary")
        g.add_edge("case_summary", "persist")
        g.add_edge("persist", END)
        return g.compile()

    # -- public ----------------------------------------------------------
    def run(self, employee_id: str | None = None, activity_date: str | None = None, *, ctx=None,
            analysis: dict | None = None, assessment: dict | None = None) -> dict:
        t0 = time.perf_counter()
        state = {"request": {"employee_id": employee_id, "activity_date": activity_date, "analysis": analysis,
                             "assessment": assessment},
                 "ctx": ctx, "results": {}, "timings": {}, "errors": []}
        out = self.graph.invoke(state, config={"max_concurrency": self.max_concurrency})
        results = out["consensus_details"].pop("_validated_results")
        return {
            "orchestrator_version": ORCHESTRATOR_VERSION,
            "employee_id": out["ctx"].employee_id, "activity_date": out["ctx"].activity_date,
            "risk_assessment_id": out["ctx"].risk_assessment_id,
            "agents": results, "consensus": out["consensus"], "consensus_details": out["consensus_details"],
            "case_summary": out.get("case_summary"), "validation": out.get("validation"),
            "persisted": out.get("persisted"), "errors": out.get("errors", []),
            "timings_ms": {**out.get("timings", {}), "total_ms": (time.perf_counter() - t0) * 1000},
            "ctx": out["ctx"],
        }
