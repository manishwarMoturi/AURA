"""
Shared deterministic agent logic. Each agent owns a disjoint set of UEBA metric
groups, features and SHAP features (no event or metric is owned by two agents),
reads the frozen AgentContext, and never recomputes ML inference, SHAP,
baselines, database queries or semantic retrieval.
"""

from __future__ import annotations

import time

import numpy as np

from backend.core.config import IMPERFECT_HTTP_FEATURES
from backend.services.agents.contracts import AgentContext, AgentResult, thaw
from backend.services.llm.sanitizer import METRIC_LABELS
from backend.services.risk_scoring.adapters import ueba_contribution, ueba_row_features
from backend.services.risk_scoring.configuration import GROUP_DOMAIN, UEBA_GROUP_NAMES, UEBA_GROUPS, ScoringConfig
from backend.services.risk_scoring.engine import config_path

_CFG_CACHE: dict = {}


def frozen_ueba_config(scoring_version: str = "risk_v1.0") -> dict:
    """UEBA group weights / k / ordinary cap of the FROZEN risk_v1.0 configuration
    (read only; reused for a descriptive strength, never to score)."""
    if scoring_version not in _CFG_CACHE:
        cfg = ScoringConfig.load(config_path())
        if cfg.scoring_version != scoring_version:
            raise ValueError(f"descriptive strength is defined for {scoring_version}, found {cfg.scoring_version}")
        _CFG_CACHE[scoring_version] = cfg.ueba
    return _CFG_CACHE[scoring_version]


def method_code(method: str | None) -> str:
    m = (method or "").lower()
    for code in ("novel_vs_constant_history", "constant_history", "robust_z", "standard_z"):
        if code in m:
            return code
    return "none"


def fmt(x) -> str:
    x = float(x)
    return str(int(x)) if x.is_integer() else f"{x:.2f}".rstrip("0").rstrip(".")


class BaseAgent:
    name = ""
    title = ""
    primary_stream = ""
    secondary_streams: tuple = ()
    features: tuple = ()          # current-day model features owned by this agent
    ueba_metrics: tuple = ()      # UEBA metrics owned by this agent
    shap_features: tuple = ()
    caveat = ""

    @property
    def groups(self) -> tuple:
        return tuple(dict.fromkeys(UEBA_GROUPS[m] for m in self.ueba_metrics))

    @property
    def domains(self) -> tuple:
        return tuple(sorted({GROUP_DOMAIN[g] for g in self.groups} | {self.primary_stream}))

    # -- hooks -----------------------------------------------------------
    def extra_facts(self, ctx: AgentContext) -> list[dict]:
        return []

    def extra_gaps(self, ctx: AgentContext, facts: list[dict]) -> list[dict]:
        return []

    def extra_warnings(self, ctx: AgentContext) -> list[str]:
        return []

    # -- main ------------------------------------------------------------
    def run(self, ctx: AgentContext) -> AgentResult:
        t0 = time.perf_counter()
        try:
            res = self._run(ctx)
        except Exception as exc:  # noqa: BLE001 - BR-03: a failed agent is reported, never a negative finding
            res = AgentResult(agent=self.name, status="failed", domains=self.domains,
                              finding=f"{self.title}: analysis failed ({type(exc).__name__}); no finding is implied.",
                              error=f"{type(exc).__name__}: {str(exc)[:200]}",
                              gaps=[{"code": "agent_failed", "agent": self.name}],
                              missing_information=[f"{self.title} analysis did not complete"])
        res.latency_ms = (time.perf_counter() - t0) * 1000
        return res

    def _metrics(self, ctx) -> list:
        dev = ctx.analysis.get("behavioral_deviations") or {}
        return [m for m in dev.get("metrics", ()) if m["metric"] in self.ueba_metrics]

    def _run(self, ctx: AgentContext) -> AgentResult:
        streams = (ctx.analysis.get("data_completeness") or {}).get("streams") or {}
        if not streams.get(self.primary_stream, False):
            return AgentResult(
                agent=self.name, status="not_available", domains=self.domains,
                finding=(f"{self.title}: the {self.primary_stream} activity stream was not observed for this day, so "
                         "no finding is made (missing data is not zero activity)."),
                gaps=[{"code": "stream_missing", "stream": self.primary_stream}],
                missing_information=[f"{self.primary_stream} stream not observed"],
                data_quality_warnings=list(ctx.cutoff_warnings))

        metrics = self._metrics(ctx)
        feats = ctx.analysis.get("current_features") or {}
        facts, gaps, missing = [], [], []
        covered = set()
        for m in metrics:
            st = m.get("status")
            if st == "ok":
                h = m.get("historical") or {}
                facts.append({"key": f"{self.name}.ueba.{m['metric']}", "kind": "deviation", "metric": m["metric"],
                              "value": float(m["current_value"]), "unit": "count",
                              "personal_median": h.get("median"), "window_days": h.get("window_days"),
                              "history_days": h.get("n_observations"),
                              "z": m.get("z_score"), "direction": m.get("direction") or "none",
                              "method": method_code(m.get("method")), "notable": bool(m.get("notable"))})
                covered.add(m["metric"])
            elif st == "insufficient_history":
                gaps.append({"code": "no_personal_baseline", "metric": m["metric"]})
                missing.append(f"no personal baseline yet for {METRIC_LABELS[m['metric']]}")
            elif st == "stream_missing":
                gaps.append({"code": "stream_missing", "metric": m["metric"]})
        for f in self.features:
            if f not in covered and feats.get(f) is not None:
                facts.append({"key": f"{self.name}.feature.{f}", "kind": "feature", "metric": f,
                              "value": float(feats[f]), "unit": "count", "direction": "not_compared"})
        for s in self.secondary_streams:
            if not streams.get(s, False):
                gaps.append({"code": "stream_missing", "stream": s})
                missing.append(f"{s} stream not observed")
        facts += self.extra_facts(ctx)
        sup = ctx.analysis.get("supervised") or {}
        if sup.get("status") == "scored":
            for f in (sup.get("shap") or {}).get("top_contributing_features", ()):
                if f["feature"] in self.shap_features:
                    facts.append({"key": f"{self.name}.shap.{f['feature']}", "kind": "shap", "metric": f["feature"],
                                  "value": float(f["value"]), "unit": "shap", "shap": float(f["shap_value"]),
                                  "direction": "not_compared"})
        gaps += self.extra_gaps(ctx, facts)

        n_ok = sum(1 for m in metrics if m.get("status") == "ok")
        notable = [x for x in facts if x.get("kind") == "deviation" and x.get("notable")
                   and x.get("direction") == "increase"]
        refs = self._event_refs(ctx)
        hist = self._history(ctx)
        warnings = list(ctx.cutoff_warnings) + self.extra_warnings(ctx)

        if metrics and n_ok == 0:
            finding = (f"{self.title}: not enough personal history to compare today's activity with a baseline "
                       f"(cold start); {self._today(facts)}. No deviation is claimed.")
            return AgentResult(agent=self.name, status="insufficient_history", domains=self.domains, facts=facts,
                               gaps=gaps, evidence_refs=refs, historical_context=hist, finding=finding,
                               data_quality_warnings=warnings, missing_information=missing)

        strength = self._strength(ctx)
        if notable:
            parts = [f"{x['metric'].replace('_', ' ')} {fmt(x['value'])} vs personal median "
                     f"{fmt(x['personal_median'])} ({fmt(x['history_days'])} prior days)" for x in notable]
            finding = (f"{self.title}: notable increase vs own history in {len(notable)} measure(s): "
                       + "; ".join(parts) + f". {self.caveat}").strip()
        else:
            finding = (f"{self.title}: no notable deviation from own history across {n_ok} compared measure(s); "
                       f"{self._today(facts)}.")
        return AgentResult(agent=self.name, status="ok", signal_strength=strength, domains=self.domains,
                           facts=facts, gaps=gaps, notable_metrics=[x["metric"] for x in notable],
                           evidence_refs=refs, historical_context=hist, finding=finding,
                           data_quality_warnings=warnings, missing_information=missing)

    # -- helpers ---------------------------------------------------------
    def _today(self, facts) -> str:
        shown = [x for x in facts if x["kind"] in ("deviation", "feature")][:3]
        return ("today: " + ", ".join(f"{x['metric'].replace('_', ' ')} {fmt(x['value'])}" for x in shown)) \
            if shown else "no measures recorded"

    def _strength(self, ctx) -> float:
        """Descriptive strength from the frozen risk_v1.0 UEBA transform restricted to
        this agent's own metric groups (correlated metrics counted once; ordinary-only
        cap). Not a probability and not a score input."""
        ueba = thaw(ctx.analysis.get("behavioral_deviations"))
        f = ueba_row_features(ueba)             # raises on compact stored UEBA => agent 'failed', never 0
        dev = np.array(f["dev"], dtype=float)
        mask = np.array([g in self.groups for g in UEBA_GROUP_NAMES])
        dev = np.where(mask, dev, 0.0)
        c, _ = ueba_contribution(dev, frozen_ueba_config(ctx.scoring_version))
        return float(c[0])

    def _event_refs(self, ctx) -> dict:
        ev = ctx.analysis.get("evidence_references") or {}
        out = {}
        for s in (self.primary_stream,) + tuple(self.secondary_streams):
            if s in ev:
                out[s] = thaw(ev[s])
        return out

    def _history(self, ctx) -> dict:
        hc = ctx.analysis.get("historical_context") or {}
        out = {}
        for w, b in hc.items():
            ms = {k: thaw(v) for k, v in (b.get("metrics") or {}).items() if k in self.ueba_metrics}
            out[w] = {"n_observations": b.get("n_observations"), "status": b.get("status"), "metrics": ms}
        return out


def imperfect_gaps(facts) -> list[dict]:
    present = {x["metric"] for x in facts}
    return [{"code": "imperfect_feature_mapping", "metric": m} for m in IMPERFECT_HTTP_FEATURES if m in present]
