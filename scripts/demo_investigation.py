"""Phase 8 demonstration: on-demand investigations on real CERT r4.2 employee-days (offline).

* six selected cases x both modes: timeline, sequence patterns, ATT&CK mappings, NIST recommendations,
  and the investigation summary through the Phase 7a router with external calls DISABLED (template);
* cold / warm latency and peak RSS;
* bulk detection-time run over all 671 subset employee-days for pattern / mapping / recommendation
  frequencies. Offline ground truth is joined only AFTER every result is computed, for description.

Writes reports/timeline_demonstrations.json, attack_mapping_catalog.json, nist_recommendation_catalog.json.
Reads nothing from Supabase and writes nothing to it."""

from __future__ import annotations

import collections
import json
import sys
import time
from dataclasses import asdict
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")

import psutil  # noqa: E402

from backend.services.frameworks.attack_knowledge_base import ATTACK_SHA256, load_attack_kb  # noqa: E402
from backend.services.frameworks.attack_mapper import MAPPING_TABLE_VERSION, RULES as MAP_RULES, AttackMapper  # noqa: E402
from backend.services.frameworks.narrative import build_request  # noqa: E402
from backend.services.frameworks.nist_knowledge_base import load_nist_kb  # noqa: E402
from backend.services.frameworks.nist_recommender import RULES as REC_RULES, NistRecommender  # noqa: E402
from backend.services.llm.configuration import load_llm_settings  # noqa: E402
from backend.services.llm.rate_limiter import DailyBudget  # noqa: E402
from backend.services.llm.router import LLMRouter  # noqa: E402
from backend.services.timeline.event_store import EventStore  # noqa: E402
from backend.services.timeline.timeline_builder import TimelineBuilder  # noqa: E402

REPORTS = ROOT / "reports"
PROC = psutil.Process()
REVIEW_ALERT_DAYS = {("BDV0168", "2010-08-03"), ("BTL0226", "2010-10-08"), ("CCL0068", "2010-11-29")}
CASES = [
    ("normal_day", "JCR0921", "2010-08-12", "complete assessment, low band, XGBoost normal, no agent finding"),
    ("cold_start", "RJB0088", "2010-08-02", "incomplete assessment: all agents insufficient_history"),
    ("bdv0168_incident_day", "BDV0168", "2010-07-30", "XGBoost normal; agents: device, file, logon"),
    ("btl0226_xgboost_missed", "BTL0226", "2010-10-08", "risk band critical, XGBoost normal; agents: file"),
    ("ccl0068_critical_false_positive", "CCL0068", "2010-11-29", "risk band critical, XGBoost normal; agents: email"),
    ("xgboost_flag_without_agent_finding", "BDV0168", "2010-08-10",
     "earliest XGBoost-flagged day whose agents report no personal-baseline finding"),
]


def rss_mb() -> float:
    return round(PROC.memory_info().rss / 2**20, 1)


def summarise(tl, ms, recs, narrative=None) -> dict:
    kinds = collections.Counter(i.kind for i in tl.items)
    return {
        "mode": tl.mode, "window": [tl.window_start.isoformat(), tl.window_end.isoformat()],
        "cutoff": tl.cutoff.isoformat(), "timeline_key": tl.timeline_key, "latency_ms": tl.latency_ms,
        "stats": tl.stats, "item_kinds": dict(kinds), "warnings": list(tl.warnings),
        "items_preview": [{"id": i.item_id, "kind": i.kind, "start": i.start.isoformat() if i.start else None,
                           "end": i.end.isoformat() if i.end else None, "relation": i.relation, "phase": i.phase,
                           "after_hours": i.after_hours, "summary": i.summary, "n_refs": i.n_refs_total,
                           "refs_sample": list(i.refs[:3]), "warnings": list(i.warnings)}
                          for i in tl.items if i.kind != "web_block"][:12],
        "patterns": [{"pattern_id": p.pattern_id, "start": p.start.isoformat(), "end": p.end.isoformat(),
                      "relation": p.relation, "phase": p.phase, "post_assessment_context": p.post_assessment_context,
                      "matched": list(p.matched_conditions), "missing": list(p.missing_conditions),
                      "refs_sample": list(p.refs[:4])} for p in tl.patterns],
        "attack_mappings": [{"technique_id": m.technique_id, "technique_name": m.technique_name, "status": m.status,
                             "evidence_strength": m.evidence_strength, "rule": m.rule_id,
                             "supporting_patterns": list(m.supporting_patterns),
                             "observed": list(m.observed_behavior), "required_unobserved": list(m.required_unobserved),
                             "phase": m.phase, "post_assessment_context": m.post_assessment_context} for m in ms],
        "recommendations": sorted({(r.recommendation_id, r.control_id) for r in recs}),
        "narrative": narrative,
    }


def main():
    store = EventStore()
    builder = TimelineBuilder(store)
    mapper = AttackMapper()
    recommender = NistRecommender(load_nist_kb())
    settings = load_llm_settings(external_allowed=False)          # template only, enforced here
    router = LLMRouter(settings, {}, budget=DailyBudget(settings.daily_request_budget, None))
    summary = json.loads((ROOT / "data/processed/agent_results/per_day_summary.json").read_text(encoding="utf-8"))
    by_day = {(e["employee"], e["date"]): e for e in summary}
    t_start = time.perf_counter()
    rss0 = rss_mb()

    # --------------------------------------------------------------- cases
    cases, lat = [], {"cold_ms": [], "warm_ms": []}
    for name, emp, day, why in CASES:
        stored = by_day[(emp, day)]
        alert_open = stored["xgb"] == "suspicious" or (emp, day) in REVIEW_ALERT_DAYS
        entry = {"case": name, "employee": emp, "date": day, "selection_reason": why,
                 "stored_phase6_7a": {k: stored[k] for k in ("risk_band", "assessment_status", "xgb", "domains",
                                                            "disagreements")},
                 "alert_open": alert_open, "views": {}}
        for mode in ("detection_time", "retrospective"):
            t0 = time.perf_counter()
            tl = builder.build(emp, date.fromisoformat(day), mode)
            cold = (time.perf_counter() - t0) * 1000
            t0 = time.perf_counter()
            tl = builder.build(emp, date.fromisoformat(day), mode)
            warm = (time.perf_counter() - t0) * 1000
            lat["cold_ms"].append(cold)
            lat["warm_ms"].append(warm)
            ms = mapper.map(tl)
            recs = recommender.recommend(tl, ms, alert_open=alert_open)
            res = router.run(build_request(tl, ms, recs))
            entry["views"][mode] = summarise(tl, ms, recs, {
                "status": res.status, "provider": res.provider, "attempts": res.attempts,
                "grounding_passed": res.grounding.get("passed"), "summary": res.output.summary,
                "key_points": [k.text for k in res.output.key_points], "data_gaps": res.output.data_gaps})
            entry["views"][mode]["latency"] = {"cold_ms": round(cold, 1), "warm_ms": round(warm, 1)}
            check_narr = res.status == "policy_blocked" and res.attempts == 0
            assert check_narr, res.status
        cases.append(entry)
        print(f"{name:38s} det: {len(entry['views']['detection_time']['patterns'])} patterns, "
              f"{[(m['technique_id'], m['status']) for m in entry['views']['detection_time']['attack_mappings'] if m['status'] != 'no_mapping']}"
              f" | retro: {len(entry['views']['retrospective']['patterns'])} patterns  rss={rss_mb()} MB")
    rss_cases = rss_mb()

    # --------------------------------------------------------------- bulk (detection-time, all 671 days)
    pat_days, map_counts, rec_days = collections.Counter(), collections.Counter(), collections.Counter()
    bulk_rows, t_bulk = [], time.perf_counter()
    for e in summary:
        tl = builder.build(e["employee"], date.fromisoformat(e["date"]), "detection_time")
        ms = mapper.map(tl)
        alert_open = e["xgb"] == "suspicious" or (e["employee"], e["date"]) in REVIEW_ALERT_DAYS
        recs = recommender.recommend(tl, ms, alert_open=alert_open)
        pids = sorted({p.pattern_id for p in tl.patterns})
        for p in pids:
            pat_days[p] += 1
        for m in ms:
            map_counts[(m.technique_id, m.status)] += 1
        for r in sorted({r.recommendation_id for r in recs}):
            rec_days[r] += 1
        bulk_rows.append({"employee": e["employee"], "date": e["date"], "patterns": pids,
                          "candidates": sorted(m.technique_id for m in ms if m.status == "candidate_mapping"),
                          "context": sorted(m.technique_id for m in ms if m.status == "context_only"),
                          "risk_band": e["risk_band"], "xgb": e["xgb"], "latency_ms": tl.latency_ms})
    bulk_sec = time.perf_counter() - t_bulk
    peak = rss_mb()

    # ------------------------------------- AFTER all results: offline ground truth for description only
    import pandas as pd
    gt = pd.read_parquet(ROOT / "data/processed/risk_eval/ground_truth_eval_only.parquet")
    gt_days = {(u, str(d)[:10]) for u, d, lab in zip(gt["user"], gt["date"], gt["label"]) if int(lab) == 1}
    desc = collections.Counter()
    for r in bulk_rows:
        is_gt = (r["employee"], r["date"]) in gt_days
        desc[("insider_day" if is_gt else "other_day", "T1052.001_candidate" if "T1052.001" in r["candidates"]
              else "no_candidate")] += 1
    for c in cases:
        c["post_run_ground_truth_description"] = (
            "labelled insider day" if (c["employee"], c["date"]) in gt_days else "not a labelled insider day")

    lats = sorted(r["latency_ms"] for r in bulk_rows)
    perf = {
        "case_builds": len(lat["cold_ms"]),
        "cold_ms": {"median": round(sorted(lat["cold_ms"])[len(lat["cold_ms"]) // 2], 1),
                    "max": round(max(lat["cold_ms"]), 1)},
        "warm_ms": {"median": round(sorted(lat["warm_ms"])[len(lat["warm_ms"]) // 2], 1),
                    "max": round(max(lat["warm_ms"]), 1)},
        "bulk_detection_time": {"days": len(bulk_rows), "seconds": round(bulk_sec, 1),
                                "median_ms": round(lats[len(lats) // 2], 1),
                                "p95_ms": round(lats[int(len(lats) * 0.95)], 1), "max_ms": round(lats[-1], 1)},
        "rss_mb": {"start": rss0, "after_cases": rss_cases, "peak_observed": peak},
        "total_seconds": round(time.perf_counter() - t_start, 1),
        "network_calls": 0, "external_llm_allowed": settings.external_allowed,
    }
    demo = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "note": ("Offline demonstration on the 16-employee CERT r4.2 subset (shared provenance with the training "
                 "data). Ground truth joined only after all results were computed, for description; these "
                 "figures are not detection-performance claims. Candidate ATT&CK references and NIST "
                 "recommendations are decision support, not findings about a person."),
        "versions": {"attack_version": "20.1", "attack_sha256": ATTACK_SHA256},
        "cases": cases,
        "bulk": {"pattern_days": dict(pat_days), "mapping_counts": {f"{k[0]}|{k[1]}": v for k, v in
                                                                    sorted(map_counts.items())},
                 "recommendation_days": dict(rec_days),
                 "post_run_description": {f"{a}|{b}": v for (a, b), v in sorted(desc.items())}},
        "performance": perf,
    }
    (REPORTS / "timeline_demonstrations.json").write_text(json.dumps(demo, indent=1, default=str), encoding="utf-8")

    # ------------------------------------------------------------------ catalogs
    kb = load_attack_kb()
    cat = {"attack_version": "20.1", "attack_sha256": ATTACK_SHA256, "mapping_table_version": MAPPING_TABLE_VERSION,
           "rules": []}
    for rid, rule in MAP_RULES.items():
        t = kb.require_usable(rule["technique_id"], rule["technique_name"])
        cat["rules"].append({"rule_id": rid, **{k: v for k, v in rule.items() if k not in ("technique_id",
                                                                                            "technique_name")},
                             "technique_id": t.technique_id, "technique_name": t.name, "tactics": list(t.tactics),
                             "is_subtechnique": t.is_subtechnique, "reference_url": t.url,
                             "official_description_first_paragraph": t.description,
                             "subset_detection_time_counts": {s: map_counts.get((t.technique_id, s), 0)
                                                              for s in ("candidate_mapping", "context_only",
                                                                        "no_mapping")}})
    (REPORTS / "attack_mapping_catalog.json").write_text(json.dumps(cat, indent=1, default=str), encoding="utf-8")
    nkb = recommender.kb
    ncat = {"kb_version": nkb.version, "sources": nkb.meta.get("sources"), "rules": [], "entries": nkb.entries}
    for rid, r in REC_RULES.items():
        ncat["rules"].append({"recommendation_id": rid, **r, "subset_days_triggered": rec_days.get(rid, 0)})
    (REPORTS / "nist_recommendation_catalog.json").write_text(json.dumps(ncat, indent=1, default=str),
                                                              encoding="utf-8")
    print(json.dumps({"performance": perf, "pattern_days": dict(pat_days), "recommendation_days": dict(rec_days),
                      "mapping_counts": demo["bulk"]["mapping_counts"],
                      "post_run": demo["bulk"]["post_run_description"]}, indent=1))


if __name__ == "__main__":
    main()
