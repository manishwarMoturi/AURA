"""Phase 9b: unit tests for the offline learning policy + checks on the recorded experiment artefacts.

Categories: synthetic_unit (pure Python) and offline_experiment (reads the outputs of
scripts/run_feedback_experiments.py; run that first). No database, no network.
"""

from __future__ import annotations

import ast
import json
import sys
from datetime import date, datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from api_test_common import Recorder, check  # noqa: E402

import pandas as pd  # noqa: E402

from backend.services.feedback import eligibility as E  # noqa: E402
from backend.services.feedback import learning as L  # noqa: E402
from backend.services.risk_scoring.configuration import ScoringConfig  # noqa: E402

R = Recorder("phase9b_feedback_learning", results=ROOT / "reports" / "phase9b_test_results.json")
CFG = ROOT / "models" / "risk_scoring" / "scoring_config_v1.json"
OUT = ROOT / "reports" / "candidate_evaluation_results.json"
CSV = ROOT / "reports" / "feedback_noise_experiment.csv"
T = datetime(2011, 1, 1, tzinfo=timezone.utc)


def lab(i, status="eligible", label=1):
    return E.DayLabel(f"u{i}", date(2010, 6, 1 + i % 28), status, label, None, None, None, (), (), 1, 1, None, None)


@R.test("insufficient feedback: no samples / too few per class -> insufficient_feedback, never a candidate")
def _():
    s0 = L.sufficiency(L.build_samples([], {}, {}))
    labels = [lab(i, label=1) for i in range(40)] + [lab(100 + i, label=0) for i in range(5)]
    inc = {(x.employee_id, x.activity_date): 1.0 for x in labels}
    s1 = L.sufficiency(L.build_samples(labels, inc, {k: "r1" for k in inc}))
    check(s0["status"] == s1["status"] == "insufficient_feedback" and "5 negative samples < 10" in s1["reasons"], s1)
    return {"empty": s0["reasons"], "few_negatives": s1["reasons"]}


@R.test("only eligible binary labels become samples (NMI, conflict, outstanding, partial, unreviewed excluded)")
def _():
    labels = [lab(1), lab(2, label=0), lab(3, "needs_more_information", None), lab(4, "conflict", None),
              lab(5, "outstanding_review", None), lab(6, "partially_reviewed", None), lab(7, "no_alert", None)]
    inc = {(x.employee_id, x.activity_date): 1.0 for x in labels}
    s = L.build_samples(labels, inc, {})
    check(sorted(x.key[0] for x in s) == ["u1", "u2"], s)


@R.test("reviewer cap: no reviewer exceeds 35 % of total sample weight; weights stay positive")
def _():
    labels = [lab(i, label=i % 2) for i in range(60)]
    inc = {(x.employee_id, x.activity_date): (1.0 if i % 3 else 0.03) for i, x in enumerate(labels)}
    rv = {(x.employee_id, x.activity_date): ("dominant" if i < 40 else f"r{i % 4}") for i, x in enumerate(labels)}
    s = L.build_samples(labels, inc, rv)
    tot = sum(x.weight for x in s)
    share = sum(x.weight for x in s if x.reviewer == "dominant") / tot
    check(share <= 0.35 + 1e-6 and all(x.weight > 0 for x in s), share)
    return {"dominant_share_after_cap": round(share, 4)}


@R.test("HT estimate and guard: equal alert sets -> zero gain; one heavy audit sample cannot pass the guard")
def _():
    s = [L.Sample(("a", i), 1, 1.0, "r") for i in range(20)] + [L.Sample(("b", 0), 1, 0.03, "r", 1 / 0.03)] + \
        [L.Sample(("c", i), 0, 1.0, "r") for i in range(40)]
    base = {("a", i) for i in range(20)}
    same = L.compare_to_baseline(base, base, s)
    heavy = L.compare_to_baseline(base - {("a", 0)} | {("b", 0)}, base, s, seed=1)
    check(same["gain"] == 0 and not L.guard_passes(same), same)
    check(heavy["gain"] > 30 and not L.guard_passes(heavy), heavy)
    return {"heavy_single_audit": heavy}


@R.test("candidates: only search-space parameters may change; the frozen parent is never mutated")
def _():
    parent = ScoringConfig.load(CFG)
    before = parent.content_sha256()
    c = L.derive_candidate(parent, {"ueba.k": 3.0, "sources.ueba.weight": 1.0,
                                    "normalization.tail_start.xgboost": 0.95}, "cand_unit_01", {})
    try:
        L.derive_candidate(parent, {"bands.high": 90.0}, "cand_unit_02", {})
        bad = "accepted"
    except ValueError:
        bad = "rejected"
    check(parent.content_sha256() == before and parent.scoring_version == "risk_v1.0" and bad == "rejected", bad)
    check(c.scoring_version == "cand_unit_01" and c.ueba["k"] == 3.0 and c.bands == parent.bands
          and L.candidate_sha256(c) != L.candidate_sha256(parent), c.to_json()["ueba"])
    return {"parent_sha256": before, "candidate_hash": L.candidate_sha256(c)}


@R.test("isolation: learning code and the experiment script import no database client or network library")
def _():
    bad = {"supabase", "postgrest", "httpx", "requests", "psycopg", "psycopg2", "urllib3",
           "backend.database.client", "backend.api"}
    found = {}
    for p in (ROOT / "backend/services/feedback/learning.py", ROOT / "scripts/run_feedback_experiments.py"):
        mods = set()
        for node in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                mods |= {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods.add(node.module)
        found[p.name] = sorted(m for m in mods if any(m == b or m.startswith(b + ".") for b in bad))
    # learning.candidate_sha256 imports repositories.risk_config_row (a pure function) lazily; that is allowed
    check(all(not v for v in found.values()), found)
    return found


@R.test("experiment: frozen risk_v1.0 reproduced exactly (Phase 6 tp/fp) and unchanged after the run",
        "offline_experiment")
def _():
    r = json.loads(OUT.read_text(encoding="utf-8"))
    check(r["baseline_reproduction"]["matches_phase6"] and r["frozen_baseline"]["unchanged_after_run"]
          and r["frozen_baseline"]["config_content_sha256"].startswith("47cb176e"), r["baseline_reproduction"])
    return r["baseline_reproduction"]


@R.test("experiment: selection used tuning feedback only; held-out user-disjoint; in-sample unused; workloads equal",
        "offline_experiment")
def _():
    r = json.loads(OUT.read_text(encoding="utf-8"))
    d = pd.read_csv(CSV)
    ok = d[d.decision != "insufficient_feedback"]
    check(r["data"]["user_disjoint"] and not r["data"]["in_sample_partition_used"], r["data"])
    check((ok.heldout_sel_alerts == r["workload"]["heldout_alert_volume"]).all(), ok.heldout_sel_alerts.unique())
    return {"runs": len(d), "heldout_alert_volume": r["workload"]["heldout_alert_volume"]}


@R.test("experiment: 3 noise types x 4 levels x 5 seeds; every simulated candidate is research_only; none activated",
        "offline_experiment")
def _():
    r = json.loads(OUT.read_text(encoding="utf-8"))
    d = pd.read_csv(CSV)
    check(len(d) == 60 and set(d.noise_type) == {"symmetric", "asymmetric", "reviewer_correlated"}
          and sorted(d.noise_level.unique()) == [0.0, 0.05, 0.1, 0.2] and d.seed.nunique() == 5, d.shape)
    check(all(c["feedback_source"] == "simulated_offline" and c["recommendation"] == "research_only"
              for c in r["candidates"]), r["candidates"])
    check(r["operational_feedback"]["result"]["status"] == "insufficient_feedback")
    return {"decisions": d.decision.value_counts().to_dict(), "distinct_argmax_candidates": len(r["candidates"])}


if __name__ == "__main__":
    c = R.save({"note": "unit tests of backend/services/feedback/learning.py + checks of the recorded experiment"})
    sys.exit(1 if c["FAIL"] else 0)
