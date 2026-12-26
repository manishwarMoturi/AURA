"""Tests for the personalised UEBA engine and the integrated analysis output."""

from __future__ import annotations

import json
import math
from collections import Counter, defaultdict
from datetime import date, timedelta

from aura_test_harness import Results, ground_truth, load_local_repo, manifest

from backend.core.config import FEATURE_EXTRACTION_VERSION, SOURCE_DATASET_R42
from backend.services.behavioral_analysis import BehavioralAnalysisService
from backend.services.statistical_memory import StatisticalMemory
from backend.services.ueba_service import UEBA_METRICS, UebaService
from test_behavioral_memory import STREAMS, syn_row

SYN = "synthetic_unit"
CERT = "cert_r4.2_records"
UM = {m.name: m for m in UEBA_METRICS}


def all_finite(obj) -> bool:
    if isinstance(obj, dict):
        return all(all_finite(v) for v in obj.values())
    if isinstance(obj, list):
        return all(all_finite(v) for v in obj)
    if isinstance(obj, float):
        return math.isfinite(obj)
    return True


def main():
    R = Results("ueba")
    mem, ueba = StatisticalMemory(), UebaService()
    ed = date(2010, 6, 30)  # Wednesday
    days = [ed - timedelta(days=i) for i in range(1, 31)]

    def baselines_for(values, metric="usb_connect", weekday_only=False):
        hist = []
        for d, v in zip(days, values):
            r = syn_row(d)
            r[metric] = v
            if metric == "usb_connect":
                r["usb_disconnect"] = v
            hist.append(r)
        return mem.compute_all(hist, ed)

    def cur(**kw):
        r = syn_row(ed)
        r.update(kw)
        return r

    # ---------------- synthetic ----------------
    def t_zero_inflated():
        vals = [0] * 29 + [1]
        b = baselines_for(vals)
        r = ueba.score_metric(UM["usb_connect"], 6, b, ed)
        return (r["status"] == "ok" and r["z_score"] is not None and math.isfinite(r["z_score"])
                and abs(r["z_score"]) <= 10 and r["notable"]), f"method={r['method']} z={r['z_score']}"
    R.run("zero-inflated count history gives a finite, capped score", SYN, t_zero_inflated)

    def t_constant_novel():
        b = baselines_for([0] * 30)
        r = ueba.score_metric(UM["usb_connect"], 4, b, ed)
        return (r["method"] == "novel_vs_constant_history" and r["z_score"] is None and r["notable"]
                and "not evidence of wrongdoing" in r["explanation"] and "often legitimate" in r["explanation"]), r["explanation"]
    R.run("constant (zero-variance) history + new value -> 'novel', no division by zero", SYN, t_constant_novel)

    def t_constant_same():
        b = baselines_for([0] * 30)
        r = ueba.score_metric(UM["usb_connect"], 0, b, ed)
        return r["method"] == "constant_history" and not r["notable"] and r["band"] == "none", r["method"]
    R.run("constant history + same value -> no deviation", SYN, t_constant_same)

    def t_cap():
        b = baselines_for([1, 2, 1, 2, 1, 2] * 5, metric="logon_count")
        r = ueba.score_metric(UM["logon_count"], 500, b, ed)
        return r["z_score"] == 10.0 and r["z_capped"] and r["band"] == "strong", f"z={r['z_score']}"
    R.run("extreme values are capped at |z|=10 (never infinite)", SYN, t_cap)

    def t_weekend_only():
        b = baselines_for([0] * 30)
        r = ueba.score_metric(UM["weekend_logon"], 0, b, ed)
        return r["status"] == "not_applicable", r["status"]
    R.run("weekend-activity metric is not applied on weekdays", SYN, t_weekend_only)

    def t_missing_current():
        b = baselines_for([1] * 30)
        row = cur(data_completeness={**{s: True for s in STREAMS}, "device": False}, usb_connect=None)
        res = ueba.evaluate(row, b)
        m = next(x for x in res["metrics"] if x["metric"] == "usb_connect")
        return m["status"] == "current_stream_missing" and res["summary"]["n_stream_missing"] >= 2, m["status"]
    R.run("missing current stream is reported as missing, not scored as zero", SYN, t_missing_current)

    def t_cold():
        b = mem.compute_all([syn_row(d) for d in days[:3]], ed)
        res = ueba.evaluate(cur(), b)
        stats_leak = any("historical" in m for m in res["metrics"] if m["status"] == "insufficient_history")
        return res["summary"]["n_scored"] == 0 and not stats_leak, res["summary"]
    R.run("cold start: no deviations and no fabricated historical values", SYN, t_cold)

    def t_decrease():
        b = baselines_for([20, 22, 18, 21, 19, 20] * 5, metric="http_visits")
        r = ueba.score_metric(UM["http_visits"], 0, b, ed)
        return r["direction"] == "decrease" and not r["notable"], f"z={r['z_score']} band={r['band']}"
    R.run("decreases are reported but not flagged as notable", SYN, t_decrease)

    def t_scale_floor():
        b = baselines_for([1] * 29 + [2], metric="logon_count")
        r = ueba.score_metric(UM["logon_count"], 2, b, ed)
        return abs(r["z_score"]) <= 2.0 and not r["notable"], f"z={r['z_score']} method={r['method']}"
    R.run("scale floor prevents tiny spreads from inflating z (1 -> 2 logons not notable)", SYN, t_scale_floor)

    def t_job_caveat():
        hist = []
        for d in days:
            r = syn_row(d)
            r["http_job_sites"] = 0
            hist.append(r)
        b = mem.compute_all(hist, ed)
        r = ueba.score_metric(UM["http_job_sites"], 8, b, ed)
        return "not evidence of malicious intent" in r["explanation"] and "60.8%" in r["explanation"], r["explanation"][-200:]
    R.run("job-search deviation carries the legitimacy + imperfect-mapping caveat", SYN, t_job_caveat)

    def t_finite_all():
        b = baselines_for([0, 0, 0, 5, 0, 0] * 5)
        res = ueba.evaluate(cur(usb_connect=50, usb_disconnect=50, http_visits=10_000, logon_count=40, logoff_count=40), b)
        return all_finite(res), res["summary"]
    R.run("no NaN/Inf anywhere in a UEBA result", SYN, t_finite_all)

    # ---------------- CERT r4.2 records ----------------
    repo = load_local_repo()
    gt = ground_truth()
    gt_days = set(zip(gt.user, gt.date))
    man = manifest()
    emps = {e["id"]: e for e in repo.list_employees(SOURCE_DATASET_R42)}
    dets = list(repo.tables["detection_results"].values())

    rows_by_key = {(r["employee_id"], r["activity_date"]): r for r in repo.tables["daily_activity_features"].values()}
    groups = defaultdict(list)  # gt_suspicious / insider_other / normal_user
    for d in dets:
        u = emps[d["employee_id"]]["source_user_id"]
        g = "gt_suspicious_day" if (u, d["activity_date"]) in gt_days else (
            "insider_other_day" if u in man["insiders"] else "normal_user_day")
        groups[g].append((u, d))

    def t_cert_finite():
        bad = [d["id"] for d in dets if not all_finite(d["behavioral_deviations"])]
        return not bad, f"{len(dets)} stored analyses checked; non-finite={len(bad)}"
    R.run("all 671 stored UEBA profiles on real days are finite", CERT, t_cert_finite)

    def rate(lst, pred):
        return round(sum(pred(d) for _, d in lst) / max(len(lst), 1), 4)

    def t_cert_descriptive():
        stats = {}
        for g, lst in groups.items():
            stats[g] = {
                "n_days": len(lst),
                "share_with_>=1_notable_ueba_increase": rate(lst, lambda d: d["behavioral_deviations"]["summary"]["n_notable_increases"] > 0),
                "mean_notable_ueba_increases": round(sum(d["behavioral_deviations"]["summary"]["n_notable_increases"] for _, d in lst) / max(len(lst), 1), 3),
                "xgb_suspicious_rate": rate(lst, lambda d: d["classification"] == "suspicious"),
                "not_scored": sum(d["classification"] == "not_scored" for _, d in lst),
            }
            stats[g]["most_common_notable_metrics"] = Counter(
                m for _, d in lst for m in d["behavioral_deviations"]["summary"]["notable_metrics"]).most_common(5)
        R.extra["cert_descriptive_by_group"] = stats
        ok = stats.get("gt_suspicious_day", {}).get("n_days", 0) > 0
        return ok, json.dumps({g: {k: v for k, v in s.items() if k != "most_common_notable_metrics"} for g, s in stats.items()})
    R.run("descriptive comparison: ground-truth suspicious days vs other days (labels used only here)", CERT,
          t_cert_descriptive)

    def t_cert_per_insider():
        per = {}
        for u in man["insiders"]:
            lst = [(uu, d) for uu, d in groups["gt_suspicious_day"] if uu == u]
            other = [(uu, d) for uu, d in groups["insider_other_day"] if uu == u]
            per[u] = {"gt_days_in_window_active": len(lst),
                      "gt_days_with_notable_ueba": sum(d["behavioral_deviations"]["summary"]["n_notable_increases"] > 0 for _, d in lst),
                      "gt_days_xgb_suspicious": sum(d["classification"] == "suspicious" for _, d in lst),
                      "other_days_with_notable_ueba": sum(d["behavioral_deviations"]["summary"]["n_notable_increases"] > 0 for _, d in other),
                      "other_days": len(other)}
        R.extra["cert_per_insider"] = per
        return True, json.dumps(per)
    R.run("per-insider breakdown (scenario 1/1/2/3)", CERT, t_cert_per_insider)

    svc = BehavioralAnalysisService(repo)

    def pick_examples():
        sus = sorted(groups["gt_suspicious_day"],
                     key=lambda x: -x[1]["behavioral_deviations"]["summary"]["n_notable_increases"])
        norm = [x for x in groups["normal_user_day"]
                if x[1]["classification"] == "normal" and x[1]["behavioral_deviations"]["summary"]["n_scored"] >= 9
                and x[1]["behavioral_deviations"]["summary"]["n_notable_increases"] == 0]
        return sus[0], norm[len(norm) // 2]

    def t_examples():
        (su, sd), (nu, nd) = pick_examples()
        unusual = svc.analyze(sd["employee_id"], sd["activity_date"], persist=False)
        normal = svc.analyze(nd["employee_id"], nd["activity_date"], persist=False)
        R.extra["example_unusual_analysis"] = unusual
        R.extra["example_normal_analysis"] = normal
        keys = ("employee", "activity_date", "current_features", "supervised", "behavioral_deviations",
                "historical_context", "similar_historical_activity", "evidence_references", "data_quality_warnings",
                "versions")
        complete = all(k in unusual and k in normal for k in keys)
        return complete and all_finite(unusual) and all_finite(normal), \
            f"unusual={su}@{sd['activity_date']} notable={unusual['behavioral_deviations']['summary']['notable_metrics']} " \
            f"xgb={unusual['classification']}; normal={nu}@{nd['activity_date']} xgb={normal['classification']}"
    R.run("integrated analysis returns all required sections (normal + unusual example)", CERT, t_examples)

    def t_separation():
        ex = R.extra["example_unusual_analysis"]
        forbidden = {"risk_score", "final_risk", "combined_score"}
        flat = json.dumps(ex)
        no_combined = not any(f'"{k}"' in flat for k in forbidden)
        thr = ex["supervised"].get("xgboost", {}).get("threshold")
        from inference import TabularInferenceEngine
        return no_combined and (thr is None or abs(thr - TabularInferenceEngine()._thresholds["xgboost"]) < 1e-12), \
            f"threshold={thr}"
    R.run("scores kept separate (no combined risk score) and XGBoost threshold unchanged", CERT, t_separation)

    def t_cert_missing_stream_analysis():
        from seed_supabase import seed
        from backend.database.repositories import LocalRepository
        r3 = LocalRepository()
        d0 = "2010-09-20"
        seed(r3, with_embeddings=True, analyze="none",
             missing_streams={("BTL0226", d0): ["http", "email"]}, log=lambda *a: None)
        e = r3.get_employee(SOURCE_DATASET_R42, "BTL0226")
        res = BehavioralAnalysisService(r3).analyze(e["id"], d0, persist=True)
        miss = [m for m in res["behavioral_deviations"]["metrics"] if m["status"] == "current_stream_missing"]
        return (res["classification"] == "not_scored" and {m["metric"] for m in miss} >= {"http_visits", "emails_sent"}
                and any("not ingested" in w for w in res["data_quality_warnings"])), \
            f"classification={res['classification']} missing_metrics={[m['metric'] for m in miss]}"
    R.run("real day with http+email not ingested: XGBoost not scored, metrics marked missing", CERT,
          t_cert_missing_stream_analysis)

    def t_cert_cold_start_analysis():
        e = next(x for x in emps.values() if x["source_user_id"] == man["normal_users"][0])
        d0 = man["windows"][e["source_user_id"]][0]
        d1 = (date.fromisoformat(d0) + timedelta(days=2)).isoformat()
        res = svc.analyze(e["id"], d1, persist=False)
        return (res["behavioral_deviations"]["summary"]["n_scored"] == 0
                and any("Cold start" in w for w in res["data_quality_warnings"])), res["behavioral_deviations"]["summary"]
    R.run("real cold-start employee-day: no personalised deviations, explicit warning", CERT, t_cert_cold_start_analysis)

    def t_latency():
        import time
        sample = dets[::40]
        t0 = time.perf_counter()
        for d in sample:
            svc.analyze(d["employee_id"], d["activity_date"], persist=False)
        per = (time.perf_counter() - t0) / len(sample)
        R.extra["integrated_analysis_ms_per_day"] = round(per * 1000, 1)
        return per < 2.0, f"{per * 1000:.0f} ms per integrated analysis over {len(sample)} real days"
    R.run("integrated analysis latency (model + baselines + UEBA + semantic retrieval)", CERT, t_latency)

    R.save()


if __name__ == "__main__":
    main()
