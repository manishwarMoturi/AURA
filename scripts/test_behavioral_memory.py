"""Tests for the statistical persistent memory and baseline service."""

from __future__ import annotations

import copy
import time
from datetime import date, timedelta

import numpy as np

from aura_test_harness import Results, load_local_repo, manifest

from backend.core.config import BASELINE_VERSION, FEATURE_EXTRACTION_VERSION, SOURCE_DATASET_R42
from backend.database.client import ConstraintViolation
from backend.database.repositories import validate_baseline_row
from backend.services.baseline_service import BaselineService
from backend.services.statistical_memory import MemoryConfig, StatisticalMemory, to_baseline_row

STREAMS = ("logon", "device", "http", "email", "file")
SYN = "synthetic_unit"
CERT = "cert_r4.2_records"


def syn_row(d: date, logon=1, http=10, usb=0, comp=None, emails=2):
    comp = comp or {s: True for s in STREAMS}
    return {"activity_date": d.isoformat(), "logon_count": logon if comp["logon"] else None,
            "logoff_count": logon if comp["logon"] else None, "after_hours_logon": 0 if comp["logon"] else None,
            "weekend_logon": 0 if comp["logon"] else None, "distinct_pcs": 1,
            "usb_connect": usb if comp["device"] else None, "usb_disconnect": usb if comp["device"] else None,
            "usb_connect_after_hours": 0 if comp["device"] else None,
            "http_visits": http if comp["http"] else None, "http_after_hours": 0 if comp["http"] else None,
            "http_job_sites": 0 if comp["http"] else None, "http_leak_sites": 0 if comp["http"] else None,
            "http_cloud_storage": 0 if comp["http"] else None, "day_of_week": d.weekday(),
            "is_weekend": int(d.weekday() >= 5),
            "email_evidence": {"emails_sent": emails, "external_recipient_count": 0} if comp["email"] else None,
            "file_evidence": {"removable_media_file_copies": 0} if comp["file"] else None,
            "data_completeness": comp, "completeness_status": "complete" if all(comp.values()) else "partial",
            "activity_present": True}


def main():
    R = Results("behavioral_memory")
    mem = StatisticalMemory()
    ed = date(2010, 6, 30)
    days = [ed - timedelta(days=i) for i in range(1, 31)]
    hist = [syn_row(d, logon=1 + (i % 3)) for i, d in enumerate(days)]

    # ---------------- synthetic unit tests ----------------
    def t_strictly_prior():
        poisoned = hist + [syn_row(ed, logon=999), syn_row(ed + timedelta(days=1), logon=999),
                           syn_row(ed + timedelta(days=20), logon=999)]
        a = mem.compute(hist, ed, 30)
        b = mem.compute(poisoned, ed, 30)
        same = a["metrics"]["logon_count"]["mean"] == b["metrics"]["logon_count"]["mean"] and a["n_observations"] == b["n_observations"]
        return same and b["dropped_current_or_future_rows"] == 3, f"dropped={b['dropped_current_or_future_rows']}"
    R.run("current-day and future rows never enter the baseline", SYN, t_strictly_prior)

    def t_window():
        b7 = mem.compute(hist, ed, 7)
        return (b7["n_observations"] == 7 and b7["history_end"] == (ed - timedelta(days=1)).isoformat()
                and b7["history_start"] == (ed - timedelta(days=7)).isoformat()), b7["n_observations"]
    R.run("7-day window covers exactly D-7..D-1", SYN, t_window)

    def t_cold_start():
        b = mem.compute(hist[:2], ed, 30)
        row = to_baseline_row("e", b, BASELINE_VERSION, FEATURE_EXTRACTION_VERSION)
        validate_baseline_row(row)
        return (b["status"] == "insufficient_history" and row["feature_means"] is None
                and b["metrics"]["logon_count"]["status"] == "insufficient_history"
                and "mean" not in b["metrics"]["logon_count"]), b["status"]
    R.run("cold start: insufficient history yields no statistics (no fabrication)", SYN, t_cold_start)

    def t_missing_vs_zero():
        h = []
        for i, d in enumerate(days[:20]):
            comp = {s: True for s in STREAMS}
            if i < 4:
                comp["http"] = False
            h.append(syn_row(d, http=0 if i >= 12 else 15, comp=comp))
        b = mem.compute(h, ed, 30)
        s = b["metrics"]["http_visits"]
        # 4 missing days excluded; of 16 observed, 8 are genuine zeros
        return (s["n"] == 16 and s["n_missing_stream_days"] == 4 and abs(s["zero_fraction"] - 0.5) < 1e-9
                and b["metrics"]["logon_count"]["n"] == 20), f"n={s['n']} missing={s['n_missing_stream_days']} zf={s['zero_fraction']}"
    R.run("missing stream days excluded; observed zero-activity days counted as zeros", SYN, t_missing_vs_zero)

    def t_zero_variance():
        h = [syn_row(d, usb=0) for d in days]
        s = mem.compute(h, ed, 30)["metrics"]["usb_connect"]
        return s["status"] == "zero_variance" and s["std"] == 0 and s["mad_scaled"] == 0, s["status"]
    R.run("zero-variance features flagged explicitly", SYN, t_zero_variance)

    def t_robust_stats():
        vals = [1, 2, 2, 3, 4, 10, 2, 2, 3, 1, 2, 5]
        h = [syn_row(d, logon=v) for d, v in zip(days, vals)]
        s = mem.compute(h, ed, 30)["metrics"]["logon_count"]
        a = np.array(vals, float)
        med = np.median(a)
        mad = np.median(np.abs(a - med)) * 1.4826
        return (abs(s["median"] - med) < 1e-9 and abs(s["mad_scaled"] - mad) < 1e-9
                and abs(s["std"] - a.std(ddof=1)) < 1e-9 and abs(s["mean"] - a.mean()) < 1e-9), \
            f"median={s['median']} mad={s['mad_scaled']:.4f}"
    R.run("mean/std/median/MAD match numpy reference", SYN, t_robust_stats)

    def t_trend():
        h = [syn_row(d, http=10 + 3 * (30 - i)) for i, d in enumerate(days)]  # rises toward ed
        s = mem.compute(h, ed, 30)["metrics"]["http_visits"]
        return s.get("trend_direction") == "increasing" and s["trend_slope_per_day"] > 0, s.get("trend_slope_per_day")
    R.run("activity trend (least-squares slope) detects an increase", SYN, t_trend)

    def t_config():
        strict = StatisticalMemory(MemoryConfig(min_history={7: 7, 14: 14, 30: 30, 90: 90}))
        b_def = mem.compute(hist[:12], ed, 30)
        b_strict = strict.compute(hist[:12], ed, 30)
        return b_def["status"] == "ok" and b_strict["status"] == "insufficient_history", \
            f"default={b_def['status']} strict={b_strict['status']}"
    R.run("minimum-history requirement is configurable", SYN, t_config)

    def t_reject_future_baseline():
        b = to_baseline_row("e", mem.compute(hist, ed, 7), BASELINE_VERSION, FEATURE_EXTRACTION_VERSION)
        b["history_end"] = ed.isoformat()
        try:
            validate_baseline_row(b)
            return False, "accepted"
        except ConstraintViolation as exc:
            return True, str(exc)
    R.run("baseline row whose history reaches the evaluated day is rejected", SYN, t_reject_future_baseline)

    def t_day_scope():
        b = mem.compute(hist, ed, 30, "weekend")
        return all(date.fromisoformat(r["activity_date"]).weekday() >= 5
                   for r in mem.history_view(hist, ed, 30, "weekend")["rows"]) and b["min_required"] == 4, b["n_observations"]
    R.run("weekend/weekday stratified baselines use only matching days", SYN, t_day_scope)

    # ---------------- CERT r4.2 records ----------------
    repo = load_local_repo()
    svc = BaselineService(repo)
    emps = repo.list_employees(SOURCE_DATASET_R42)
    man = manifest()

    def t_cert_consistency():
        mism, checked = 0, 0
        for e in emps:
            full = repo.get_daily_features(e["id"], "2000-01-01", "2100-01-01", FEATURE_EXTRACTION_VERSION)
            for r in full[::7]:
                a = svc.build(e["id"], r["activity_date"], persist=False)
                b = mem.compute_all(full, r["activity_date"])
                for key in a:
                    checked += 1
                    if a[key]["n_observations"] != b[key]["n_observations"] or \
                            a[key]["history_end"] >= r["activity_date"]:
                        mism += 1
        return mism == 0, f"{checked} baselines checked, {mism} mismatches"
    R.run("repository-backed baselines equal full-history computation (strictly prior)", CERT, t_cert_consistency)

    def t_cert_future_leak():
        e = next(x for x in emps if x["source_user_id"] == "BTL0226")
        rows = repo.get_daily_features(e["id"], "2000-01-01", "2100-01-01", FEATURE_EXTRACTION_VERSION)
        d = rows[45]["activity_date"]
        before = svc.build(e["id"], d, persist=False)
        mutated = []
        for r in rows[45:]:  # the evaluated day and every later day
            r2 = copy.deepcopy(r)
            for c in ("logon_count", "usb_connect", "http_visits"):
                r2[c] = 999
            r2["logoff_count"] = 999
            r2["after_hours_logon"] = min(r2["after_hours_logon"], 999)
            mutated.append(r2)
        repo.upsert_daily_features(mutated)
        after = svc.build(e["id"], d, persist=False)
        same = all(before[k]["metrics"][m].get("mean") == after[k]["metrics"][m].get("mean")
                   for k in before for m in before[k]["metrics"])
        return same, f"evaluated {d}; mutated {len(mutated)} current/future rows; baselines unchanged={same}"
    R.run("mutating the evaluated day and all future days does not change its baseline", CERT, t_cert_future_leak)

    repo2 = load_local_repo()

    def t_cert_idempotent():
        e = emps[0]
        rows = repo2.get_daily_features(e["id"], "2000-01-01", "2100-01-01", FEATURE_EXTRACTION_VERSION)
        c0 = repo2.table_counts()
        for _ in range(2):
            repo2.upsert_daily_features([{k: v for k, v in r.items() if k not in ("id", "created_at", "updated_at")}
                                         for r in rows])
            bl = BaselineService(repo2)
            for r in rows[:10]:
                bl.build(e["id"], r["activity_date"], persist=True)
        c1 = repo2.table_counts()
        same = all(c0[t] == c1[t] for t in c0 if t != "audit_logs")
        return same, f"before={ {k: v for k, v in c0.items() if k != 'audit_logs'} } after={ {k: v for k, v in c1.items() if k != 'audit_logs'} }"
    R.run("repeated ingestion of the same days is idempotent (no duplicate rows)", CERT, t_cert_idempotent)

    def t_cert_cold_start():
        bad = []
        for e in emps:
            rows = repo.get_baselines(e["id"], man["windows"][e["source_user_id"]][0], BASELINE_VERSION, FEATURE_EXTRACTION_VERSION)
            if not rows or any(r["status"] != "insufficient_history" or r["feature_means"] is not None for r in rows):
                bad.append(e["source_user_id"])
        return not bad, f"{len(emps)} employees' first day checked; failures={bad}"
    R.run("first ingested day of each employee is a cold start with no statistics", CERT, t_cert_cold_start)

    def t_cert_ok_after_history():
        n_ok = 0
        for e in emps:
            d = (date.fromisoformat(man["windows"][e["source_user_id"]][0]) + timedelta(days=20)).isoformat()
            rows = repo.get_baselines(e["id"], d, BASELINE_VERSION, FEATURE_EXTRACTION_VERSION)
            n_ok += any(r["window_days"] == 30 and r["day_scope"] == "all" and r["status"] == "ok" for r in rows)
        return n_ok == len(emps), f"{n_ok}/{len(emps)} employees have an ok 30-day baseline after 20 days"
    R.run("30-day baselines become available once enough history exists", CERT, t_cert_ok_after_history)

    def t_cert_zero_variance():
        zv, total = 0, 0
        for b in repo.tables["behavioral_baselines"].values():
            if b["status"] == "ok":
                for m, s in b["robust_stats"].items():
                    total += 1
                    zv += s.get("status") == "zero_variance"
        return total > 0 and zv > 0, f"{zv}/{total} metric-baselines are zero-variance (handled explicitly)"
    R.run("real zero-variance metrics occur and are labelled", CERT, t_cert_zero_variance)

    def t_cert_missing_stream():
        from seed_supabase import seed
        from backend.database.repositories import LocalRepository
        r3 = LocalRepository()
        miss = {("BTL0226", d): ["http"] for d in [(date(2010, 8, 23) + timedelta(days=i)).isoformat() for i in range(10)]}
        info = seed(r3, with_embeddings=False, analyze="none", missing_streams=miss, log=lambda *a: None)
        e = r3.get_employee(SOURCE_DATASET_R42, "BTL0226")
        day = r3.get_daily_features(e["id"], "2010-08-25", "2010-08-26", FEATURE_EXTRACTION_VERSION)[0]
        b = BaselineService(r3).build(e["id"], "2010-09-05", persist=False)[(30, "all")]
        s_http, s_logon = b["metrics"]["http_visits"], b["metrics"]["logon_count"]
        ok = (day["http_visits"] is None and day["completeness_status"] == "partial"
              and s_http["n_missing_stream_days"] == 10 and s_http["n"] == s_logon["n"] - 10)
        return ok, f"http n={s_http['n']} logon n={s_logon['n']} missing={s_http['n_missing_stream_days']}"
    R.run("non-ingested stream on real days is stored as NULL and excluded from baselines", CERT, t_cert_missing_stream)

    def t_cert_perf():
        e = emps[0]
        rows = repo.get_daily_features(e["id"], "2000-01-01", "2100-01-01", FEATURE_EXTRACTION_VERSION)
        t0 = time.perf_counter()
        for r in rows:
            svc.build(e["id"], r["activity_date"], persist=False)
        per = (time.perf_counter() - t0) / len(rows)
        R.extra["baseline_build_ms_per_day"] = round(per * 1000, 2)
        return per < 1.0, f"{per * 1000:.1f} ms per employee-day (7 baselines x 21 metrics)"
    R.run("baseline computation latency", CERT, t_cert_perf)

    R.extra["baseline_counts"] = {
        "rows": len(repo.tables["behavioral_baselines"]),
        "ok": sum(b["status"] == "ok" for b in repo.tables["behavioral_baselines"].values()),
        "insufficient_history": sum(b["status"] != "ok" for b in repo.tables["behavioral_baselines"].values()),
    }
    R.save()


if __name__ == "__main__":
    main()
