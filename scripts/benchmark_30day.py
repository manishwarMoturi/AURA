"""Phase 8: maximum-span (30-day) investigation benchmark, offline.

Windows: retrospective 15 days before + assessed day + 14 after (30 days), and detection-time 29 days
before + assessed day (30 days). Each build includes ATT&CK mapping and NIST recommendations.
Cases: the 6 demonstration days, 24 seeded-random subset days, and the 5 employees with the most
web events in the whole dataset (worst case for volume), at a mid-dataset date.
Writes reports/benchmark_30day.json. No network, no database.
"""

from __future__ import annotations

import json
import random
import sys
import time
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402
import psutil  # noqa: E402

from backend.services.frameworks.attack_mapper import AttackMapper  # noqa: E402
from backend.services.frameworks.nist_recommender import NistRecommender  # noqa: E402
from backend.services.timeline.event_store import EventStore  # noqa: E402
from backend.services.timeline.timeline_builder import TimelineBuilder  # noqa: E402

PROC = psutil.Process()


def pct(xs, q):
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))], 1)


def main():
    store = EventStore()
    builder, mapper, rec = TimelineBuilder(store), AttackMapper(), NistRecommender()
    summary = json.loads((ROOT / "data/processed/agent_results/per_day_summary.json").read_text(encoding="utf-8"))
    demo = [("JCR0921", "2010-08-12"), ("RJB0088", "2010-08-02"), ("BDV0168", "2010-07-30"),
            ("BTL0226", "2010-10-08"), ("CCL0068", "2010-11-29"), ("BDV0168", "2010-08-10")]
    rnd = random.Random(20261216)
    pool = [(e["employee"], e["date"]) for e in summary if (e["employee"], e["date"]) not in demo]
    sample = rnd.sample(pool, 24)
    cov = pd.read_parquet(ROOT / "data/processed/event_index/event_index_v1/coverage/http.parquet")
    heavy = cov.sort_values("n_events", ascending=False).head(5)
    heavy_cases = [(u, "2010-09-15") for u in heavy["user"]]
    cases = [("demo", *c) for c in demo] + [("random", *c) for c in sample] + [("heaviest_http", *c) for c in heavy_cases]

    builder.build("JCR0921", date(2010, 8, 12), "detection_time")       # warm KBs/imports once
    rss0 = PROC.memory_info().rss / 2**20
    rows, peak_rss = [], rss0
    for kind, emp, d in cases:
        for mode, before, after in (("retrospective", 15, 14), ("detection_time", 29, 0)):
            t0 = time.perf_counter()
            tl = builder.build(emp, date.fromisoformat(d), mode, before, after)
            ms = mapper.map(tl)
            recs = rec.recommend(tl, ms)
            ms_total = (time.perf_counter() - t0) * 1000
            rss = PROC.memory_info().rss / 2**20
            peak_rss = max(peak_rss, rss)
            span = (tl.window_end - tl.window_start).days + 1
            assert span == 30, span
            rows.append({"kind": kind, "employee": emp, "date": d, "mode": mode, "span_days": span,
                         "events": sum(tl.stats["events_by_stream"].values()), "items": len(tl.items),
                         "truncated": "items_truncated" in tl.warnings, "patterns": len(tl.patterns),
                         "mappings": len(ms), "recommendations": len(recs), "ms": round(ms_total, 1),
                         "rss_mb": round(rss, 1)})
    lat = [r["ms"] for r in rows]
    by_mode = {m: [r["ms"] for r in rows if r["mode"] == m] for m in ("retrospective", "detection_time")}
    out = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "builds": len(rows), "cases": len(cases),
        "latency_ms": {"median": pct(lat, 0.5), "p95": pct(lat, 0.95), "max": round(max(lat), 1)},
        "latency_ms_by_mode": {m: {"median": pct(v, 0.5), "p95": pct(v, 0.95), "max": round(max(v), 1)}
                               for m, v in by_mode.items()},
        "heaviest_case": max(rows, key=lambda r: r["events"]),
        "events_per_build": {"median": pct([r["events"] for r in rows], 0.5), "max": max(r["events"] for r in rows)},
        "truncated_builds": sum(r["truncated"] for r in rows),
        "rss_mb": {"after_warmup": round(rss0, 1), "peak": round(peak_rss, 1)},
        "note": "tracemalloc is NOT used: it slowed builds about 6x in a first run; RSS is sampled after every build",
        "targets": {"latency_ms": 2000, "rss_mb": 1536},
        "meets_targets": max(lat) < 2000 and peak_rss < 1536,
        "rows": rows,
    }
    (ROOT / "reports/benchmark_30day.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in out.items() if k != "rows"}, indent=1))


if __name__ == "__main__":
    main()
