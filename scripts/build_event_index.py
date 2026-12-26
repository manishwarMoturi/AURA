"""
Build (or resume) the full-log CERT r4.2 event index.

    venv/Scripts/python.exe scripts/build_event_index.py --estimate-only
    venv/Scripts/python.exe scripts/build_event_index.py              # all streams, resumable
    venv/Scripts/python.exe scripts/build_event_index.py --streams logon device --rebuild

Writes data/processed/event_index/event_index_v1/{stream}/bucket=NN.parquet,
coverage/{stream}.parquet and manifest.json. Reads only datasets/r4.2/*.csv
(never datasets/answers). Nothing is uploaded anywhere.
"""

from __future__ import annotations

import argparse
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")

import psutil  # noqa: E402

from backend.services.timeline import configuration as C  # noqa: E402
from backend.services.timeline import indexer as IX  # noqa: E402

PROC = psutil.Process()


def rss() -> float:
    return PROC.memory_info().rss / 2**20


# Compressed bytes per indexed row, measured on a 64 MB sample of each stream
# by --estimate-only; these fallbacks are only used if the sample fails.
FALLBACK_BYTES_PER_ROW = {"logon": 12, "device": 12, "file": 14, "email": 30, "http": 20}


def estimate(streams) -> dict:
    import pyarrow.csv as pacsv
    import pyarrow.parquet as pq
    import io
    out = {}
    for s in streams:
        src = C.RAW_DIR / C.STREAMS[s]["file"]
        ropt, copt = IX._read_options(s)
        reader = pacsv.open_csv(src, read_options=ropt, convert_options=copt)
        batch = reader.read_next_batch()
        tbl = IX.transform_batch(s, batch, 0, {})
        buf = io.BytesIO()
        pq.write_table(tbl.sort_by([("user", "ascending"), ("ts", "ascending")]), buf, compression="zstd")
        bpr = buf.tell() / max(1, tbl.num_rows)
        raw_bpr = min(64 * 2**20, src.stat().st_size) / max(1, batch.num_rows)
        est_rows = src.stat().st_size / raw_bpr
        out[s] = {"raw_bytes": src.stat().st_size, "est_rows": int(est_rows),
                  "est_index_bytes": int(est_rows * bpr), "sample_rows": tbl.num_rows,
                  "compressed_bytes_per_row": round(bpr, 2)}
    total = sum(v["est_index_bytes"] for v in out.values())
    # staging + final coexist briefly for one stream at a time -> peak ~2x the largest stream
    peak_extra = max(v["est_index_bytes"] for v in out.values())
    return {"streams": out, "est_total_index_bytes": total, "est_peak_disk_bytes": total + peak_extra}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--streams", nargs="*", default=list(C.STREAMS))
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--estimate-only", action="store_true")
    args = ap.parse_args()

    du = shutil.disk_usage(ROOT)
    print(f"disk free before: {du.free / 2**30:.1f} GiB of {du.total / 2**30:.1f} GiB")
    est = estimate(args.streams)
    print(f"estimated index size: {est['est_total_index_bytes'] / 2**20:.0f} MiB "
          f"(peak during build ~{est['est_peak_disk_bytes'] / 2**20:.0f} MiB)")
    for s, v in est["streams"].items():
        print(f"  {s:6s} ~{v['est_rows']:>12,} rows  ~{v['est_index_bytes'] / 2**20:7.1f} MiB "
              f"({v['compressed_bytes_per_row']} B/row)")
    if args.estimate_only:
        return
    if est["est_peak_disk_bytes"] * 3 > du.free:
        sys.exit("not enough free disk (need 3x the estimated peak as headroom)")

    C.EVENT_INDEX_DIR.mkdir(parents=True, exist_ok=True)
    m = IX.load_manifest()
    if m.get("index_version") not in (None, C.INDEX_VERSION):
        sys.exit(f"manifest belongs to {m.get('index_version')}; refusing to mix index versions")
    m.update({"index_version": C.INDEX_VERSION, "normalization_version": C.NORMALIZATION_VERSION,
              "source_dataset": C.SOURCE_DATASET, "url_category_version": C.URL_CATEGORY_VERSION,
              "raw_dir": "datasets/r4.2", "answers_dir_used": False})
    m.setdefault("streams", {})
    m.setdefault("builds", [])
    m["disk_free_before_bytes"] = du.free
    m["estimate"] = est
    t_all = time.time()
    built, skipped = [], []
    for s in args.streams:
        if not args.rebuild and IX.stream_is_current(m, s, C.RAW_DIR):
            print(f"[skip] {s}: index is current (same input fingerprint and versions)")
            skipped.append(s)
            continue
        print(f"[build] {s} ...")
        m["streams"][s] = {"status": "in_progress", "started_at": IX.now_iso()}
        IX.save_manifest(m)
        res = IX.build_stream(s, C.RAW_DIR, C.EVENT_INDEX_DIR, rss=rss)
        cov = res.pop("_coverage")
        cdir = C.EVENT_INDEX_DIR / "coverage"
        cdir.mkdir(exist_ok=True)
        cov.to_parquet(cdir / f"{s}.parquet", index=False)
        res["finished_at"] = IX.now_iso()
        m["streams"][s] = res
        IX.save_manifest(m)
        built.append(s)
        print(f"  {s}: {res['rows_indexed']:,}/{res['rows_read']:,} rows, {res['bytes'] / 2**20:.1f} MiB, "
              f"{res['sec']}s, peak RSS {res['peak_rss_mb']} MB, invalid ts {res['invalid_timestamp_rows']}, "
              f"dups {res['duplicate_id_exact_dropped']}+{res['duplicate_id_conflicting_dropped']}")
    du2 = shutil.disk_usage(ROOT)
    m["disk_free_after_bytes"] = du2.free
    m["total_index_bytes"] = sum(v.get("bytes", 0) for v in m["streams"].values())
    m["builds"].append({"at": IX.now_iso(), "built": built, "skipped": skipped,
                        "sec": round(time.time() - t_all, 1), "peak_rss_mb": round(rss(), 1)})
    IX.save_manifest(m)
    print(f"done: built {built}, skipped {skipped}; index {m['total_index_bytes'] / 2**20:.1f} MiB; "
          f"disk free after {du2.free / 2**30:.1f} GiB")


if __name__ == "__main__":
    main()
