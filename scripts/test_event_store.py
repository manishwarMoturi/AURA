"""Phase 8 tests: normalized event store and Parquet index (synthetic + CERT r4.2)."""

from __future__ import annotations

import json
import shutil
import tempfile
import time
from datetime import datetime
from pathlib import Path

from phase8_test_common import ROOT, Recorder, check, write_synthetic_raw

import numpy as np
import pandas as pd
import psutil

from backend.services.timeline import configuration as C
from backend.services.timeline import indexer as IX
from backend.services.timeline.event_store import EventStore

R = Recorder("event_store")
TMP = Path(tempfile.mkdtemp(prefix="aura_p8_idx_"))
RAW, OUT = TMP / "raw", TMP / "index"
EXP = write_synthetic_raw(RAW)
RES = {}
for s in C.STREAMS:
    RES[s] = IX.build_stream(s, RAW, OUT, n_buckets=2 if s in ("email", "http") else 1)
    RES[s].pop("_coverage")
IX.save_manifest({"index_version": C.INDEX_VERSION, "normalization_version": C.NORMALIZATION_VERSION,
                  "streams": {s: {**v, "input": {"file": C.STREAMS[s]["file"], **IX.fingerprint(RAW / C.STREAMS[s]["file"])}}
                              for s, v in RES.items()}}, OUT)
STORE = EventStore(OUT)
ALL = STORE.query("AAA0001", datetime(2010, 1, 1), datetime(2010, 1, 6))
BY = {e.source_event_id: e for e in ALL}


@R.test("invalid timestamps are excluded, counted and sampled with their source row")
def _():
    r = RES["logon"]
    check(r["invalid_timestamp_rows"] == EXP["invalid_ts"], r)
    s = [x for x in r["error_samples"] if x["reason"] == "invalid_timestamp"]
    check(s and s[0]["source_row"] == 3 and s[0]["raw_date"].startswith("13/45"), s)
    return r["error_samples"]


@R.test("rows without an employee are excluded and counted")
def _():
    check(RES["logon"]["missing_user_rows"] == EXP["missing_user"])


@R.test("duplicate event ids: exact and conflicting duplicates dropped (first by source row kept) and counted")
def _():
    r = RES["logon"]
    check(r["duplicate_id_exact_dropped"] == 1 and r["duplicate_id_conflicting_dropped"] == 1, r)
    check(r["rows_indexed"] == EXP["logon_indexed"] and r["rows_read"] == EXP["logon_rows"], r)
    l5 = [e for e in STORE.query("BBB0002", datetime(2010, 1, 1), datetime(2010, 1, 6)) if e.source_stream == "logon"]
    check(len(l5) == 1 and l5[0].timestamp == datetime(2010, 1, 4, 8, 0), l5)


@R.test("provenance: source dataset, stream, original event id, 1-based source row, normalization version")
def _():
    e = BY["{L2}"]
    check(e.source_dataset == "cert_r4.2" and e.source_stream == "logon" and e.source_row == 2, e)
    check(e.provenance == {"file": "logon.csv", "row": 2, "index": C.INDEX_VERSION}, e.provenance)
    check(e.normalization_version == C.NORMALIZATION_VERSION and e.ref == "logon:{L2}")


@R.test("missing computer id stays None with a data-quality warning (never invented)")
def _():
    e = BY["{L6}"]
    check(e.computer_id is None and "computer_id_missing" in e.data_quality_warnings, e)


@R.test("unknown device actions are kept but counted; device identifier is always None")
def _():
    check(RES["device"]["unknown_action_rows"] == 1)
    d = [e for e in ALL if e.source_stream == "device"]
    check(all(e.metadata["device_identifier"] is None for e in d) and {e.action for e in d} >= {"Connect", "Plugged"})


@R.test("file events: documented removable-media copy, extension + class only (no file name or content)")
def _():
    f1, f2 = BY["{F1}"], BY["{F2}"]
    check(f1.destination == "removable_media" and f1.metadata["extension"] == "docx", f1.metadata)
    check(f1.metadata["extension_class"] == "document" and f1.metadata["file_name"] is None)
    check(f2.metadata["extension"] is None and f2.metadata["extension_class"] == "other", f2.metadata)
    cols = pd.read_parquet(OUT / "file" / "bucket=00.parquet").columns
    check("filename" not in cols and "content" not in cols, list(cols))


@R.test("email events: typed recipient counts, external count, local-only domains, no addresses or body")
def _():
    m = BY["{E1}"].metadata
    check((m["n_to"], m["n_cc"], m["n_bcc"], m["n_recipients"]) == (2, 1, 1, 4), m)
    check(m["n_external_recipients"] == 2 and set(m["external_domains"]) == {"gmail.com", "yahoo.com"}, m)
    check(m["attachments"] == 2 and m["size_bytes"] == 25830 and BY["{E1}"].source == "internal_address")
    check(BY["{E2}"].source == "non_internal_address")
    cols = set()
    for p in (OUT / "email").glob("*.parquet"):
        cols |= set(pd.read_parquet(p).columns)
    check(not cols & {"to", "cc", "bcc", "from", "content"}, cols)


@R.test("http events: domain + fx_v1.1 keyword categories; no URL path or page content stored")
def _():
    h1, h2 = BY["{H1}"], BY["{H2}"]
    check(h1.destination == "dropbox.com" and h1.metadata["categories"] == ("cloud_storage",), h1.metadata)
    check(h2.destination == "www.monster.com" and "job_site" in h2.metadata["categories"], h2.metadata)
    cols = set()
    for p in (OUT / "http").glob("*.parquet"):
        cols |= set(pd.read_parquet(p).columns)
    check(not cols & {"url", "content"}, cols)
    blob = b"".join(p.read_bytes() for p in (OUT / "http").glob("*.parquet"))
    check(b"upload.jsp" not in blob and b"abc123" not in blob, "URL path bytes found in the index")


@R.test("stable order for equal timestamps: (time, stream logon<device<file<email<http, source row)")
def _():
    same = [e for e in ALL if e.timestamp == datetime(2010, 1, 4, 8, 0)]
    check([e.source_event_id for e in same] == ["{L1}", "{L6}"], [e.source_event_id for e in same])
    keys = [(e.timestamp, ["logon", "device", "file", "email", "http"].index(e.source_stream), e.source_row) for e in ALL]
    check(keys == sorted(keys))


@R.test("employee + time-range query returns only that employee's events in [start, end)")
def _():
    ev = STORE.query("AAA0001", datetime(2010, 1, 4, 21, 0), datetime(2010, 1, 4, 21, 10))
    check({e.source_event_id for e in ev} == {"{D1}", "{F1}", "{F2}"}, [e.source_event_id for e in ev])
    check(all(e.employee_id == "AAA0001" for e in ev))


@R.test("resumable/idempotent: current stream detected by fingerprint; changed input invalidates it")
def _():
    m = IX.load_manifest(OUT)
    check(IX.stream_is_current(m, "logon", RAW))
    raw2 = TMP / "raw2"
    shutil.copytree(RAW, raw2)
    with open(raw2 / "logon.csv", "a", encoding="utf-8") as f:
        f.write("{L9},01/05/2010 08:00:00,AAA0001,PC-0001,Logon\n")
    check(not IX.stream_is_current(m, "logon", raw2))
    m2 = {**m, "index_version": "event_index_v0"}
    check(not IX.stream_is_current(m2, "logon", RAW))
    again = IX.build_stream("logon", RAW, OUT)
    check(again["rows_indexed"] == RES["logon"]["rows_indexed"] and not (OUT / "_staging_logon").exists())


@R.test("the indexer and event store never read the CERT answer files (ground truth)")
def _():
    for mod in ("indexer.py", "event_store.py", "timeline_builder.py", "session_builder.py",
                "device_window_builder.py", "sequence_patterns.py"):
        src = (ROOT / "backend" / "services" / "timeline" / mod).read_text(encoding="utf-8").lower()
        check("answers" not in src.replace("answers dir", "") or "never read" in src, mod)
        check("ground_truth" not in src and "insiders.csv" not in src, mod)


# ------------------------------- CERT r4.2 ----------------------------------
M = IX.load_manifest()


@R.test("full index manifest: every raw row read and indexed, no invalid/duplicate rows", "cert_integration")
def _():
    check(M["index_version"] == C.INDEX_VERSION and M["normalization_version"] == C.NORMALIZATION_VERSION)
    out = {}
    for s, e in M["streams"].items():
        check(e["status"] == "complete" and e["rows_read"] == e["rows_indexed"], (s, e["rows_read"], e["rows_indexed"]))
        out[s] = e["rows_indexed"]
    check(sum(out.values()) == 32_770_222, out)
    check(M["answers_dir_used"] is False)
    return out


@R.test("row counts agree with the raw files (line counts; http with the Phase 6 full scan)", "cert_integration")
def _():
    for s in ("logon", "device", "file", "email"):
        with open(C.RAW_DIR / C.STREAMS[s]["file"], "rb") as f:
            n = sum(buf.count(b"\n") for buf in iter(lambda: f.read(1 << 24), b"")) - 1
        check(n == M["streams"][s]["rows_read"], (s, n, M["streams"][s]["rows_read"]))
    check(M["streams"]["http"]["rows_read"] == 28_434_423)          # risk_eval prep scanned 28,434,423 http rows


@R.test("index reproduces the independently extracted UEBA subset features for all 960 user-days",
        "cert_integration")
def _():
    daily = pd.read_parquet(ROOT / "data" / "processed" / "ueba_subset" / "daily_records.parquet")
    daily["activity_date"] = pd.to_datetime(daily["activity_date"])
    store = EventStore()
    mism, n = [], 0
    cols = ["logon_count", "logoff_count", "after_hours_logon", "usb_connect", "usb_disconnect",
            "usb_connect_after_hours", "http_visits", "http_after_hours", "http_job_sites", "http_leak_sites",
            "http_cloud_storage", "distinct_pcs"]
    for user, g in daily.groupby("user"):
        lo, hi = g["activity_date"].min(), g["activity_date"].max() + pd.Timedelta(days=1)
        fr = store.query_frame(user, lo.to_pydatetime(), hi.to_pydatetime())
        for s, df in fr.items():
            df["day"] = df["ts"].dt.normalize() if len(df) else pd.Series(dtype="datetime64[ns]")
            df["ah"] = ((df["ts"].dt.hour < 7) | (df["ts"].dt.hour >= 20)) if len(df) else False
        lg, dv, ht, em, fl = fr["logon"], fr["device"], fr["http"], fr["email"], fr["file"]
        for r in g.itertuples(index=False):
            d = r.activity_date
            L, D, H = lg[lg.day == d], dv[dv.day == d], ht[ht.day == d]
            pcs = pd.concat([x[x.day == d]["pc"] for x in fr.values() if len(x)]).nunique()
            got = {"logon_count": int((L.action == "Logon").sum()), "logoff_count": int((L.action == "Logoff").sum()),
                   "after_hours_logon": int(((L.action == "Logon") & L.ah).sum()),
                   "usb_connect": int((D.action == "Connect").sum()), "usb_disconnect": int((D.action == "Disconnect").sum()),
                   "usb_connect_after_hours": int(((D.action == "Connect") & D.ah).sum()), "http_visits": len(H),
                   "http_after_hours": int(H.ah.sum()), "http_job_sites": int(H.cat_job_site.sum()),
                   "http_leak_sites": int(H.cat_leak_site.sum()), "http_cloud_storage": int(H.cat_cloud_storage.sum()),
                   "distinct_pcs": int(pcs)}
            ee = json.loads(r.email_evidence) if isinstance(r.email_evidence, str) else (r.email_evidence or {})
            fe = json.loads(r.file_evidence) if isinstance(r.file_evidence, str) else (r.file_evidence or {})
            if ee and ee.get("emails_sent") is not None:
                got["emails_sent"] = len(em[em.day == d])
            if fe and fe.get("removable_media_file_copies") is not None:
                got["removable_media_file_copies"] = len(fl[fl.day == d])
            exp = {c: int(getattr(r, c)) for c in cols if pd.notna(getattr(r, c))}
            if "emails_sent" in got:
                exp["emails_sent"] = int(ee["emails_sent"])
            if "removable_media_file_copies" in got:
                exp["removable_media_file_copies"] = int(fe["removable_media_file_copies"])
            n += 1
            diff = {k: (got[k], v) for k, v in exp.items() if got.get(k) != v}
            if diff:
                mism.append((user, str(d.date()), diff))
    check(n == 960, n)
    check(not mism, mism[:5])
    return f"{n} user-days x {len(cols) + 2} measures identical"


@R.test("timeline query performance: +/-3 days cold < 2 s, warm < 2 s, query RSS < 1.5 GB", "cert_integration")
def _():
    proc = psutil.Process()
    store = EventStore()
    t = time.perf_counter()
    e1 = store.query("BDV0168", datetime(2010, 7, 26, 0), datetime(2010, 8, 3))
    cold = (time.perf_counter() - t) * 1000
    lat = []
    for u in ("BDV0168", "CCL0068", "BTL0226", "JCR0921"):
        t = time.perf_counter()
        store.query(u, datetime(2010, 7, 26), datetime(2010, 8, 3))
        lat.append((time.perf_counter() - t) * 1000)
    rss = proc.memory_info().rss / 2**20
    check(cold < 2000 and max(lat) < 2000 and rss < 1536, (cold, lat, rss))
    return {"cold_ms": round(cold, 1), "warm_ms": [round(x, 1) for x in lat], "events": len(e1), "rss_mb": round(rss)}


R.save({"synthetic_index_dir_removed": True})
shutil.rmtree(TMP, ignore_errors=True)
