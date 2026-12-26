"""
Full-log CERT r4.2 event index (normalization v2.0, index v1).

One streaming pass per raw CSV (pyarrow, 64 MB blocks) -> typed, compressed
Parquet files, one per (stream, employee hash bucket), sorted by
(employee, timestamp, source row) with 64k-row groups so an employee/date
query reads only a few row groups. The 14.5 GB http.csv is scanned once at
build time and never again per investigation.

Kept per event: source dataset, source stream + event id (+ 1-based source
row for provenance), employee, timestamp, computer, event type, action, and
typed, privacy-minimised metadata:
  logon   action Logon / Logoff
  device  action Connect / Disconnect (the source has NO device identifier)
  file    action copy_to_removable_media (documented source semantics),
          extension + extension class (no file name, no content)
  email   action send; recipient counts (to/cc/bcc), external-recipient
          count, external recipient domains (local only), sender-internal
          flag, size bytes, attachment count (no addresses, no content)
  http    action visit; domain + fx_v1.1 keyword categories (no path/URL)
Not kept: email bodies, file contents, file names, full URLs, http content.
The raw CSVs stay untouched on disk as the original records.

Ground-truth files (datasets/answers) are never read here.

Resumable/idempotent: a stream whose manifest entry has the same input
fingerprint and index version is skipped; a partly built stream is cleaned
and rebuilt from scratch.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
import zlib
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.csv as pacsv
import pyarrow.parquet as pq

from backend.services.agents.file_access_agent import extension_class
from backend.services.timeline import configuration as C

COMMON_COLUMNS = ("source_event_id", "source_row", "user", "ts", "pc", "action")
RAW_COLUMNS = {
    "logon": ["id", "date", "user", "pc", "activity"],
    "device": ["id", "date", "user", "pc", "activity"],
    "file": ["id", "date", "user", "pc", "filename"],
    "email": ["id", "date", "user", "pc", "to", "cc", "bcc", "from", "size", "attachments"],
    "http": ["id", "date", "user", "pc", "url"],
}
KNOWN_ACTIONS = {"logon": {"Logon", "Logoff"}, "device": {"Connect", "Disconnect"}}
ERROR_SAMPLE_CAP = 20


# ----------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------
def fingerprint(path: Path, chunk: int = 4 << 20) -> dict:
    """Fast input fingerprint: size, mtime and SHA-256 of the first and last 4 MiB.
    (A full-content hash of the 14.5 GB file is deliberately not computed per build.)"""
    st = path.stat()
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read(chunk))
        if st.st_size > chunk:
            f.seek(max(chunk, st.st_size - chunk))
            h.update(f.read(chunk))
    return {"size": st.st_size, "mtime_ns": st.st_mtime_ns, "head_tail_sha256": h.hexdigest()}


def bucket_of(user: str, n: int) -> int:
    return zlib.crc32(user.encode("utf-8")) % n if n > 1 else 0


def bucket_file(stream: str, bucket: int, root: Path | None = None) -> Path:
    return (root or C.EVENT_INDEX_DIR) / stream / f"bucket={bucket:02d}.parquet"


def _url_category_patterns() -> dict:
    return {cat: "|".join(re.escape(k) for k in kws) for cat, kws in C.URL_CATEGORY_KEYWORDS.items()}


def _count_tokens(s: pd.Series) -> np.ndarray:
    s = s.fillna("")
    return np.where(s.str.len() > 0, s.str.count(";") + 1, 0).astype("int16")


# ----------------------------------------------------------------------------
# per-batch transform (pure; unit-tested on synthetic CSV)
# ----------------------------------------------------------------------------
def transform_batch(stream: str, batch: pa.RecordBatch, row_offset: int, errors: dict) -> pa.Table:
    t = pa.Table.from_batches([batch])
    n = t.num_rows
    source_row = pa.array(np.arange(row_offset + 1, row_offset + n + 1, dtype="int64"))
    ts = pc.strptime(t["date"], format=C.RAW_TIMESTAMP_FORMAT, unit="s", error_is_null=True)
    user = t["user"]
    bad_ts = pc.is_null(ts)
    bad_user = pc.or_(pc.is_null(user), pc.equal(pc.utf8_length(pc.fill_null(user, "")), 0))
    keep = pc.invert(pc.or_(bad_ts, bad_user))
    n_bad_ts = pc.sum(pc.cast(bad_ts, pa.int64())).as_py() or 0
    n_bad_user = pc.sum(pc.cast(pc.and_(bad_user, pc.invert(bad_ts)), pa.int64())).as_py() or 0
    if n_bad_ts or n_bad_user:
        errors["invalid_timestamp_rows"] = errors.get("invalid_timestamp_rows", 0) + n_bad_ts
        errors["missing_user_rows"] = errors.get("missing_user_rows", 0) + n_bad_user
        samples = errors.setdefault("samples", [])
        if len(samples) < ERROR_SAMPLE_CAP:
            idx = np.flatnonzero(~np.asarray(keep.to_numpy(zero_copy_only=False), dtype=bool))
            for i in idx[: ERROR_SAMPLE_CAP - len(samples)]:
                samples.append({"source_row": int(row_offset + i + 1),
                                "reason": "invalid_timestamp" if not ts[int(i)].is_valid else "missing_user",
                                "raw_date": (t["date"][int(i)].as_py() or "")[:32]})
    cols = {
        "source_event_id": t["id"],
        "source_row": source_row,
        "user": user,
        "ts": ts,
        "pc": pc.if_else(pc.equal(pc.fill_null(t["pc"], ""), ""), pa.scalar(None, pa.string()), t["pc"]),
    }
    if stream in ("logon", "device"):
        act = t["activity"]
        cols["action"] = act
        unknown = pc.invert(pc.is_in(act, value_set=pa.array(sorted(KNOWN_ACTIONS[stream]))))
        errors["unknown_action_rows"] = errors.get("unknown_action_rows", 0) + (
            pc.sum(pc.cast(pc.and_(unknown, keep), pa.int64())).as_py() or 0)
    elif stream == "file":
        cols["action"] = pa.array(["copy_to_removable_media"] * n)
        ext = pc.utf8_lower(pc.struct_field(pc.extract_regex(pc.fill_null(t["filename"], ""),
                                                             r"\.(?P<e>[A-Za-z0-9]{1,8})$"), [0]))
        uniq = {e: extension_class(e) if e else "other" for e in pc.unique(pc.fill_null(ext, "")).to_pylist()}
        cols["extension"] = ext
        cols["extension_class"] = pa.array([uniq[e or ""] for e in pc.fill_null(ext, "").to_pylist()])
    elif stream == "email":
        df = t.select(["to", "cc", "bcc", "from", "size", "attachments"]).to_pandas()
        cols["action"] = pa.array(["send"] * n)
        for c in ("to", "cc", "bcc"):
            cols[f"n_{c}"] = pa.array(_count_tokens(df[c]))
        rec = (df["to"].fillna("") + ";" + df["cc"].fillna("") + ";" + df["bcc"].fillna(""))
        ex = rec.str.split(";").explode()
        ex = ex[ex.str.contains("@", regex=False, na=False)]
        dom = ex.str.rsplit("@", n=1).str[1].str.strip().str.lower()
        ext_mask = dom != C.INTERNAL_DOMAIN
        n_ext = ext_mask.groupby(level=0).sum().reindex(range(n), fill_value=0)
        n_rcpt = dom.groupby(level=0).size().reindex(range(n), fill_value=0)
        ext_dom = dom[ext_mask].groupby(level=0).agg(lambda s: ";".join(sorted(set(s))))
        cols["n_recipients"] = pa.array(n_rcpt.to_numpy().astype("int16"))
        cols["n_external_recipients"] = pa.array(n_ext.to_numpy().astype("int16"))
        cols["external_domains"] = pa.array([x if isinstance(x, str) else None
                                             for x in ext_dom.reindex(range(n)).tolist()], pa.string())
        frm = df["from"].fillna("").str.rsplit("@", n=1).str[1].str.strip().str.lower()
        cols["sender_internal"] = pa.array((frm == C.INTERNAL_DOMAIN).to_numpy())
        cols["size_bytes"] = pa.array(pd.to_numeric(df["size"], errors="coerce").astype("Int64"), pa.int64())
        cols["attachments"] = pa.array(pd.to_numeric(df["attachments"], errors="coerce").astype("Int16"), pa.int16())
    elif stream == "http":
        url = pc.fill_null(t["url"], "")
        cols["action"] = pa.array(["visit"] * n)
        cols["domain"] = pc.utf8_lower(pc.struct_field(pc.extract_regex(url, r"^[A-Za-z]+://(?P<h>[^/:?#]+)"), [0]))
        low = pc.utf8_lower(url)
        for cat, pat in _url_category_patterns().items():
            cols[f"cat_{cat}"] = pc.match_substring_regex(low, pat)
    else:
        raise ValueError(f"unknown stream {stream}")
    out = pa.table(cols)
    return out.filter(keep)


# ----------------------------------------------------------------------------
# stream build
# ----------------------------------------------------------------------------
def _read_options(stream: str):
    names = RAW_COLUMNS[stream]
    conv = pacsv.ConvertOptions(include_columns=names, column_types={c: pa.string() for c in names},
                                strings_can_be_null=False)
    return pacsv.ReadOptions(block_size=64 << 20), conv


def build_stream(stream: str, raw_dir: Path, out_root: Path, rss=lambda: 0.0, log=print,
                 n_buckets: int | None = None) -> dict:
    spec = C.STREAMS[stream]
    nb = n_buckets or spec["buckets"]
    src = raw_dir / spec["file"]
    t0 = time.time()
    stage = out_root / f"_staging_{stream}"
    final_dir = out_root / stream
    for d in (stage, final_dir):
        if d.exists():
            shutil.rmtree(d)
    stage.mkdir(parents=True)
    ropt, copt = _read_options(stream)
    reader = pacsv.open_csv(src, read_options=ropt, convert_options=copt)
    writers: dict[int, pq.ParquetWriter] = {}
    errors: dict = {}
    rows_read, peak, offset, bucket_cache = 0, rss(), 0, {}
    for batch in reader:
        rows_read += batch.num_rows
        tbl = transform_batch(stream, batch, offset, errors)
        offset += batch.num_rows
        if tbl.num_rows:
            users = tbl["user"]
            if nb == 1:
                parts = {0: tbl}
            else:
                for u in pc.unique(users).to_pylist():
                    if u not in bucket_cache:
                        bucket_cache[u] = bucket_of(u, nb)
                keys = pa.array([bucket_cache[u] for u in users.to_pylist()], pa.int16())
                parts = {int(b): tbl.filter(pc.equal(keys, b)) for b in pc.unique(keys).to_pylist()}
            for b, part in parts.items():
                if b not in writers:
                    writers[b] = pq.ParquetWriter(stage / f"b{b:02d}.parquet", part.schema, compression="zstd")
                writers[b].write_table(part)
        peak = max(peak, rss())
        if rows_read % 5_000_000 < batch.num_rows:
            log(f"  {stream}: {rows_read:,} rows read, {time.time() - t0:.0f}s, rss {rss():.0f} MB")
    for w in writers.values():
        w.close()

    # finalize: per bucket dedupe -> sort -> write row-grouped file
    final_dir.mkdir(parents=True)
    files, id_hashes, dup_exact, dup_conflict, n_rows = [], [], 0, 0, 0
    cov_parts, ts_min, ts_max, users_all = [], None, None, set()
    for b in range(nb):
        sp = stage / f"b{b:02d}.parquet"
        if not sp.exists():
            continue
        tbl = pq.read_table(sp)
        ids = tbl["source_event_id"].to_pandas()
        dmask = ids.duplicated(keep="first")
        if dmask.any():
            df = tbl.to_pandas()
            for _, g in df[ids.isin(ids[dmask])].groupby("source_event_id"):
                body = g.drop(columns=["source_row"]).astype(str)
                same = (body.nunique(dropna=False) <= 1).all()
                dup_exact += (len(g) - 1) if same else 0
                dup_conflict += 0 if same else (len(g) - 1)
            tbl = tbl.filter(pa.array(~dmask.to_numpy()))
            ids = ids[~dmask]
        id_hashes.append(pd.util.hash_pandas_object(ids, index=False).to_numpy())
        tbl = tbl.sort_by([("user", "ascending"), ("ts", "ascending"), ("source_row", "ascending")])
        for c in ("user", "pc", "action"):
            i = tbl.schema.get_field_index(c)
            tbl = tbl.set_column(i, c, pc.dictionary_encode(tbl[c]))
        fp = bucket_file(stream, b, out_root)
        pq.write_table(tbl, fp, compression="zstd", row_group_size=65536, write_statistics=True)
        n_rows += tbl.num_rows
        lo, hi = pc.min_max(tbl["ts"]).values()
        ts_min = lo.as_py() if ts_min is None else min(ts_min, lo.as_py())
        ts_max = hi.as_py() if ts_max is None else max(ts_max, hi.as_py())
        df = tbl.select(["user", "ts"]).to_pandas()
        df["user"] = df["user"].astype(str)
        df["day"] = df["ts"].dt.normalize()
        cov = df.groupby("user").agg(first_ts=("ts", "min"), last_ts=("ts", "max"), n_events=("ts", "size"),
                                     n_days=("day", "nunique")).reset_index()
        cov["stream"] = stream
        cov_parts.append(cov)
        users_all.update(cov["user"].tolist())
        files.append({"path": str(fp.relative_to(out_root)).replace("\\", "/"), "rows": tbl.num_rows,
                      "bytes": fp.stat().st_size, "row_groups": pq.ParquetFile(fp).num_row_groups})
        del tbl, df
        peak = max(peak, rss())
    shutil.rmtree(stage)
    allh = np.concatenate(id_hashes) if id_hashes else np.array([], dtype="uint64")
    cross = int(len(allh) - len(np.unique(allh)))
    coverage = pd.concat(cov_parts, ignore_index=True) if cov_parts else pd.DataFrame()
    return {
        "status": "complete",
        "input": {"file": spec["file"], **fingerprint(src)},
        "buckets": nb,
        "rows_read": rows_read,
        "rows_indexed": n_rows,
        "invalid_timestamp_rows": errors.get("invalid_timestamp_rows", 0),
        "missing_user_rows": errors.get("missing_user_rows", 0),
        "unknown_action_rows": errors.get("unknown_action_rows", 0),
        "duplicate_id_exact_dropped": dup_exact,
        "duplicate_id_conflicting_dropped": dup_conflict,
        "duplicate_id_across_buckets": cross,
        "error_samples": errors.get("samples", []),
        "ts_min": str(ts_min), "ts_max": str(ts_max), "n_users": len(users_all),
        "files": files, "bytes": sum(f["bytes"] for f in files),
        "sec": round(time.time() - t0, 1), "peak_rss_mb": round(peak, 1),
        "_coverage": coverage,
    }


def load_manifest(root: Path | None = None) -> dict:
    p = (root or C.EVENT_INDEX_DIR) / "manifest.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def save_manifest(m: dict, root: Path | None = None) -> None:
    p = (root or C.EVENT_INDEX_DIR) / "manifest.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(m, indent=2, default=str), encoding="utf-8")
    os.replace(tmp, p)


def stream_is_current(m: dict, stream: str, raw_dir: Path) -> bool:
    e = (m.get("streams") or {}).get(stream)
    if not e or e.get("status") != "complete" or m.get("index_version") != C.INDEX_VERSION \
            or m.get("normalization_version") != C.NORMALIZATION_VERSION:
        return False
    return e["input"] == {"file": C.STREAMS[stream]["file"], **fingerprint(raw_dir / C.STREAMS[stream]["file"])}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
