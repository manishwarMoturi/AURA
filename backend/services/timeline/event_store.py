"""
EventStore: employee + time-range queries over the Parquet event index.

One file per stream is opened per query (the employee's hash bucket); row
groups are pruned on the sorted `user` column and on `ts`, so a ±3-day query
reads a few 64k-row groups instead of the raw CSVs. Results are returned as
NormalizedEvent objects in a stable order:
    (timestamp, stream order logon<device<file<email<http, source row)
Equal timestamps therefore always sort the same way.

The store never reads datasets/answers and has no access to ground truth.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime
from pathlib import Path

import pandas as pd
import pyarrow.dataset as pads

from backend.services.timeline import configuration as C
from backend.services.timeline.contracts import NormalizedEvent
from backend.services.timeline.indexer import bucket_file, bucket_of

STREAM_ORDER = {"logon": 0, "device": 1, "file": 2, "email": 3, "http": 4}


class IndexNotBuilt(RuntimeError):
    pass


class EventStore:
    def __init__(self, root: Path | None = None):
        self.root = root or C.EVENT_INDEX_DIR
        mp = self.root / "manifest.json"
        if not mp.exists():
            raise IndexNotBuilt(f"event index not built at {self.root} (run scripts/build_event_index.py)")
        self.manifest = json.loads(mp.read_text(encoding="utf-8"))
        if self.manifest.get("index_version") != C.INDEX_VERSION:
            raise IndexNotBuilt(f"index version {self.manifest.get('index_version')} != {C.INDEX_VERSION}")
        self.available = {s for s, e in (self.manifest.get("streams") or {}).items() if e.get("status") == "complete"}
        self._ds: dict[Path, pads.Dataset] = {}
        self._cov = None
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    def _dataset(self, path: Path) -> pads.Dataset:
        with self._lock:
            if path not in self._ds:
                self._ds[path] = pads.dataset(path, format="parquet")
            return self._ds[path]

    def stream_range(self, stream: str) -> tuple[datetime, datetime] | None:
        e = (self.manifest.get("streams") or {}).get(stream)
        if not e or e.get("status") != "complete":
            return None
        return pd.Timestamp(e["ts_min"]).to_pydatetime(), pd.Timestamp(e["ts_max"]).to_pydatetime()

    def coverage(self, employee: str) -> dict:
        """Per stream: first/last observed event for this employee (None if never observed)."""
        if self._cov is None:
            parts = []
            for s in sorted(self.available):
                p = self.root / "coverage" / f"{s}.parquet"
                if p.exists():
                    parts.append(pd.read_parquet(p))
            self._cov = pd.concat(parts, ignore_index=True) if parts else pd.DataFrame(
                columns=["user", "stream", "first_ts", "last_ts", "n_events", "n_days"])
        sub = self._cov[self._cov["user"] == employee]
        out = {s: None for s in C.STREAMS}
        for r in sub.itertuples(index=False):
            out[r.stream] = {"first_ts": r.first_ts.to_pydatetime(), "last_ts": r.last_ts.to_pydatetime(),
                             "n_events": int(r.n_events), "n_days": int(r.n_days)}
        return out

    # ------------------------------------------------------------------
    def query_frame(self, employee: str, start: datetime, end: datetime, streams=None) -> dict[str, pd.DataFrame]:
        """Raw typed rows per stream with start <= ts < end (local use only)."""
        out = {}
        for s in streams or C.STREAMS:
            if s not in self.available:
                continue
            nb = self.manifest["streams"][s]["buckets"]
            fp = bucket_file(s, bucket_of(employee, nb), self.root)
            if not fp.exists():
                out[s] = pd.DataFrame()
                continue
            f = (pads.field("user") == employee) & (pads.field("ts") >= pd.Timestamp(start)) & \
                (pads.field("ts") < pd.Timestamp(end))
            df = self._dataset(fp).to_table(filter=f).to_pandas()
            for c in ("user", "pc", "action"):
                if c in df:
                    df[c] = df[c].astype(object)
            out[s] = df
        return out

    def query(self, employee: str, start: datetime, end: datetime, streams=None) -> list[NormalizedEvent]:
        frames = self.query_frame(employee, start, end, streams)
        events = []
        for s, df in frames.items():
            for r in df.to_dict("records"):
                events.append(to_event(s, r))
        events.sort(key=lambda e: (e.timestamp, STREAM_ORDER[e.source_stream], e.source_row))
        return events


# ----------------------------------------------------------------------------
def _none(v):
    if v is None:
        return None
    try:
        if pd.isna(v):
            return None
    except (TypeError, ValueError):
        pass
    return v


def to_event(stream: str, r: dict) -> NormalizedEvent:
    """Index row -> common typed event. Unknown values stay explicit None."""
    warnings = []
    pc_id = _none(r.get("pc"))
    if pc_id is None:
        warnings.append("computer_id_missing")
    meta, source, dest = {}, None, None
    if stream == "logon":
        event_type = "logon"
    elif stream == "device":
        event_type = "device"
        meta = {"device_identifier": None}          # the source provides none
    elif stream == "file":
        event_type = "file"
        dest = "removable_media"                     # documented meaning of every file.csv row
        meta = {"extension": _none(r.get("extension")), "extension_class": _none(r.get("extension_class")),
                "file_name": None, "content_observed": False}
    elif stream == "email":
        event_type = "email"
        att, size = _none(r.get("attachments")), _none(r.get("size_bytes"))
        if att is None:
            warnings.append("attachment_count_unknown")
        source = "internal_address" if bool(r.get("sender_internal")) else "non_internal_address"
        ext = _none(r.get("external_domains"))
        meta = {"n_to": int(r.get("n_to") or 0), "n_cc": int(r.get("n_cc") or 0), "n_bcc": int(r.get("n_bcc") or 0),
                "n_recipients": int(r.get("n_recipients") or 0),
                "n_external_recipients": int(r.get("n_external_recipients") or 0),
                "external_domains": tuple(ext.split(";")) if ext else (),   # local only, never persisted/sent
                "attachments": int(att) if att is not None else None,
                "size_bytes": int(size) if size is not None else None, "content_observed": False}
    elif stream == "http":
        event_type = "http"
        dest = _none(r.get("domain"))                # local only, never persisted/sent
        meta = {"categories": tuple(c for c in ("job_site", "leak_site", "cloud_storage") if r.get(f"cat_{c}")),
                "url_path_kept": False, "upload_observed": False}
    else:
        raise ValueError(stream)
    ts = r["ts"]
    ts = ts.to_pydatetime() if hasattr(ts, "to_pydatetime") else ts
    return NormalizedEvent(
        source_dataset=C.SOURCE_DATASET, source_stream=stream, source_event_id=str(r["source_event_id"]),
        source_row=int(r["source_row"]), employee_id=str(r["user"]), timestamp=ts, computer_id=pc_id,
        event_type=event_type, action=str(r["action"]), source=source, destination=dest, metadata=meta,
        provenance={"file": C.STREAMS[stream]["file"], "row": int(r["source_row"]), "index": C.INDEX_VERSION},
        normalization_version=C.NORMALIZATION_VERSION, data_quality_warnings=tuple(warnings))
