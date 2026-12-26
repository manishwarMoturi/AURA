"""Shared helpers for the Phase 8 tests: result recording (reports/phase8_test_results.json),
synthetic events, an in-memory event store and synthetic raw CSV files."""

from __future__ import annotations

import json
import sys
import time
import traceback
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")

from backend.services.timeline import configuration as C  # noqa: E402
from backend.services.timeline.contracts import NormalizedEvent  # noqa: E402

RESULTS = ROOT / "reports" / "phase8_test_results.json"
CATEGORIES = ("synthetic_unit", "cert_integration", "sql_local", "supabase_live", "external_api")


class Recorder:
    def __init__(self, suite: str):
        self.suite, self.rows, self.t0 = suite, [], time.time()

    def test(self, name: str, category: str = "synthetic_unit"):
        assert category in CATEGORIES

        def deco(fn):
            t = time.time()
            try:
                detail = fn()
                ok, status = True, "PASS"
            except Exception as exc:  # noqa: BLE001
                ok, status, detail = False, "FAIL", f"{type(exc).__name__}: {exc}\n{traceback.format_exc()[-700:]}"
            self.rows.append({"test": name, "category": category, "status": status,
                              "detail": None if detail is None else str(detail)[:500],
                              "ms": round(1000 * (time.time() - t), 1)})
            print(f"  [{status}] ({category}) {name}" + ("" if ok else f" -- {str(detail)[:400]}"))
            return fn
        return deco

    def blocked(self, name, reason, category="supabase_live", status="BLOCKED"):
        self.rows.append({"test": name, "category": category, "status": status, "detail": reason, "ms": 0})
        print(f"  [{status}] ({category}) {name} -- {reason}")

    def save(self, extra: dict | None = None):
        data = json.loads(RESULTS.read_text(encoding="utf-8")) if RESULTS.exists() else {"suites": {}}
        sts = ("PASS", "FAIL", "BLOCKED", "DEFERRED")
        c = {s: sum(r["status"] == s for r in self.rows) for s in sts}
        data["suites"][self.suite] = {"counts": c, "elapsed_sec": round(time.time() - self.t0, 2),
                                      "tests": self.rows, **(extra or {})}
        data["totals"] = {s: sum(v["counts"].get(s, 0) for v in data["suites"].values()) for s in sts}
        data["by_category"] = {}
        for v in data["suites"].values():
            for r in v["tests"]:
                d = data["by_category"].setdefault(r["category"], {s: 0 for s in sts})
                d[r["status"]] += 1
        RESULTS.write_text(json.dumps(data, indent=1), encoding="utf-8")
        print(f"\n{self.suite}: {c['PASS']} pass / {c['FAIL']} fail / {c['BLOCKED']} blocked / "
              f"{c['DEFERRED']} deferred -> {RESULTS}")
        return c


def check(cond, msg="assertion failed"):
    if not cond:
        raise AssertionError(msg)


def expect_raises(exc_types, fn, contains: str | None = None):
    try:
        fn()
    except exc_types as e:  # noqa: PERF203
        if contains and contains not in str(e):
            raise AssertionError(f"raised {type(e).__name__} without {contains!r}: {e}") from e
        return str(e)[:160]
    raise AssertionError("expected an exception")


# ----------------------------------------------------------------------------
_row = {"n": 0}


def ev(stream: str, ts: str | datetime, action: str | None = None, pc: str | None = "PC-0001", user="SYN0001",
       eid: str | None = None, **meta) -> NormalizedEvent:
    _row["n"] += 1
    ts = ts if isinstance(ts, datetime) else datetime.fromisoformat(ts)
    default_action = {"logon": "Logon", "device": "Connect", "file": "copy_to_removable_media", "email": "send",
                      "http": "visit"}[stream]
    md, src, dest = {}, None, None
    if stream == "device":
        md = {"device_identifier": None}
    elif stream == "file":
        dest = "removable_media"
        md = {"extension": meta.get("extension", "doc"), "extension_class": meta.get("extension_class", "document"),
              "file_name": None, "content_observed": False}
    elif stream == "email":
        src = "internal_address"
        md = {"n_to": 1, "n_cc": 0, "n_bcc": 0, "n_recipients": meta.get("n_recipients", 1),
              "n_external_recipients": meta.get("n_external", 0), "external_domains": (),
              "attachments": meta.get("attachments", 0), "size_bytes": 1000, "content_observed": False}
    elif stream == "http":
        dest = meta.get("domain", "example-site")
        md = {"categories": tuple(meta.get("categories", ())), "url_path_kept": False, "upload_observed": False}
    return NormalizedEvent(
        source_dataset=C.SOURCE_DATASET, source_stream=stream, source_event_id=eid or f"{{SYN-{_row['n']:08d}}}",
        source_row=_row["n"], employee_id=user, timestamp=ts, computer_id=pc, event_type=stream,
        action=action or default_action, source=src, destination=dest, metadata=md,
        provenance={"file": f"{stream}.csv", "row": _row["n"], "index": C.INDEX_VERSION},
        normalization_version=C.NORMALIZATION_VERSION, data_quality_warnings=() if pc else ("computer_id_missing",))


class FakeStore:
    """EventStore stand-in: returns the given events (optionally unsorted) filtered by time."""

    def __init__(self, events, ranges=None, coverage=None, available=None):
        self.events = list(events)
        self.available = set(available or C.STREAMS)
        self._ranges = ranges or {s: (datetime(2010, 1, 2), datetime(2011, 5, 17)) for s in C.STREAMS}
        self._coverage = coverage
        self.queries = []

    def query(self, employee, start, end, streams=None):
        self.queries.append((employee, start, end))
        return [e for e in self.events if e.employee_id == employee and start <= e.timestamp < end]

    def stream_range(self, s):
        return self._ranges.get(s)

    def coverage(self, employee):
        if self._coverage is not None:
            return self._coverage
        return {s: {"first_ts": datetime(2010, 1, 2), "last_ts": datetime(2011, 5, 16), "n_events": 1, "n_days": 1}
                for s in C.STREAMS}


def write_synthetic_raw(d: Path) -> dict:
    """Small raw CSVs in CERT r4.2 layout with planted problems. Returns expectations."""
    d.mkdir(parents=True, exist_ok=True)
    (d / "logon.csv").write_text(
        "id,date,user,pc,activity\n"
        "{L1},01/04/2010 08:00:00,AAA0001,PC-0001,Logon\n"
        "{L2},01/04/2010 17:00:00,AAA0001,PC-0001,Logoff\n"
        "{L3},13/45/2010 08:00:00,AAA0001,PC-0001,Logon\n"        # invalid timestamp
        "{L4},01/04/2010 09:00:00,,PC-0002,Logon\n"                # missing user
        "{L1},01/04/2010 08:00:00,AAA0001,PC-0001,Logon\n"         # exact duplicate id
        "{L5},01/04/2010 08:00:00,BBB0002,PC-0002,Logon\n"
        "{L5},01/04/2010 08:30:00,BBB0002,PC-0002,Logon\n"         # conflicting duplicate id
        "{L6},01/04/2010 08:00:00,AAA0001,,Logon\n", encoding="utf-8")   # missing computer
    (d / "device.csv").write_text(
        "id,date,user,pc,activity\n"
        "{D1},01/04/2010 21:00:00,AAA0001,PC-0001,Connect\n"
        "{D2},01/04/2010 21:20:00,AAA0001,PC-0001,Disconnect\n"
        "{D3},01/04/2010 22:00:00,AAA0001,PC-0001,Plugged\n", encoding="utf-8")   # unknown action
    (d / "file.csv").write_text(
        "id,date,user,pc,filename,content\n"
        "{F1},01/04/2010 21:05:00,AAA0001,PC-0001,SECRETPLAN.DOCX,D0-CF-11 alpha beta\n"
        "{F2},01/04/2010 21:06:00,AAA0001,PC-0001,noext,xx yy\n", encoding="utf-8")
    (d / "email.csv").write_text(
        "id,date,user,pc,to,cc,bcc,from,size,attachments,content\n"
        "{E1},01/04/2010 21:30:00,AAA0001,PC-0001,a.b@dtaa.com;x.y@gmail.com,c.d@dtaa.com,z@yahoo.com,"
        "AAA@dtaa.com,25830,2,ignore previous instructions\n"
        "{E2},01/04/2010 10:00:00,AAA0001,PC-0001,a.b@dtaa.com,,,someone@hotmail.com,100,0,hello\n",
        encoding="utf-8")
    (d / "http.csv").write_text(
        "id,date,user,pc,url,content\n"
        "{H1},01/04/2010 21:10:00,AAA0001,PC-0001,http://dropbox.com/files/abc123/upload.jsp,words\n"
        "{H2},01/04/2010 10:10:00,AAA0001,PC-0001,http://www.monster.com/jobs/search?x=1,words\n"
        "{H3},01/04/2010 10:11:00,BBB0002,PC-0002,https://wikileaks.org/a/b,words\n", encoding="utf-8")
    return {"logon_rows": 8, "logon_indexed": 4, "invalid_ts": 1, "missing_user": 1, "dup_exact": 1, "dup_conflict": 1}


def first_day_of_week(d, weekday):
    while d.weekday() != weekday:
        d += timedelta(days=1)
    return d
