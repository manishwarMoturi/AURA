"""
Authorised entry point for on-demand investigations over the LOCAL event index.

The Parquet event index, the in-process timeline cache and raw-evidence resolution sit outside
Supabase RLS, so this service enforces the same rules in the application layer, reusing
backend.core.access.AccessContext (the mirror of 003_security_policies.sql):

  * investigate()       roles analyst / senior_analyst / admin / service, with the source dataset in the
                        caller's allowed datasets. Auditors are refused: they review audit records,
                        not employee activity.
  * timeline cache      authorisation is checked BEFORE any cache lookup; a cache hit never bypasses it.
                        Keys include dataset, employee, mode, window and every version.
  * resolve_evidence()  roles senior_analyst / admin / service only, and only for a reference that belongs
                        to a timeline built in this service for the same employee (no arbitrary lookups,
                        no cross-employee resolution). It returns the normalized indexed event, never raw
                        CSV text.
  * every call (allowed or denied) is appended to a local, hash-chained JSONL audit file. The chain makes
    edits detectable on verification; it is not tamper-proof against someone with file-system access.

EventStore, TimelineBuilder and the mappers are backend internals and must not be exposed to API callers
directly.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from collections import OrderedDict
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from backend.core.access import AccessContext, AccessDenied
from backend.services.timeline import configuration as C

TIMELINE_ROLES = ("analyst", "senior_analyst", "admin", "service")
EVIDENCE_ROLES = ("senior_analyst", "admin", "service")
EMPLOYEE_RX = re.compile(r"^[A-Z]{3}\d{4}$")
REF_RX = re.compile(r"^(logon|device|file|email|http):[{}A-Za-z0-9-]{1,64}$")
DEFAULT_AUDIT = C.PROJECT_ROOT / "data" / "processed" / "investigation_audit" / "audit.jsonl"


class LocalAuditLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _last_hash(self) -> str:
        if not self.path.exists():
            return "0" * 64
        last = None
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = line
        return json.loads(last)["hash"] if last else "0" * 64

    def append(self, entry: dict) -> dict:
        with self._lock:
            rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), **entry,
                   "prev_hash": self._last_hash()}
            rec["hash"] = hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode()).hexdigest()
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, default=str) + "\n")
            return rec

    def verify(self) -> dict:
        prev, n = "0" * 64, 0
        if not self.path.exists():
            return {"ok": True, "entries": 0}
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                rec = json.loads(line)
                h = rec.pop("hash")
                if rec["prev_hash"] != prev or hashlib.sha256(
                        json.dumps(rec, sort_keys=True, default=str).encode()).hexdigest() != h:
                    return {"ok": False, "entries": n, "broken_at": n}
                prev, n = h, n + 1
        return {"ok": True, "entries": n}


class InvestigationService:
    def __init__(self, builder=None, mapper=None, recommender=None, audit_path: Path | None = None,
                 cache_size: int = 64):
        if builder is None:
            from backend.services.timeline.timeline_builder import TimelineBuilder
            builder = TimelineBuilder()
        if mapper is None:
            from backend.services.frameworks.attack_mapper import AttackMapper
            mapper = AttackMapper()
        if recommender is None:
            from backend.services.frameworks.nist_recommender import NistRecommender
            recommender = NistRecommender()
        self.builder, self.mapper, self.recommender = builder, mapper, recommender
        self.audit = LocalAuditLog(audit_path or DEFAULT_AUDIT)
        self.cache: OrderedDict = OrderedDict()
        self.cache_size = cache_size
        self.stats = {"cache_hits": 0, "cache_misses": 0, "denied": 0}

    # ------------------------------------------------------------------
    def _deny(self, ctx, action, reason, **kw):
        self.stats["denied"] += 1
        self.audit.append({"actor": ctx.audit_actor if isinstance(ctx, AccessContext) else "unknown",
                           "action": action, "outcome": "denied", "reason": reason, **kw})
        raise AccessDenied(reason)

    def _authorise(self, ctx, action, roles, **kw):
        if not isinstance(ctx, AccessContext):
            self._deny(ctx, action, "no_access_context", **kw)
        if ctx.role not in roles:
            self._deny(ctx, action, f"role_{ctx.role}_not_permitted", **kw)
        if not ctx.can_access_dataset(C.SOURCE_DATASET):
            self._deny(ctx, action, "dataset_not_authorised", **kw)

    # ------------------------------------------------------------------
    def investigate(self, ctx: AccessContext, employee: str, assessed: date, mode: str = "detection_time",
                    before: int = C.DEFAULT_WINDOW_DAYS_BEFORE, after: int = C.DEFAULT_WINDOW_DAYS_AFTER,
                    alert_open: bool = False) -> dict:
        kw = {"employee": employee, "date": str(assessed), "mode": mode, "before": before, "after": after}
        self._authorise(ctx, "investigate", TIMELINE_ROLES, **kw)        # always BEFORE the cache
        if not isinstance(employee, str) or not EMPLOYEE_RX.match(employee):
            self._deny(ctx, "investigate", "invalid_employee_id", **kw)
        key = (C.SOURCE_DATASET, employee, str(assessed), mode, before, after, bool(alert_open),
               json.dumps(self.builder.versions(), sort_keys=True), self.mapper.__class__.__module__)
        hit = key in self.cache
        if hit:
            self.cache.move_to_end(key)
            entry = self.cache[key]
            self.stats["cache_hits"] += 1
        else:
            self.stats["cache_misses"] += 1
            tl = self.builder.build(employee, assessed, mode, before, after)
            ms = self.mapper.map(tl)
            recs = self.recommender.recommend(tl, ms, alert_open=alert_open)
            entry = {"timeline": tl, "mappings": ms, "recommendations": recs, "employee": employee,
                     "refs": {r for i in tl.items for r in i.refs} | {r for p in tl.patterns for r in p.refs}}
            self.cache[key] = entry
            while len(self.cache) > self.cache_size:
                self.cache.popitem(last=False)
        self.audit.append({"actor": ctx.audit_actor, "action": "investigate", "outcome": "allowed",
                           "cache_hit": hit, "timeline_key": entry["timeline"].timeline_key, **kw})
        return {k: entry[k] for k in ("timeline", "mappings", "recommendations")}

    def resolve_evidence(self, ctx: AccessContext, employee: str, timeline_key: str, ref: str) -> dict:
        kw = {"employee": employee, "timeline_key": timeline_key, "ref": ref}
        self._authorise(ctx, "resolve_evidence", EVIDENCE_ROLES, **kw)
        if not isinstance(ref, str) or not REF_RX.match(ref):
            self._deny(ctx, "resolve_evidence", "invalid_reference", **kw)
        entry = next((e for e in self.cache.values() if e["timeline"].timeline_key == timeline_key), None)
        if entry is None:
            self._deny(ctx, "resolve_evidence", "timeline_not_built_in_this_service", **kw)
        if entry["employee"] != employee:
            self._deny(ctx, "resolve_evidence", "employee_mismatch", **kw)
        if ref not in entry["refs"]:
            self._deny(ctx, "resolve_evidence", "reference_not_in_timeline", **kw)
        tl = entry["timeline"]
        start = datetime.combine(tl.window_start, datetime.min.time()).replace()
        from datetime import timedelta
        events = self.builder.store.query(employee, start - timedelta(hours=24), tl.cutoff)
        ev = next((e for e in events if e.ref == ref), None)
        if ev is None or ev.employee_id != employee:
            self._deny(ctx, "resolve_evidence", "reference_not_found_for_employee", **kw)
        self.audit.append({"actor": ctx.audit_actor, "action": "resolve_evidence", "outcome": "allowed", **kw})
        return {"ref": ev.ref, "source_stream": ev.source_stream, "source_event_id": ev.source_event_id,
                "source_row": ev.source_row, "timestamp": ev.timestamp.isoformat(), "computer_id": ev.computer_id,
                "event_type": ev.event_type, "action": ev.action, "source": ev.source,
                "destination": ev.destination, "metadata": ev.metadata,
                "normalization_version": ev.normalization_version, "warnings": list(ev.data_quality_warnings)}
