"""
Timeline / framework persistence (migration 006).

to_rows() turns a Timeline + AttackMappings + Recommendations into the three
row types of migration 006. Stored content is bounded and sanitised: items
keep typed counts/flags, computer ids and local source refs (stream:event_id);
no URLs, domains, email addresses, file names or content exist in a Timeline
to begin with, and validate_*() re-checks this (mirroring the DB constraints)
before anything is sent.

Two stores share one interface (insert-if-absent on the 006 unique keys;
rows are immutable, there is no update or delete method):
  SupabaseTimelineStore  - live tables (requires migration 006 to be deployed)
  LocalTimelineStore     - in-memory emulation of the 006 constraints for tests
Neither store touches risk_assessments, alerts or agent_results.
"""

from __future__ import annotations

import copy
import re
import uuid
from datetime import date, datetime, timedelta

from backend.services.frameworks.attack_knowledge_base import ATTACK_SHA256
from backend.services.frameworks.contracts import FORBIDDEN_ACTION_PATTERNS

UNIQUE = {
    "investigation_timelines": ("employee_id", "activity_date", "mode", "window_start", "window_end", "cutoff",
                                "normalization_version", "builder_version", "sequence_rules_version"),
    "attack_mappings": ("timeline_id", "technique_id", "mapping_rule_id", "mapping_rule_version",
                        "mapping_table_version"),
    "security_recommendations": ("timeline_id", "recommendation_id", "framework", "control_id", "rule_version",
                                 "kb_version"),
}
URL_OR_ADDRESS = re.compile(r"(?i)(https?://|www\.|[a-z0-9._%+-]+@[a-z0-9-]+\.[a-z0-9.-]+)")
_ACTIONS = re.compile(r"(?i)(terminat|dismiss|disciplin|\bfire[ds]?\b|punish|suspend|sanction|revok|surveil|covert|"
                      r"confiscat|interrogat)")
MAX_ITEMS = 5000


class TimelinePersistenceError(ValueError):
    pass


def _iso(v):
    return v.isoformat() if isinstance(v, (date, datetime)) else v


def _item_row(i) -> dict:
    return {"item_id": i.item_id, "kind": i.kind, "start": _iso(i.start), "end": _iso(i.end),
            "computer_id": i.computer_id, "relation": i.relation, "phase": i.phase, "after_hours": i.after_hours,
            "weekend": i.weekend, "crosses_midnight": i.crosses_midnight,
            "summary": {k: (list(v) if isinstance(v, tuple) else v) for k, v in i.summary.items()},
            "refs": list(i.refs), "n_refs_total": i.n_refs_total, "warnings": list(i.warnings),
            "post_assessment_context": i.post_assessment_context}


def _pattern_row(p) -> dict:
    return {"pattern_id": p.pattern_id, "pattern_version": p.pattern_version, "description": p.description,
            "start": _iso(p.start), "end": _iso(p.end), "item_ids": list(p.item_ids), "refs": list(p.refs),
            "parameters": p.parameters, "matched_conditions": list(p.matched_conditions),
            "missing_conditions": list(p.missing_conditions), "relation": p.relation,
            "limitations": list(p.limitations), "phase": p.phase, "post_assessment_context": p.post_assessment_context}


def to_rows(tl, mappings, recs, employee_id: str, risk_assessment_id: str | None = None,
            alert_id: str | None = None) -> tuple[dict, list[dict], list[dict]]:
    tid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"aura:timeline:{tl.timeline_key}:{employee_id}"))
    trow = {
        "id": tid, "employee_id": employee_id, "source_dataset": tl.source_dataset,
        "activity_date": tl.assessed_date.isoformat(), "risk_assessment_id": risk_assessment_id, "alert_id": alert_id,
        "mode": tl.mode, "window_start": tl.window_start.isoformat(), "window_end": tl.window_end.isoformat(),
        "cutoff": tl.cutoff.isoformat(), "normalization_version": tl.versions["normalization"],
        "index_version": tl.versions["index"], "builder_version": tl.versions["builder"],
        "sequence_rules_version": tl.versions["sequence_rules"], "url_category_version": tl.versions["url_categories"],
        "timeline_key": tl.timeline_key, "items": [_item_row(i) for i in tl.items],
        "patterns": [_pattern_row(p) for p in tl.patterns], "stats": tl.stats, "warnings": list(tl.warnings),
        "n_items": len(tl.items), "disclaimer": tl.disclaimer, "latency_ms": tl.latency_ms,
    }
    mrows = [{"timeline_id": tid, "employee_id": employee_id, "technique_id": m.technique_id,
              "technique_name": m.technique_name, "tactics": list(m.tactics), "attack_version": m.attack_version,
              "framework_source_sha256": ATTACK_SHA256, "mapping_rule_id": m.rule_id,
              "mapping_rule_version": m.rule_version, "mapping_table_version": m.mapping_table_version,
              "status": m.status, "evidence_strength": m.evidence_strength,
              "supporting_patterns": list(m.supporting_patterns), "event_refs": list(m.event_refs),
              "observed_behavior": list(m.observed_behavior), "required_unobserved": list(m.required_unobserved),
              "limitations": list(m.limitations), "reference_url": m.reference_url, "phase": m.phase,
              "post_assessment_context": m.post_assessment_context, "disclaimer": m.disclaimer} for m in mappings]
    rrows = [{"timeline_id": tid, "employee_id": employee_id, "recommendation_id": r.recommendation_id,
              "rule_version": r.rule_version, "kb_version": r.kb_version, "framework": r.framework,
              "framework_version": r.framework_version, "control_id": r.control_id, "official_text": r.official_text,
              "trigger": r.trigger, "explanation": r.explanation, "organizational_action": r.organizational_action,
              "source_url": r.source_url, "limitations": list(r.limitations), "disclaimer": r.disclaimer}
             for r in recs]
    validate_timeline_row(trow)
    for m in mrows:
        validate_mapping_row(m)
    for r in rrows:
        validate_recommendation_row(r)
    return trow, mrows, rrows


# ----------------------------------------------------------------------------
# validation mirroring migration 006 (defence in depth; the DB enforces it too)
# ----------------------------------------------------------------------------
def validate_timeline_row(r: dict) -> None:
    import json
    d, ws, we = (date.fromisoformat(r[k]) for k in ("activity_date", "window_start", "window_end"))
    if r["mode"] not in ("detection_time", "retrospective"):
        raise TimelinePersistenceError("mode")
    if not ws <= d <= we:
        raise TimelinePersistenceError("it_window_contains_day")
    if (we - ws).days + 1 > 30:
        raise TimelinePersistenceError("it_window_span")
    if r["mode"] == "detection_time" and we != d:
        raise TimelinePersistenceError("it_detection_time_no_future")
    if datetime.fromisoformat(r["cutoff"]) != datetime.combine(we + timedelta(days=1), datetime.min.time()):
        raise TimelinePersistenceError("it_cutoff_is_window_end")
    if r["n_items"] != len(r["items"]) or r["n_items"] > MAX_ITEMS:
        raise TimelinePersistenceError("it_items_shape")
    if URL_OR_ADDRESS.search(json.dumps(r["items"]) + json.dumps(r["patterns"])):
        raise TimelinePersistenceError("it_no_urls_or_addresses")
    if not re.fullmatch(r"[0-9a-f]{64}", r["timeline_key"]):
        raise TimelinePersistenceError("timeline_key")


def validate_mapping_row(m: dict) -> None:
    if m["status"] not in ("candidate_mapping", "context_only", "no_mapping"):
        raise TimelinePersistenceError("status")
    if m["evidence_strength"] not in ("none", "weak", "limited", "moderate"):
        raise TimelinePersistenceError("evidence_strength")
    if (m["status"] == "no_mapping") != (m["evidence_strength"] == "none"):
        raise TimelinePersistenceError("am_strength_status")
    if m["status"] != "no_mapping" and not m["supporting_patterns"]:
        raise TimelinePersistenceError("am_mapping_needs_pattern")
    if m["post_assessment_context"] and m["phase"] != "after":
        raise TimelinePersistenceError("am_post_assessment_phase")
    if not re.fullmatch(r"T\d{4}(\.\d{3})?", m["technique_id"]):
        raise TimelinePersistenceError("technique_id")
    if not re.fullmatch(r"https://attack\.mitre\.org/techniques/T\d{4}(/\d{3})?/?", m["reference_url"]):
        raise TimelinePersistenceError("reference_url")


def validate_recommendation_row(r: dict) -> None:
    if _ACTIONS.search(r["organizational_action"] + " " + r["explanation"]):
        raise TimelinePersistenceError("sr_no_employment_actions")
    for p in FORBIDDEN_ACTION_PATTERNS:
        if re.search(p, r["organizational_action"], re.I):
            raise TimelinePersistenceError("forbidden_action")
    if not r["source_url"].startswith("https://doi.org/10.6028/NIST."):
        raise TimelinePersistenceError("source_url")
    if r["trigger"].get("type") not in ("evidence", "data_gap"):
        raise TimelinePersistenceError("sr_trigger_typed")


# ----------------------------------------------------------------------------
class LocalTimelineStore:
    """In-memory emulation of migration 006 (unique keys, consistency FKs, immutability)."""

    def __init__(self, employees: dict, assessments: dict | None = None, alerts: dict | None = None):
        self.employees = employees          # id -> {"source_dataset": ...}
        self.assessments = assessments or {}  # id -> {"employee_id", "activity_date"}
        self.alerts = alerts or {}            # id -> {"employee_id"}
        self.tables = {t: {} for t in UNIQUE}
        self.audit: list[dict] = []

    def _key(self, table, row):
        return tuple(str(row[k]) for k in UNIQUE[table])

    def _ins(self, table, row):
        k = self._key(table, row)
        if k in self.tables[table]:
            return {**copy.deepcopy(self.tables[table][k]), "created": False}
        self.tables[table][k] = copy.deepcopy(row)
        self.audit.append({"action": "insert", "resource_type": table})
        return {**copy.deepcopy(row), "created": True}

    def insert_bundle(self, trow: dict, mrows: list, rrows: list) -> dict:
        validate_timeline_row(trow)
        emp = self.employees.get(trow["employee_id"])
        if emp is None or emp["source_dataset"] != trow["source_dataset"]:
            raise TimelinePersistenceError("it_employee_dataset")
        if trow.get("risk_assessment_id"):
            a = self.assessments.get(trow["risk_assessment_id"])
            if a is None or a["employee_id"] != trow["employee_id"] or str(a["activity_date"]) != trow["activity_date"]:
                raise TimelinePersistenceError("it_assessment_consistent")
        if trow.get("alert_id"):
            a = self.alerts.get(trow["alert_id"])
            if a is None or a["employee_id"] != trow["employee_id"]:
                raise TimelinePersistenceError("it_alert_same_employee")
        t = self._ins("investigation_timelines", trow)
        tid = t["id"]
        made = {"timeline_created": t["created"], "mappings_created": 0, "recommendations_created": 0}
        for m in mrows:
            validate_mapping_row(m)
            if m["timeline_id"] != tid or m["employee_id"] != trow["employee_id"]:
                raise TimelinePersistenceError("am_timeline_same_employee")
            made["mappings_created"] += self._ins("attack_mappings", m)["created"]
        for r in rrows:
            validate_recommendation_row(r)
            if r["timeline_id"] != tid or r["employee_id"] != trow["employee_id"]:
                raise TimelinePersistenceError("sr_timeline_same_employee")
            made["recommendations_created"] += self._ins("security_recommendations", r)["created"]
        return {"timeline_id": tid, **made}

    def counts(self) -> dict:
        return {t: len(v) for t, v in self.tables.items()}


class SupabaseTimelineStore:
    """Live store; requires migration 006. Insert-if-absent via ON CONFLICT DO NOTHING on the 006 keys."""

    def __init__(self, client):
        self.client = client

    def _ins(self, table, rows):
        if not rows:
            return 0
        res = self.client.table(table).upsert(rows, on_conflict=",".join(UNIQUE[table]), ignore_duplicates=True,
                                              returning="representation").execute()
        return len(res.data or [])

    def insert_bundle(self, trow: dict, mrows: list, rrows: list) -> dict:
        validate_timeline_row(trow)
        for m in mrows:
            validate_mapping_row(m)
        for r in rrows:
            validate_recommendation_row(r)
        created = self._ins("investigation_timelines", [trow])
        if not created:      # existing timeline: reuse its id (deterministic uuid5 of the timeline key)
            res = self.client.table("investigation_timelines").select("id").eq("timeline_key", trow["timeline_key"]) \
                .limit(1).execute()
            if not res.data:
                raise TimelinePersistenceError("timeline neither inserted nor found")
            if res.data[0]["id"] != trow["id"]:
                raise TimelinePersistenceError("existing timeline has a different id for the same key")
        return {"timeline_id": trow["id"], "timeline_created": bool(created),
                "mappings_created": self._ins("attack_mappings", mrows),
                "recommendations_created": self._ins("security_recommendations", rrows)}

    def counts(self) -> dict:
        out = {}
        for t in UNIQUE:
            res = self.client.table(t).select("id", count="exact").limit(1).execute()
            out[t] = res.count
        return out
