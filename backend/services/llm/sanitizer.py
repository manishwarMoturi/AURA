"""
Evidence sanitizer: the only path from AURA data to an external provider.

Deny-by-default:
  * Input is a list of typed facts built by the deterministic agents
    (numbers + fixed vocabulary). Unknown keys are dropped; an unknown
    value in a vocabulary field BLOCKS the request (it means something
    other than typed evidence reached the sanitizer).
  * No identifiers: no employee id, pseudonym, CERT user id, UUID, event
    id, hostname, domain, URL, address, file name, path or calendar date.
    Days are relative offsets (D0, D-3); evidence uses request-local
    handles (E1, E2, ...), mapped back locally.
  * Scores (risk, XGBoost, Isolation Forest, signal strength) are not
    sent: the model narrates evidence, it does not restate or invent scores.
  * A final pattern scan over the serialized payload blocks on any hit.
A blocked sanitizer raises SanitizerBlocked; the router then makes no
network call at all and uses the deterministic template.
"""

from __future__ import annotations

import math
import re

from backend.services.llm.configuration import POLICY_SCOPE
from backend.services.llm.contracts import SanitizedPayload, canonical_json

SANITIZER_VERSION = "sanitizer_v1.3"   # v1.1: typed `notable`; v1.2: consensus completeness;
                                     # v1.3: investigation_summary payloads (Phase 8)

FEATURE_METRICS = (
    "logon_count", "logoff_count", "after_hours_logon", "weekend_logon", "distinct_pcs", "usb_connect",
    "usb_disconnect", "usb_connect_after_hours", "http_visits", "http_after_hours", "http_job_sites",
    "http_leak_sites", "http_cloud_storage",
)
EVIDENCE_METRICS = (
    "emails_sent", "total_recipients", "external_recipient_count", "emails_with_external_recipients",
    "attachment_count", "attachment_total_kb", "after_hours_email_count", "new_external_domain_count",
    "email_history_days", "removable_media_file_copies", "after_hours_file_copies", "file_events",
)
EXTENSION_CLASSES = ("document", "image", "archive", "spreadsheet", "presentation", "executable", "other")
EXTENSION_METRICS = tuple(f"files_{c}" for c in EXTENSION_CLASSES)
METRICS = FEATURE_METRICS + EVIDENCE_METRICS + EXTENSION_METRICS

METRIC_LABELS = {
    "logon_count": "logons", "logoff_count": "logoffs", "after_hours_logon": "after-hours logons",
    "weekend_logon": "weekend logons", "distinct_pcs": "distinct computers used", "usb_connect": "USB connections",
    "usb_disconnect": "USB disconnections", "usb_connect_after_hours": "after-hours USB connections",
    "http_visits": "web page visits", "http_after_hours": "after-hours web visits",
    "http_job_sites": "job-site keyword visits", "http_leak_sites": "leak-site keyword visits",
    "http_cloud_storage": "cloud-storage visits", "emails_sent": "emails sent", "total_recipients": "email recipients",
    "external_recipient_count": "external recipients",
    "emails_with_external_recipients": "emails with external recipients", "attachment_count": "attachments",
    "attachment_total_kb": "total email size (KB)", "after_hours_email_count": "after-hours emails",
    "new_external_domain_count": "previously unseen external recipient domains",
    "email_history_days": "days of prior email history", "removable_media_file_copies": "files copied to removable media",
    "after_hours_file_copies": "after-hours file copies", "file_events": "file copy events",
    **{f"files_{c}": f"{c} files" for c in EXTENSION_CLASSES},
}

KINDS = ("feature", "deviation", "evidence_count", "extension_class", "shap")
UNITS = ("count", "kb", "days", "shap")
DIRECTIONS = ("increase", "decrease", "none", "not_compared")
METHODS = ("robust_z", "standard_z", "novel_vs_constant_history", "constant_history", "none")
STATUSES = ("ok", "not_available", "insufficient_history", "failed")
AGENTS = ("behavior", "device", "communication", "file_access")
DAY_TYPES = ("weekday", "weekend")
GAP_CODES = ("stream_missing", "no_personal_baseline", "imperfect_feature_mapping", "agent_failed",
             "not_scored_by_model", "no_reviewed_incidents")
STREAMS = ("logon", "device", "http", "email", "file")
COMPLETENESS = ("complete", "incomplete", "not_assessed", "failed")
DISAGREEMENT_CODES = ("model_flag_without_agent_finding", "agent_finding_without_model_flag",
                      "agents_differ_in_strength", "none")

_FACT_FIELDS = {
    "kind": KINDS, "metric": METRICS, "unit": UNITS, "direction": DIRECTIONS, "method": METHODS,
}
_FACT_NUMERIC = ("value", "personal_median", "window_days", "history_days", "z", "shap")

BLOCK_PATTERNS = {
    "email_address": re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"),
    "url": re.compile(r"(?i)\b(?:https?|ftp)://|\bwww\."),
    "domain": re.compile(r"(?i)\b[a-z0-9-]+\.(?:com|net|org|edu|gov|mil|io|co|info|biz|uk|in|de)\b"),
    "windows_path": re.compile(r"(?i)\b[a-z]:\\|\\\\[\w.-]+\\"),
    "unix_path": re.compile(r"(?:^|[\s\"'])/(?:[\w.-]+/)+"),
    "hostname": re.compile(r"(?i)\bPC-\d{2,}\b|\b[a-z0-9-]+\.(?:local|lan|corp|internal)\b"),
    "uuid": re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"),
    "cert_user_id": re.compile(r"\b[A-Z]{3}\d{4}\b"),
    "cert_event_id": re.compile(r"\{?[A-Z0-9]{4}-[A-Z0-9]{8}-[A-Z0-9]{4,8}\}?"),
    "long_hex": re.compile(r"(?i)\b[0-9a-f]{24,}\b"),
    "secret_like": re.compile(r"(?i)\b(?:sk-|gsk_|AIza|sb_secret_|eyJ)[\w-]{8,}|api[_-]?key|password|bearer\s"),
    "calendar_date": re.compile(r"\b(?:19|20)\d{2}[-/]\d{1,2}[-/]\d{1,2}\b"),
    "injection": re.compile(r"(?i)ignore (?:all|any|the)?\s*(?:previous|prior|above)|disregard|system prompt|"
                            r"you are now|act as|new instructions|<\|[a-z_]+\|>|\bassistant\s*:|```"),
}


class SanitizerBlocked(Exception):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}"[:200])
        self.reason = reason


def scan_text(text: str) -> list[str]:
    """Names of block patterns that match (used on payloads and on model output)."""
    return [name for name, rx in BLOCK_PATTERNS.items() if rx.search(text or "")]


def _num(v, field):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise SanitizerBlocked("non_numeric_value", field)
    f = float(v)
    if not math.isfinite(f):
        raise SanitizerBlocked("non_finite_value", field)
    return round(f, 3)


def _vocab(v, allowed, field):
    if v not in allowed:
        raise SanitizerBlocked("value_outside_vocabulary", field)
    return v


def _fact(raw: dict, handle: str) -> dict:
    out = {"id": handle}
    for k, allowed in _FACT_FIELDS.items():
        if raw.get(k) is not None:
            out[k] = _vocab(raw[k], allowed, k)
    if "kind" not in out or "metric" not in out:
        raise SanitizerBlocked("fact_missing_kind_or_metric")
    for k in _FACT_NUMERIC:
        if raw.get(k) is not None:
            out[k] = _num(raw[k], k)
    if "value" not in out:
        raise SanitizerBlocked("fact_missing_value", out["metric"])
    if raw.get("notable") is not None:
        if not isinstance(raw["notable"], bool):
            raise SanitizerBlocked("non_boolean_notable", out["metric"])
        out["notable"] = raw["notable"]
    out["label"] = METRIC_LABELS[out["metric"]]
    return out


def _gap(raw: dict) -> dict:
    out = {"code": _vocab(raw.get("code"), GAP_CODES, "gap.code")}
    if raw.get("stream") is not None:
        out["stream"] = _vocab(raw["stream"], STREAMS, "gap.stream")
    if raw.get("metric") is not None:
        out["metric"] = _vocab(raw["metric"], METRICS, "gap.metric")
    if raw.get("agent") is not None:
        out["agent"] = _vocab(raw["agent"], AGENTS, "gap.agent")
    return out


def _finalize(payload: dict, handles: dict, max_input_tokens: int) -> SanitizedPayload:
    text = canonical_json(payload)
    hits = scan_text(text)
    if hits:
        raise SanitizerBlocked("pattern_scan", ",".join(hits))
    # size cap: drop lowest-priority facts (shap first, then extension classes) until it fits
    order = {"shap": 0, "extension_class": 1, "evidence_count": 2, "feature": 3, "deviation": 4}
    while len(text) / 4 > max_input_tokens:
        facts = payload.get("facts") or []
        if not facts:
            raise SanitizerBlocked("payload_too_large")
        victim = min(range(len(facts)), key=lambda i: (order[facts[i]["kind"]], -i))
        handles.pop(facts[victim]["id"], None)
        facts.pop(victim)
        text = canonical_json(payload)
    return SanitizedPayload(payload=payload, handles=handles, sanitizer_version=SANITIZER_VERSION,
                            policy_scope=POLICY_SCOPE, scan_passed=True)


def sanitize_agent_evidence(agent: str, status: str, day_type: str, facts: list[dict], gaps: list[dict],
                            max_input_tokens: int = 2000) -> SanitizedPayload:
    """facts: [{key, kind, metric, value, unit, personal_median?, window_days?, history_days?, z?,
    direction?, method?}] built by an agent. `key` is the local evidence key (never sent)."""
    handles, out_facts = {}, []
    for i, raw in enumerate(facts, start=1):
        h = f"E{i}"
        out_facts.append(_fact(raw, h))
        handles[h] = str(raw.get("key", h))
    payload = {"task": "agent_narrative", "agent": _vocab(agent, AGENTS, "agent"),
               "status": _vocab(status, STATUSES, "status"), "day": "D0",
               "day_type": _vocab(day_type, DAY_TYPES, "day_type"), "facts": out_facts,
               "data_gaps": [_gap(g) for g in gaps]}
    return _finalize(payload, handles, max_input_tokens)


def sanitize_case_evidence(day_type: str, agents: list[dict], consensus: dict,
                           max_input_tokens: int = 3000) -> SanitizedPayload:
    """agents: [{agent, status, facts:[...], gaps:[...]}] from VALIDATED deterministic
    agent results (never another provider's text). consensus: {domains_with_findings,
    shared_domains, disagreements, failed_agents, missing_agents}."""
    handles, out_agents, n = {}, [], 0
    for a in agents:
        facts = []
        for raw in a.get("facts", []):
            n += 1
            h = f"E{n}"
            facts.append(_fact(raw, h))
            handles[h] = f"{a['agent']}:{raw.get('key', h)}"
        out_agents.append({"agent": _vocab(a["agent"], AGENTS, "agent"),
                           "status": _vocab(a["status"], STATUSES, "status"), "facts": facts,
                           "data_gaps": [_gap(g) for g in a.get("gaps", [])]})
    cons = {
        "domains_with_findings": [_vocab(d, STREAMS, "domain") for d in consensus.get("domains_with_findings", [])],
        "shared_domains": [_vocab(d, STREAMS, "domain") for d in consensus.get("shared_domains", [])],
        "disagreements": [_vocab(d, DISAGREEMENT_CODES, "disagreement") for d in consensus.get("disagreements", [])],
        "failed_agents": [_vocab(x, AGENTS, "agent") for x in consensus.get("failed_agents", [])],
        "missing_agents": [_vocab(x, AGENTS, "agent") for x in consensus.get("missing_agents", [])],
        "completeness": _vocab(consensus.get("completeness", "complete"), COMPLETENESS, "completeness"),
    }
    payload = {"task": "case_summary", "day": "D0", "day_type": _vocab(day_type, DAY_TYPES, "day_type"),
               "agents": out_agents, "consensus": cons}
    # size cap for case payloads: trim facts per agent from the end
    text = canonical_json(payload)
    if scan_text(text):
        raise SanitizerBlocked("pattern_scan", ",".join(scan_text(text)))
    while len(text) / 4 > max_input_tokens:
        biggest = max(out_agents, key=lambda a: len(a["facts"]))
        if not biggest["facts"]:
            raise SanitizerBlocked("payload_too_large")
        handles.pop(biggest["facts"].pop()["id"], None)
        text = canonical_json(payload)
    return SanitizedPayload(payload=payload, handles=handles, sanitizer_version=SANITIZER_VERSION,
                            policy_scope=POLICY_SCOPE, scan_passed=True)


def revalidate(sp: SanitizedPayload) -> None:
    """Defence in depth: the router re-scans the exact bytes it would send."""
    if not sp.scan_passed or sp.sanitizer_version != SANITIZER_VERSION:
        raise SanitizerBlocked("payload_not_from_current_sanitizer")
    hits = scan_text(sp.payload_json)
    if hits:
        raise SanitizerBlocked("pattern_scan", ",".join(hits))


# ----------------------------------------------------------------------------
# Phase 8: investigation summaries (timeline patterns + framework results)
# ----------------------------------------------------------------------------
PATTERN_RULES = ("P1", "P2", "P3", "P4", "P5")
RELATIONS = ("observed", "paired_by_rule", "temporal_containment", "inferred_temporal_association")
PHASES = ("lookback", "before", "assessed_day", "after")
MODES = ("detection_time", "retrospective")
MAPPING_STATUSES = ("candidate_mapping", "context_only", "no_mapping")
STRENGTHS = ("none", "weak", "limited", "moderate")
FRAMEWORK_CODES = ("sp800_53r5", "csf2", "sp800_61r3")
REC_RULES = ("REC-MEDIA-POLICY", "REC-DEVICE-LOGGING", "REC-AUDIT-COVERAGE", "REC-TIMESTAMPS", "REC-DLP-COVERAGE",
             "REC-TRIAGE", "REC-PRESERVE", "REC-CORRELATE", "REC-FEATURE-MAPPING")
TIMELINE_GAPS = ("timezone_unknown", "ingestion_time_unavailable_event_time_used", "imperfect_url_categories",
                 "device_identity_unknown", "missing_logoff", "logoff_without_observed_logon", "missing_disconnect",
                 "disconnect_without_observed_connect", "ambiguous_pairing", "overlapping_connects",
                 "items_truncated", "window_outside_dataset_range", "stream_never_observed_for_employee",
                 "employee_stream_activity_ends_before_window", "employee_stream_activity_ends_inside_window",
                 "stream_not_indexed")
TECHNIQUE_RX = re.compile(r"^T\d{4}(?:\.\d{3})?$")
CONTROL_RX = re.compile(r"^(?:[A-Z]{2}-\d{1,2}(?:\(\d{1,2}\))?|(?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2})$")


def _rx(v, rx, field):
    if not isinstance(v, str) or not rx.match(v):
        raise SanitizerBlocked("invalid_identifier", field)
    return v


def _int(v, field, lo=0, hi=100000):
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise SanitizerBlocked("invalid_integer", field)
    return v


def sanitize_investigation_evidence(mode: str, before_days: int, after_days: int, patterns: list[dict],
                                    mappings: list[dict], recommendations: list[dict], gaps: list[dict],
                                    max_input_tokens: int = 3000) -> SanitizedPayload:
    """patterns: [{key, rule, start_h, end_h, phase, relation, n_items, post_assessment}] with times as hours
    relative to the start of the assessed day (D0); mappings: [{key, technique_id, status, strength,
    patterns: [rule...]}]; recommendations: [{key, rule, framework, control_id}]; gaps: [{code, stream?}].
    No names, URLs, domains, addresses, file names, computer names, event ids or calendar dates can pass:
    every field is a number, a boolean, a fixed vocabulary value or a validated framework identifier."""
    handles, ps, ms, rs = {}, [], [], []
    for i, raw in enumerate(patterns, start=1):
        h = f"S{i}"
        ps.append({"id": h, "rule": _vocab(raw["rule"], PATTERN_RULES, "pattern.rule"),
                   "start_h": round(_num(raw["start_h"], "start_h"), 2), "end_h": round(_num(raw["end_h"], "end_h"), 2),
                   "phase": _vocab(raw["phase"], PHASES, "phase"),
                   "relation": _vocab(raw["relation"], RELATIONS, "relation"),
                   "n_items": _int(raw["n_items"], "n_items"),
                   "post_assessment": bool(raw.get("post_assessment", False))})
        handles[h] = str(raw.get("key", h))
    for i, raw in enumerate(mappings, start=1):
        h = f"M{i}"
        ms.append({"id": h, "technique_id": _rx(raw["technique_id"], TECHNIQUE_RX, "technique_id"),
                   "status": _vocab(raw["status"], MAPPING_STATUSES, "mapping.status"),
                   "strength": _vocab(raw["strength"], STRENGTHS, "mapping.strength"),
                   "patterns": [_vocab(x, PATTERN_RULES, "mapping.pattern") for x in raw.get("patterns", [])]})
        handles[h] = str(raw.get("key", h))
    for i, raw in enumerate(recommendations, start=1):
        h = f"R{i}"
        rs.append({"id": h, "rule": _vocab(raw["rule"], REC_RULES, "rec.rule"),
                   "framework": _vocab(raw["framework"], FRAMEWORK_CODES, "rec.framework"),
                   "control_id": _rx(raw["control_id"], CONTROL_RX, "control_id")})
        handles[h] = str(raw.get("key", h))
    out_gaps = []
    for g in gaps:
        code = _vocab(g["code"], TIMELINE_GAPS, "gap.code")
        item = {"code": code}
        if g.get("stream") is not None:
            item["stream"] = _vocab(g["stream"], STREAMS, "gap.stream")
        if item not in out_gaps:
            out_gaps.append(item)
    payload = {"task": "investigation_summary", "day": "D0", "mode": _vocab(mode, MODES, "mode"),
               "window_days_before": _int(before_days, "before", 0, 30), "window_days_after": _int(after_days, "after", 0, 30),
               "patterns": ps, "mappings": ms, "recommendations": rs, "data_gaps": out_gaps}
    text = canonical_json(payload)
    hits = scan_text(text)
    if hits:
        raise SanitizerBlocked("pattern_scan", ",".join(hits))
    while len(text) / 4 > max_input_tokens:
        if len(rs) > 1:
            handles.pop(rs.pop()["id"], None)
        elif len(ps) > 1:
            handles.pop(ps.pop()["id"], None)
        else:
            raise SanitizerBlocked("payload_too_large")
        text = canonical_json(payload)
    return SanitizedPayload(payload=payload, handles=handles, sanitizer_version=SANITIZER_VERSION,
                            policy_scope=POLICY_SCOPE, scan_passed=True)
