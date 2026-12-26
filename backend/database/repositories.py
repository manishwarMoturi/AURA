"""
AURA repository layer (revision 2).

`AuraRepository` defines the operations the services need. Two backends:

* SupabaseRepository - PostgREST/RPC through supabase-py with the secret
  (service_role) key. Batched upserts, retries for transient failures and
  error mapping (client.py). Audit rows are written by DB triggers in the
  same transaction as each operation (001/003). The acting end user, if any,
  goes in the `x-aura-actor` header, which the DB honours only for
  service_role.
* LocalRepository - in-process stand-in enforcing the same unique keys,
  composite-FK consistency, timeline rules, version isolation,
  feedback-cutoff semantics and trigger-style audit rows as the SQL
  (validated on PostgreSQL 17). It is NOT a substitute for live testing.

Versioning (Task 1.3): daily features, baselines, detections and memories
carry feature_extraction_version, and their unique keys include every
version that defines them. A new version creates new rows and never
overwrites older ones. Alerts are insert-if-absent, so re-running analysis
never resets an alert's review status.

Only per-user-day aggregates, capped event-id references, baselines,
summaries/embeddings, detections, alerts, feedback and audit entries are
stored. Raw CERT logs never are.
"""

from __future__ import annotations

import copy
import json
import math
import uuid
from abc import ABC, abstractmethod
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Iterable

import numpy as np

from backend.core.config import Settings, load_settings
from backend.database.client import ConstraintViolation, create_supabase_client, verify_connection, with_retry

FEATURE_COLUMNS = [
    "logon_count", "logoff_count", "after_hours_logon", "weekend_logon", "distinct_pcs",
    "usb_connect", "usb_disconnect", "usb_connect_after_hours", "http_visits", "http_after_hours",
    "http_job_sites", "http_leak_sites", "http_cloud_storage", "day_of_week", "is_weekend",
]

UNIQUE_KEYS = {
    "employees": ("source_dataset", "source_user_id"),
    "daily_activity_features": ("employee_id", "activity_date", "feature_extraction_version"),
    "behavioral_baselines": ("employee_id", "baseline_date", "window_days", "day_scope",
                             "feature_extraction_version", "baseline_version"),
    "behavioral_memory": ("employee_id", "activity_date", "feature_extraction_version",
                          "embedding_model_version", "summary_template_version"),
    "detection_results": ("employee_id", "activity_date", "feature_extraction_version",
                          "model_version", "threshold_version"),
    "alerts": ("detection_id",),
    "risk_scoring_config": ("scoring_version",),
    "risk_assessments": ("employee_id", "activity_date", "feature_extraction_version", "model_version",
                         "scoring_version"),
    "agent_results": ("risk_assessment_id", "agent_name", "agent_version", "schema_version"),
    "agent_narratives": ("agent_result_id", "task", "provider", "model", "prompt_version", "schema_version"),
}
AGENT_RESULT_NAMES = ("behavior", "device", "communication", "file_access", "consensus")
AGENT_RESULT_STATUSES = ("ok", "not_available", "insufficient_history", "failed")
LLM_INVOCATION_STATUSES = (
    "ok", "cache_hit", "policy_blocked", "sanitizer_blocked", "budget_exhausted", "rate_limited_local", "circuit_open",
    "deadline_exceeded", "timeout", "rate_limited", "transient_error", "auth_error", "invalid_request", "schema_invalid",
    "ungrounded", "fallback_template", "no_provider")
ALERT_SOURCES = ("xgboost_threshold", "risk_engine")
ASSESSMENT_STATUSES = ("complete", "incomplete", "not_assessed")
RISK_BANDS = ("low", "medium", "high", "critical")
ALERT_STATUSES = ("open", "under_review", "closed_benign", "closed_policy_violation", "escalated", "dismissed")
REVIEW_OUTCOMES = ("true_positive", "false_positive", "benign_explained", "needs_more_information")
RETRIEVAL_SCOPES = ("same_employee", "reviewed_incidents", "historical_patterns")
BATCH_SIZE = 500


def _iso(d) -> str:
    if isinstance(d, (date, datetime)):
        return d.isoformat()[:10]
    return str(d)[:10]


def _ts(v) -> datetime:
    """Parse a timestamp (ISO string or datetime) as an aware UTC datetime."""
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    s = str(v).replace("Z", "+00:00")
    if len(s) == 10:
        s += "T00:00:00+00:00"
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def day_start_utc(d) -> datetime:
    return datetime.fromisoformat(_iso(d) + "T00:00:00+00:00")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _chunks(rows: list, n: int = BATCH_SIZE) -> Iterable[list]:
    for i in range(0, len(rows), n):
        yield rows[i:i + n]


def _json_safe(obj):
    """Convert numpy scalars / NaN so payloads serialize as strict JSON."""
    if isinstance(obj, dict):
        return {k: _json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_json_safe(v) for v in obj]
    if isinstance(obj, np.integer):
        return int(obj)
    if isinstance(obj, np.floating):
        obj = float(obj)
    if isinstance(obj, float) and (math.isnan(obj) or math.isinf(obj)):
        return None
    if isinstance(obj, (date, datetime)):
        return obj.isoformat()
    if isinstance(obj, np.ndarray):
        return _json_safe(obj.tolist())
    return obj


# ---------------------------------------------------------------------------
# Row validation shared by both backends (mirrors the SQL CHECK constraints)
# ---------------------------------------------------------------------------
def validate_daily_row(row: dict) -> None:
    problems = []
    for col in FEATURE_COLUMNS:
        v = row.get(col)
        if v is None:
            if col in ("day_of_week", "is_weekend"):
                problems.append(f"{col} is required")
            continue
        if isinstance(v, bool) or not isinstance(v, (int, np.integer)) or v < 0:
            problems.append(f"{col}={v!r} must be a non-negative integer or NULL (stream missing)")
    dow, wk = row.get("day_of_week"), row.get("is_weekend")
    if dow is not None and not 0 <= int(dow) <= 6:
        problems.append("day_of_week must be 0-6")
    if dow is not None and wk is not None and int(wk) != int(int(dow) >= 5):
        problems.append("is_weekend inconsistent with day_of_week")
    try:
        if dow is not None and date.fromisoformat(_iso(row["activity_date"])).weekday() != int(dow):
            problems.append("day_of_week does not match activity_date")
    except (KeyError, ValueError):
        problems.append("activity_date missing or invalid")
    for a, b in (("after_hours_logon", "logon_count"), ("usb_connect_after_hours", "usb_connect"),
                 ("http_after_hours", "http_visits")):
        if row.get(a) is not None and row.get(b) is not None and row[a] > row[b]:
            problems.append(f"{a} > {b}")
    if row.get("completeness_status") not in ("complete", "partial", "missing"):
        problems.append("completeness_status invalid")
    if not isinstance(row.get("data_completeness"), dict):
        problems.append("data_completeness must be an object")
    if not row.get("feature_extraction_version"):
        problems.append("feature_extraction_version required")
    if problems:
        raise ConstraintViolation(f"daily_activity_features row rejected for {row.get('activity_date')}: {problems}")


def validate_baseline_row(row: dict) -> None:
    bd = _iso(row["baseline_date"])
    if _iso(row["history_end"]) >= bd:
        raise ConstraintViolation("bb_no_future_history: history_end must be < baseline_date")
    if row["window_days"] not in (7, 14, 30, 90):
        raise ConstraintViolation("window_days must be one of 7/14/30/90")
    if (date.fromisoformat(bd) - date.fromisoformat(_iso(row["history_start"]))).days > row["window_days"]:
        raise ConstraintViolation("bb_window_bounds violated")
    if row["n_observations"] > row["window_days"]:
        raise ConstraintViolation("bb_obs_within_window violated")
    if not row.get("feature_extraction_version"):
        raise ConstraintViolation("baseline requires feature_extraction_version")
    if row["status"] != "ok" and any(row.get(k) is not None for k in
                                      ("feature_means", "feature_stds", "feature_medians", "feature_mads")):
        raise ConstraintViolation("bb_stats_only_when_ok: no statistics allowed without sufficient history")


def validate_detection_row(row: dict) -> None:
    s = row.get("xgboost_score")
    scored = row["classification"] != "not_scored"
    if scored != (s is not None):
        raise ConstraintViolation("dr_score_iff_scored violated")
    if scored != (row.get("threshold_value") is not None):
        raise ConstraintViolation("dr_threshold_iff_scored violated")
    if s is not None and not 0 <= s <= 1:
        raise ConstraintViolation("xgboost_score outside [0,1]")
    if not row.get("feature_extraction_version"):
        raise ConstraintViolation("detection requires feature_extraction_version")


def validate_risk_assessment_row(row: dict) -> None:
    """Mirrors the CHECK constraints of migration 004."""
    st = row.get("assessment_status")
    if st not in ASSESSMENT_STATUSES:
        raise ConstraintViolation(f"invalid assessment_status {st!r}")
    band, daily = row.get("risk_band"), row.get("daily_score")
    if band is not None and band not in RISK_BANDS:
        raise ConstraintViolation(f"invalid risk_band {band!r}")
    for k in ("daily_score", "accumulated_score"):
        v = row.get(k)
        if v is not None and not (0 <= float(v) <= 100) or (v is not None and v != v):
            raise ConstraintViolation(f"{k} outside 0..100")
    if not 0 <= float(row.get("coverage", -1)) <= 1:
        raise ConstraintViolation("coverage outside 0..1")
    if st == "not_assessed" and (daily is not None or band is not None):
        raise ConstraintViolation("ra_not_assessed_has_no_score: not_assessed rows carry no score or band")
    if st == "incomplete" and band == "low":
        raise ConstraintViolation("ra_incomplete_not_low: an incomplete assessment is never presented as low")
    if st != "not_assessed" and daily is None:
        raise ConstraintViolation("ra_scored_has_score: an assessed row needs a daily score")
    for k in ("employee_id", "activity_date", "feature_extraction_version", "model_version", "baseline_version",
              "scoring_version"):
        if not row.get(k):
            raise ConstraintViolation(f"{k} is required")


def risk_assessment_row(assessment, *, employee_id, detection_id=None, feature_extraction_version: str,
                        model_version: str, baseline_version: str) -> dict:
    """RiskAssessment (engine output) -> risk_assessments row."""
    a = assessment.to_dict() if hasattr(assessment, "to_dict") else dict(assessment)
    return {"employee_id": employee_id, "activity_date": a["activity_date"], "detection_id": detection_id,
            "feature_extraction_version": feature_extraction_version, "model_version": model_version,
            "baseline_version": baseline_version, "scoring_version": a["scoring_version"],
            "daily_score": a["daily_score"], "accumulated_score": a["accumulated_score"], "risk_band": a["band"],
            "assessment_status": a["status"], "coverage": a["coverage"], "contributions": a["contributions"],
            "corroboration": a.get("corroboration") or {}, "temporal": a.get("temporal") or {},
            "supporting_evidence": {"band_basis": a.get("band_basis"), "versions": a.get("versions", {})},
            "data_quality_warnings": a.get("warnings") or []}


def risk_config_row(config: dict, config_sha256: str) -> dict:
    c = config
    return {"scoring_version": c["scoring_version"], "aggregation_method": c["aggregation_method"],
            "source_weights": c["sources"], "required_sources": [s for s, v in c["sources"].items() if v["required"]],
            "optional_sources": [s for s, v in c["sources"].items() if not v["required"]],
            "normalization": c["normalization"], "ueba_metric_weights": c["ueba"],
            "corroboration": c["corroboration"], "coverage": c["coverage"],
            "band_thresholds": {**c["bands"], "accumulated": c.get("bands_accumulated")},
            "band_basis": c["band_basis"], "temporal": c["temporal"],
            "half_life_days": c["temporal"]["half_life_days"], "config_sha256": config_sha256,
            "provenance": c.get("provenance", {})}


def validate_embedding(vec) -> list[float]:
    arr = np.asarray(vec, dtype=np.float32)
    if arr.shape != (384,):
        raise ConstraintViolation(f"embedding must have 384 dims, got {arr.shape}")
    if not np.isfinite(arr).all():
        raise ConstraintViolation("embedding contains NaN/Inf")
    return [float(x) for x in arr]


def effective_feedback_cutoff(before_date, feedback_cutoff=None) -> datetime:
    """Same rule as match_behavioral_memory(): feedback must be reviewed strictly
    before the cutoff, and the cutoff can never be later than the start (UTC)
    of the evaluated day."""
    start = day_start_utc(before_date)
    return start if feedback_cutoff is None else min(_ts(feedback_cutoff), start)


# ---------------------------------------------------------------------------
# Interface
# ---------------------------------------------------------------------------

def validate_agent_result_row(row: dict) -> None:
    """Mirrors the CHECK constraints of migration 005 (agent_results)."""
    if row.get("agent_name") not in AGENT_RESULT_NAMES:
        raise ConstraintViolation(f"invalid agent_name {row.get('agent_name')!r}")
    if row.get("status") not in AGENT_RESULT_STATUSES:
        raise ConstraintViolation(f"invalid agent status {row.get('status')!r}")
    kind = row.get("result_kind")
    if (kind == "consensus") != (row["agent_name"] == "consensus") or kind not in ("agent", "consensus"):
        raise ConstraintViolation("ar_kind_matches_name")
    sig = row.get("signal_strength")
    if sig is not None:
        if row["status"] != "ok":
            raise ConstraintViolation("ar_signal_only_when_ok: missing or failed is never a zero-risk finding")
        if kind == "consensus":
            raise ConstraintViolation("ar_consensus_has_no_signal")
        if not 0 <= float(sig) <= 1:
            raise ConstraintViolation("signal_strength outside [0, 1]")
    if not row.get("finding") or not row.get("disclaimer") or not row.get("risk_assessment_id"):
        raise ConstraintViolation("finding, disclaimer and risk_assessment_id are required")


def validate_agent_narrative_row(row: dict) -> None:
    if row.get("provider") not in ("groq", "gemini"):
        raise ConstraintViolation("only external-provider narratives are stored (template output is reconstructible)")
    if (row.get("grounding") or {}).get("passed") is not True:
        raise ConstraintViolation("an_grounding_passed: only grounded narratives are stored")
    if row.get("task") not in ("agent_narrative", "case_summary"):
        raise ConstraintViolation("invalid narrative task")


def validate_llm_invocation_row(row: dict) -> None:
    if row.get("status") not in LLM_INVOCATION_STATUSES:
        raise ConstraintViolation(f"invalid invocation status {row.get('status')!r}")
    if row.get("provider") not in ("groq", "gemini", "template", "fake"):
        raise ConstraintViolation("invalid invocation provider")
    forbidden = {"prompt", "response", "text", "content", "payload", "actor"} & set(row)
    if forbidden:
        raise ConstraintViolation(f"llm_invocations never stores {sorted(forbidden)}")


class AuraRepository(ABC):
    backend_name = "abstract"

    def __init__(self, actor: str = "aura-pipeline"):
        self.actor = actor

    @abstractmethod
    def verify_connection(self) -> dict: ...
    @abstractmethod
    def upsert_employees(self, rows: list[dict]) -> list[dict]: ...
    @abstractmethod
    def get_employee(self, source_dataset: str, source_user_id: str) -> dict | None: ...
    @abstractmethod
    def get_employee_by_id(self, employee_id: str) -> dict | None: ...
    @abstractmethod
    def list_employees(self, source_dataset: str) -> list[dict]: ...
    @abstractmethod
    def upsert_daily_features(self, rows: list[dict]) -> int: ...
    @abstractmethod
    def get_daily_features(self, employee_id: str, start_date, end_date_exclusive, version: str) -> list[dict]: ...
    @abstractmethod
    def upsert_baselines(self, rows: list[dict]) -> int: ...
    @abstractmethod
    def get_baselines(self, employee_id: str, baseline_date, version: str, feature_version: str) -> list[dict]: ...
    @abstractmethod
    def upsert_memories(self, rows: list[dict]) -> int: ...
    @abstractmethod
    def match_memories(self, query_embedding, *, source_dataset: str, before_date, embedding_model_version: str,
                       summary_template_version: str, feature_extraction_version: str,
                       scope: str = "same_employee", employee_id: str | None = None, k: int = 5,
                       feedback_cutoff=None) -> list[dict]: ...
    @abstractmethod
    def upsert_detection(self, row: dict) -> dict: ...
    @abstractmethod
    def create_alert(self, row: dict) -> dict: ...
    @abstractmethod
    def update_alert_status(self, alert_id: str, status: str) -> dict: ...
    @abstractmethod
    def get_alerts(self, status: str | None = None, employee_id: str | None = None) -> list[dict]: ...
    @abstractmethod
    def add_feedback(self, row: dict) -> dict: ...
    @abstractmethod
    def get_audit_logs(self, resource_type: str | None = None, limit: int = 100) -> list[dict]: ...

    # -- adaptive risk scoring (migration 004) --------------------------
    @abstractmethod
    def publish_risk_config(self, config: dict, config_sha256: str) -> dict:
        """Insert an immutable scoring configuration. Re-publishing the same
        version with the same content is a no-op; different content for an
        existing version is rejected (publish a new version instead)."""

    @abstractmethod
    def get_risk_config(self, scoring_version: str) -> dict | None: ...

    @abstractmethod
    def get_detections(self, employee_id: str, feature_extraction_version: str | None = None,
                       model_version: str | None = None) -> list[dict]:
        """Stored detection results of one employee, in date order."""

    @abstractmethod
    def insert_risk_assessment(self, row: dict) -> dict:
        """Insert-if-absent on (employee, date, extraction, model, scoring version).
        Returns the stored row plus `created`. An existing assessment is never overwritten."""

    @abstractmethod
    def get_risk_assessments(self, employee_id: str, start_date=None, end_date_exclusive=None,
                             scoring_version: str | None = None) -> list[dict]: ...

    @abstractmethod
    def attach_alert_risk(self, alert_id: str, assessment: dict) -> dict:
        """Set alerts.risk_score from a persisted assessment. A score already
        set by another scoring version is kept, never silently replaced."""
    # -- agent intelligence (migration 005) --------------------------------
    @abstractmethod
    def insert_agent_result(self, row: dict) -> dict:
        """Insert-if-absent on (assessment, agent, agent version, schema version); rows are immutable."""

    @abstractmethod
    def get_agent_results(self, risk_assessment_id: str | None = None, employee_id: str | None = None) -> list[dict]: ...

    @abstractmethod
    def insert_agent_narrative(self, row: dict) -> dict:
        """Store a validated external-provider narrative (insert-if-absent)."""

    @abstractmethod
    def log_llm_invocation(self, row: dict) -> None:
        """Append invocation metadata (never prompt or response text)."""

    @abstractmethod
    def table_counts(self) -> dict: ...
    @abstractmethod
    def storage_usage(self) -> dict: ...


# ---------------------------------------------------------------------------
# Supabase backend
# ---------------------------------------------------------------------------
class SupabaseRepository(AuraRepository):
    backend_name = "supabase"

    def __init__(self, settings: Settings | None = None, client=None, actor: str = "aura-pipeline"):
        super().__init__(actor)
        self.settings = settings or load_settings()
        self.client = client or create_supabase_client(self.settings, headers={"x-aura-actor": actor})

    def _exec(self, builder_fn):
        return with_retry(lambda: builder_fn().execute(), settings=self.settings)

    def verify_connection(self) -> dict:
        return verify_connection(self.client, self.settings)

    def _upsert(self, table: str, rows: list[dict], on_conflict: str, returning: bool = False,
                ignore_duplicates: bool = False) -> list[dict]:
        out = []
        for batch in _chunks([_json_safe(r) for r in rows]):
            res = self._exec(lambda b=batch: self.client.table(table).upsert(
                b, on_conflict=on_conflict, ignore_duplicates=ignore_duplicates,
                returning="representation" if returning else "minimal"))
            if returning:
                out.extend(res.data or [])
        return out

    def upsert_employees(self, rows):
        return self._upsert("employees", rows, "source_dataset,source_user_id", returning=True)

    def get_employee(self, source_dataset, source_user_id):
        res = self._exec(lambda: self.client.table("employees").select("*")
                         .eq("source_dataset", source_dataset).eq("source_user_id", source_user_id).limit(1))
        return res.data[0] if res.data else None

    def get_employee_by_id(self, employee_id):
        res = self._exec(lambda: self.client.table("employees").select("*").eq("id", employee_id).limit(1))
        return res.data[0] if res.data else None

    def list_employees(self, source_dataset):
        res = self._exec(lambda: self.client.table("employees").select("*").eq("source_dataset", source_dataset)
                         .order("source_user_id"))
        return res.data or []

    def upsert_daily_features(self, rows):
        for r in rows:
            validate_daily_row(r)
        self._upsert("daily_activity_features", rows, ",".join(UNIQUE_KEYS["daily_activity_features"]))
        return len(rows)

    def get_daily_features(self, employee_id, start_date, end_date_exclusive, version):
        rows, offset, page = [], 0, 1000
        while True:
            res = self._exec(lambda o=offset: self.client.table("daily_activity_features").select("*")
                             .eq("employee_id", employee_id).eq("feature_extraction_version", version)
                             .gte("activity_date", _iso(start_date)).lt("activity_date", _iso(end_date_exclusive))
                             .order("activity_date").range(o, o + page - 1))
            rows.extend(res.data or [])
            if not res.data or len(res.data) < page:
                return rows
            offset += page

    def upsert_baselines(self, rows):
        for r in rows:
            validate_baseline_row(r)
        self._upsert("behavioral_baselines", rows, ",".join(UNIQUE_KEYS["behavioral_baselines"]))
        return len(rows)

    def get_baselines(self, employee_id, baseline_date, version, feature_version):
        res = self._exec(lambda: self.client.table("behavioral_baselines").select("*")
                         .eq("employee_id", employee_id).eq("baseline_date", _iso(baseline_date))
                         .eq("baseline_version", version).eq("feature_extraction_version", feature_version))
        return res.data or []

    def upsert_memories(self, rows):
        payload = []
        for r in rows:
            r = dict(r)
            r["embedding"] = validate_embedding(r["embedding"])
            payload.append(r)
        self._upsert("behavioral_memory", payload, ",".join(UNIQUE_KEYS["behavioral_memory"]))
        return len(rows)

    def match_memories(self, query_embedding, *, source_dataset, before_date, embedding_model_version,
                       summary_template_version, feature_extraction_version, scope="same_employee",
                       employee_id=None, k=5, feedback_cutoff=None):
        params = {
            "p_query_embedding": validate_embedding(query_embedding),
            "p_source_dataset": source_dataset,
            "p_before_date": _iso(before_date),
            "p_embedding_model_version": embedding_model_version,
            "p_summary_template_version": summary_template_version,
            "p_feature_extraction_version": feature_extraction_version,
            "p_scope": scope,
            "p_employee_id": employee_id,
            "p_match_count": int(k),
            "p_feedback_cutoff": None if feedback_cutoff is None else _ts(feedback_cutoff).isoformat(),
        }
        return self._exec(lambda: self.client.rpc("match_behavioral_memory", params)).data or []

    def upsert_detection(self, row):
        validate_detection_row(row)
        out = self._upsert("detection_results", [row], ",".join(UNIQUE_KEYS["detection_results"]), returning=True)
        return out[0] if out else row

    def create_alert(self, row):
        """Insert-if-absent: an existing alert (and its review status) is never overwritten."""
        if row.get("status", "open") not in ALERT_STATUSES:
            raise ConstraintViolation("invalid alert status")
        out = self._upsert("alerts", [row], "detection_id", returning=True, ignore_duplicates=True)
        if out:
            return {**out[0], "created": True}
        res = self._exec(lambda: self.client.table("alerts").select("*").eq("detection_id", row["detection_id"]).limit(1))
        return {**res.data[0], "created": False}

    def update_alert_status(self, alert_id, status):
        """Service-role maintenance only. After migration 009 (Revision 4) the database allows this path to move
        an alert between open and under_review only, and only while no decision is in force or outstanding;
        closing / escalating is done exclusively by structured human decisions (review RPCs, user JWT)."""
        if status not in ALERT_STATUSES:
            raise ConstraintViolation("invalid alert status")
        res = self._exec(lambda: self.client.table("alerts").update({"status": status}).eq("id", alert_id))
        return res.data[0] if res.data else {}

    def get_alerts(self, status=None, employee_id=None):
        def q():
            b = self.client.table("alerts").select("*")
            if status:
                b = b.eq("status", status)
            if employee_id:
                b = b.eq("employee_id", employee_id)
            return b.order("created_at", desc=True)
        return self._exec(q).data or []

    def add_feedback(self, row):
        """Pre-009 only. Migration 009 revokes direct analyst_feedback inserts from every application role
        (including service_role); feedback rows are written by the decision RPCs with the verified reviewer."""
        res = self._exec(lambda: self.client.table("analyst_feedback").insert(_json_safe(row)))
        return res.data[0] if res.data else row

    def log_audit(self, action, resource_type, resource_id, details=None):
        """Application-level events not covered by DB triggers (e.g. analysis runs)."""
        entry = {"actor": f"service_role:{self.actor}", "action": action, "resource_type": resource_type,
                 "resource_id": resource_id, "details": _json_safe(details or {})}
        self._exec(lambda: self.client.table("audit_logs").insert(entry, returning="minimal"))

    def get_audit_logs(self, resource_type=None, limit=100):
        def q():
            b = self.client.table("audit_logs").select("*")
            if resource_type:
                b = b.eq("resource_type", resource_type)
            return b.order("id", desc=True).limit(limit)
        return self._exec(q).data or []

    # -- adaptive risk scoring (migration 004) ----------------------------
    def publish_risk_config(self, config, config_sha256):
        row = risk_config_row(config, config_sha256)
        existing = self.get_risk_config(row["scoring_version"])
        if existing:
            if existing["config_sha256"] != config_sha256:
                raise ConstraintViolation(f"scoring_version {row['scoring_version']} already exists with different "
                                          "content; configurations are immutable - publish a new version")
            return {**existing, "created": False}
        out = self._exec(lambda: self.client.table("risk_scoring_config").insert(_json_safe(row)))
        return {**(out.data[0] if out.data else row), "created": True}

    def get_detections(self, employee_id, feature_extraction_version=None, model_version=None):
        def q():
            b = self.client.table("detection_results").select("*").eq("employee_id", employee_id)
            if feature_extraction_version:
                b = b.eq("feature_extraction_version", feature_extraction_version)
            if model_version:
                b = b.eq("model_version", model_version)
            return b.order("activity_date")
        return self._exec(q).data or []

    def get_risk_config(self, scoring_version):
        res = self._exec(lambda: self.client.table("risk_scoring_config").select("*")
                         .eq("scoring_version", scoring_version).limit(1))
        return res.data[0] if res.data else None

    def insert_risk_assessment(self, row):
        validate_risk_assessment_row(row)
        out = self._upsert("risk_assessments", [row], ",".join(UNIQUE_KEYS["risk_assessments"]), returning=True,
                           ignore_duplicates=True)
        if out:
            return {**out[0], "created": True}
        q = self.client.table("risk_assessments").select("*")
        for k in UNIQUE_KEYS["risk_assessments"]:
            q = q.eq(k, _iso(row[k]) if k.endswith("date") else row[k])
        res = self._exec(lambda: q.limit(1))
        return {**res.data[0], "created": False}

    def get_risk_assessments(self, employee_id, start_date=None, end_date_exclusive=None, scoring_version=None):
        def q():
            b = self.client.table("risk_assessments").select("*").eq("employee_id", employee_id)
            if start_date is not None:
                b = b.gte("activity_date", _iso(start_date))
            if end_date_exclusive is not None:
                b = b.lt("activity_date", _iso(end_date_exclusive))
            if scoring_version:
                b = b.eq("scoring_version", scoring_version)
            return b.order("activity_date")
        return self._exec(q).data or []

    def attach_alert_risk(self, alert_id, assessment):
        res = self._exec(lambda: self.client.table("alerts").select("*").eq("id", alert_id).limit(1))
        if not res.data:
            raise ConstraintViolation("alert does not exist")
        a = res.data[0]
        if a.get("risk_scoring_version") and a["risk_scoring_version"] != assessment["scoring_version"]:
            return {**a, "attached": False,
                    "reason": f"alert already scored by {a['risk_scoring_version']}; not replaced"}
        if a.get("risk_assessment_id") == assessment["id"]:
            return {**a, "attached": False, "reason": "already attached"}
        if assessment.get("daily_score") is None:
            return {**a, "attached": False, "reason": "assessment has no score (not_assessed)"}
        upd = {"risk_score": round(float(assessment["daily_score"]), 2), "risk_assessment_id": assessment["id"],
               "risk_scoring_version": assessment["scoring_version"]}
        out = self._exec(lambda: self.client.table("alerts").update(upd).eq("id", alert_id))
        return {**(out.data[0] if out.data else {**a, **upd}), "attached": True}

    # -- agent intelligence (migration 005) ----------------------------------
    def _insert_if_absent(self, table, row):
        out = self._upsert(table, [row], ",".join(UNIQUE_KEYS[table]), returning=True, ignore_duplicates=True)
        if out:
            return {**out[0], "created": True}
        q = self.client.table(table).select("*")
        for k in UNIQUE_KEYS[table]:
            q = q.eq(k, _iso(row[k]) if k.endswith("date") else row[k])
        res = self._exec(lambda: q.limit(1))
        return {**res.data[0], "created": False}

    def insert_agent_result(self, row):
        validate_agent_result_row(row)
        return self._insert_if_absent("agent_results", row)

    def insert_agent_results_batch(self, rows: list[dict], batch_size: int = 200) -> dict:
        """Bounded batches of INSERT ... ON CONFLICT (ar_unique) DO NOTHING. Every row is validated first;
        database constraints, composite FKs, immutability and the statement-level audit still apply."""
        for r in rows:
            validate_agent_result_row(r)
        created = 0
        on = ",".join(UNIQUE_KEYS["agent_results"])
        for i in range(0, len(rows), batch_size):
            batch = [_json_safe(r) for r in rows[i:i + batch_size]]
            res = self._exec(lambda b=batch: self.client.table("agent_results").upsert(
                b, on_conflict=on, ignore_duplicates=True, returning="representation"))
            created += len(res.data or [])
        return {"submitted": len(rows), "created": created, "existing": len(rows) - created}

    def get_agent_results(self, risk_assessment_id=None, employee_id=None):
        def q():
            b = self.client.table("agent_results").select("*")
            if risk_assessment_id:
                b = b.eq("risk_assessment_id", risk_assessment_id)
            if employee_id:
                b = b.eq("employee_id", employee_id)
            return b.order("activity_date")
        return self._exec(q).data or []

    def insert_agent_narrative(self, row):
        validate_agent_narrative_row(row)
        return self._insert_if_absent("agent_narratives", row)

    def log_llm_invocation(self, row):
        validate_llm_invocation_row(row)
        self._exec(lambda: self.client.table("llm_invocations").insert(_json_safe(row), returning="minimal"))

    def table_counts(self):
        counts = {}
        for t in ("employees", "daily_activity_features", "behavioral_baselines", "behavioral_memory",
                  "detection_results", "alerts", "analyst_feedback", "audit_logs", "aura_user_access",
                  "risk_scoring_config", "risk_assessments", "agent_results", "agent_narratives", "llm_invocations",
                  "investigation_timelines", "attack_mappings", "security_recommendations"):
            key = {"aura_user_access": "user_id", "risk_scoring_config": "scoring_version"}.get(t, "id")
            try:
                res = self._exec(lambda t=t, key=key: self.client.table(t).select(key, count="exact").limit(1))
            except Exception:  # noqa: BLE001 - migrations 004/005 may not be deployed yet
                if t.startswith(("risk_", "agent_", "llm_", "investigation_", "attack_", "security_")):
                    counts[t] = None
                    continue
                raise
            counts[t] = res.count
        return counts

    def storage_usage(self):
        rows = self._exec(lambda: self.client.rpc("aura_storage_usage", {})).data or []
        return {"method": "pg_total_relation_size via aura_storage_usage()",
                "tables": {r["table_name"]: int(r["total_bytes"]) for r in rows},
                "total_bytes": int(sum(int(r["total_bytes"]) for r in rows))}

    def schema_report(self) -> dict:
        return self._exec(lambda: self.client.rpc("aura_schema_report", {})).data


# ---------------------------------------------------------------------------
# Local backend
# ---------------------------------------------------------------------------
class LocalRepository(AuraRepository):
    backend_name = "local"

    def __init__(self, actor: str = "aura-pipeline", allow_cross_employee: bool = True):
        super().__init__(actor)
        # Mirrors aura_can_view_cross_employee() for the calling DB role
        # (service_role => True). End-user checks happen in AccessContext.
        self.allow_cross_employee = allow_cross_employee
        self.tables: dict[str, dict] = {t: {} for t in (
            "employees", "daily_activity_features", "behavioral_baselines", "behavioral_memory",
            "detection_results", "alerts", "analyst_feedback", "risk_scoring_config", "risk_assessments",
            "agent_results", "agent_narratives")}
        self.audit_logs: list[dict] = []
        self.llm_invocations: list[dict] = []
        self._seq = 0

    # -- internals ---------------------------------------------------------
    def _next_id(self) -> int:
        self._seq += 1
        return self._seq

    def _key(self, table, row):
        return tuple(_iso(row[k]) if k.endswith("date") else row[k] for k in UNIQUE_KEYS[table])

    def _upsert_local(self, table, row, id_kind="int", ignore_duplicates=False):
        """Returns (row, inserted)."""
        key = self._key(table, row)
        existing = self.tables[table].get(key)
        if existing and ignore_duplicates:
            return copy.deepcopy(existing), False
        row = copy.deepcopy(_json_safe(row))
        for k in row:
            if k.endswith("_date"):
                row[k] = _iso(row[k])
        if existing:
            merged = {**existing, **row, "id": existing["id"], "created_at": existing["created_at"],
                      "updated_at": _now()}
            self.tables[table][key] = merged
            return copy.deepcopy(merged), False
        row["id"] = str(uuid.uuid4()) if id_kind == "uuid" else self._next_id()
        row.setdefault("created_at", _now())
        row["updated_at"] = _now()
        self.tables[table][key] = row
        return copy.deepcopy(row), True

    def _audit(self, action, resource_type, resource_id=None, details=None):
        """Emulates the DB audit triggers (same transaction semantics: called
        only after the operation has fully succeeded)."""
        self.audit_logs.append({"id": len(self.audit_logs) + 1, "actor": f"service_role:{self.actor}",
                                "action": action, "resource_type": resource_type, "resource_id": resource_id,
                                "details": _json_safe(details or {}), "created_at": _now()})

    def _require_employee(self, employee_id):
        if self.get_employee_by_id(employee_id) is None:
            raise ConstraintViolation(f"foreign key: employee {employee_id} does not exist")

    def _detection_by_id(self, det_id):
        return next((d for d in self.tables["detection_results"].values() if d["id"] == det_id), None)

    def _alert_by_id(self, alert_id):
        return next((a for a in self.tables["alerts"].values() if a["id"] == alert_id), None)

    # -- API ---------------------------------------------------------------
    def verify_connection(self):
        return {"authenticated": True, "schema_ready": True, "backend": "local (in-process)",
                "tables": {t: "ok" for t in self.tables}, "latency_sec": 0.0}

    def upsert_employees(self, rows):
        out, n_new, n_upd = [], 0, 0
        for r in rows:
            row, inserted = self._upsert_local("employees", r, "uuid")
            out.append(row)
            n_new += inserted
            n_upd += not inserted
        if n_new:
            self._audit("insert", "employees", None, {"n_rows": n_new})
        if n_upd:
            self._audit("update", "employees", None, {"n_rows": n_upd})
        return out

    def get_employee(self, source_dataset, source_user_id):
        r = self.tables["employees"].get((source_dataset, source_user_id))
        return copy.deepcopy(r) if r else None

    def get_employee_by_id(self, employee_id):
        for r in self.tables["employees"].values():
            if r["id"] == employee_id:
                return copy.deepcopy(r)
        return None

    def list_employees(self, source_dataset):
        return sorted((copy.deepcopy(r) for r in self.tables["employees"].values()
                       if r["source_dataset"] == source_dataset), key=lambda r: r["source_user_id"])

    def _bulk(self, table, rows, id_kind="int"):
        n_new = n_upd = 0
        for r in rows:
            _, inserted = self._upsert_local(table, r, id_kind)
            n_new += inserted
            n_upd += not inserted
        if n_new:
            self._audit("insert", table, None, {"n_rows": n_new})
        if n_upd and table == "daily_activity_features":
            self._audit("update", table, None, {"n_rows": n_upd})
        return len(rows)

    def upsert_daily_features(self, rows):
        for r in rows:
            validate_daily_row(r)
            self._require_employee(r["employee_id"])
        return self._bulk("daily_activity_features", rows)

    def get_daily_features(self, employee_id, start_date, end_date_exclusive, version):
        s, e = _iso(start_date), _iso(end_date_exclusive)
        rows = [copy.deepcopy(r) for r in self.tables["daily_activity_features"].values()
                if r["employee_id"] == employee_id and r["feature_extraction_version"] == version
                and s <= r["activity_date"] < e]
        return sorted(rows, key=lambda r: r["activity_date"])

    def upsert_baselines(self, rows):
        for r in rows:
            validate_baseline_row(r)
            self._require_employee(r["employee_id"])
        return self._bulk("behavioral_baselines", rows)

    def get_baselines(self, employee_id, baseline_date, version, feature_version):
        bd = _iso(baseline_date)
        return [copy.deepcopy(r) for r in self.tables["behavioral_baselines"].values()
                if r["employee_id"] == employee_id and r["baseline_date"] == bd
                and r["baseline_version"] == version and r["feature_extraction_version"] == feature_version]

    def upsert_memories(self, rows):
        clean = []
        for r in rows:
            self._require_employee(r["employee_id"])
            if not 1 <= len(r["summary"]) <= 2000:
                raise ConstraintViolation("summary length must be 1..2000")
            for v in ("feature_extraction_version", "embedding_model_version", "summary_template_version"):
                if not r.get(v):
                    raise ConstraintViolation(f"behavioral_memory requires {v}")
            clean.append({**r, "embedding": validate_embedding(r["embedding"])})
        return self._bulk("behavioral_memory", clean)

    def _latest_outcomes(self, cutoff: datetime) -> dict:
        """{(employee_id, activity_date, feature_extraction_version): latest feedback reviewed before cutoff}.
        Built by walking feedback -> alert -> detection (feedback is sparse), like the RPC's lateral join."""
        if not self.tables["analyst_feedback"]:
            return {}
        alerts = {a["id"]: a for a in self.tables["alerts"].values()}
        dets = {d["id"]: d for d in self.tables["detection_results"].values()}
        best: dict = {}
        for f in self.tables["analyst_feedback"].values():
            if _ts(f["reviewed_at"]) >= cutoff:
                continue
            a = alerts.get(f["alert_id"])
            d = dets.get(a["detection_id"]) if a else None
            if d is None or d["employee_id"] != a["employee_id"]:
                continue
            key = (d["employee_id"], d["activity_date"], d["feature_extraction_version"])
            if key not in best or _ts(f["reviewed_at"]) > _ts(best[key]["reviewed_at"]):
                best[key] = f
        return best

    def match_memories(self, query_embedding, *, source_dataset, before_date, embedding_model_version,
                       summary_template_version, feature_extraction_version, scope="same_employee",
                       employee_id=None, k=5, feedback_cutoff=None):
        if scope not in RETRIEVAL_SCOPES:
            raise ConstraintViolation(f"invalid scope {scope}")
        if scope == "same_employee" and not employee_id:
            raise ConstraintViolation("same_employee scope requires employee_id")
        if scope != "same_employee" and not self.allow_cross_employee:
            raise PermissionError(f"cross-employee retrieval ({scope}) not permitted")
        q = np.asarray(validate_embedding(query_embedding), dtype=np.float32)
        bd = _iso(before_date)
        cutoff = effective_feedback_cutoff(before_date, feedback_cutoff)
        emps = {e["id"]: e for e in self.tables["employees"].values()}
        outcomes = self._latest_outcomes(cutoff)
        cands = []
        for m in self.tables["behavioral_memory"].values():
            e = emps.get(m["employee_id"])
            if e is None or e["source_dataset"] != source_dataset or not m["activity_date"] < bd:
                continue
            if (m["embedding_model_version"], m["summary_template_version"], m["feature_extraction_version"]) != \
                    (embedding_model_version, summary_template_version, feature_extraction_version):
                continue
            if scope == "same_employee" and m["employee_id"] != employee_id:
                continue
            fb = outcomes.get((m["employee_id"], m["activity_date"], m["feature_extraction_version"]))
            if scope == "reviewed_incidents" and fb is None:
                continue
            v = np.asarray(m["embedding"], dtype=np.float32)
            sim = float(np.dot(q, v) / (np.linalg.norm(q) * np.linalg.norm(v) + 1e-12))
            cands.append({"memory_id": m["id"], "employee_id": m["employee_id"],
                          "source_user_id": e["source_user_id"], "activity_date": m["activity_date"],
                          "summary": m["summary"], "evidence_refs": m.get("evidence_refs", {}),
                          "review_outcome": fb["review_outcome"] if fb else None,
                          "reviewed_at": fb["reviewed_at"] if fb else None, "similarity": sim})
        cands.sort(key=lambda c: -c["similarity"])
        return cands[:max(1, min(int(k), 50))]

    def upsert_detection(self, row):
        validate_detection_row(row)
        self._require_employee(row["employee_id"])
        fid = row.get("daily_feature_id")
        if fid is not None:
            ref = next((d for d in self.tables["daily_activity_features"].values() if d["id"] == fid), None)
            if ref is None or ref["employee_id"] != row["employee_id"] or ref["activity_date"] != _iso(row["activity_date"]):
                raise ConstraintViolation("dr_daily_feature_same_employee_date: daily record belongs to another "
                                          "employee or date")
        out, inserted = self._upsert_local("detection_results", row, "uuid")
        if inserted:
            self._audit("insert", "detection_results", out["id"],
                        {"employee_id": out["employee_id"], "activity_date": out["activity_date"],
                         "classification": out["classification"]})
        return out

    def create_alert(self, row):
        if row.get("risk_score") is not None and not 0 <= row["risk_score"] <= 100:
            raise ConstraintViolation("risk_score outside 0..100")
        if row.get("status", "open") not in ALERT_STATUSES:
            raise ConstraintViolation("invalid alert status")
        det = self._detection_by_id(row["detection_id"])
        if det is None:
            raise ConstraintViolation("foreign key: detection does not exist")
        if det["employee_id"] != row["employee_id"]:
            raise ConstraintViolation("alerts_detection_same_employee: detection belongs to another employee")
        row = {"status": "open", "alert_source": "xgboost_threshold", "risk_score": None, **row}
        if row["alert_source"] not in ALERT_SOURCES:
            raise ConstraintViolation("alerts_source_known")
        if row.get("risk_score") is not None and not row.get("risk_assessment_id"):
            raise ConstraintViolation("alerts_risk_score_needs_assessment")
        if row.get("created_at") and _ts(row["created_at"]) < day_start_utc(det["activity_date"]):
            raise ConstraintViolation("alert created_at precedes its activity date")
        out, inserted = self._upsert_local("alerts", row, "uuid", ignore_duplicates=True)
        if inserted:
            self._audit("insert", "alerts", out["id"], {"employee_id": out["employee_id"], "status": out["status"]})
        return {**out, "created": inserted}

    def update_alert_status(self, alert_id, status):
        if status not in ALERT_STATUSES:
            raise ConstraintViolation("invalid alert status")
        a = self._alert_by_id(alert_id)
        if a is None:
            raise ConstraintViolation("alert does not exist")
        old = a["status"]
        a["status"], a["updated_at"] = status, _now()
        if old != status:
            self._audit("update", "alerts", alert_id, {"old_status": old, "new_status": status})
        return copy.deepcopy(a)

    def get_alerts(self, status=None, employee_id=None):
        rows = [copy.deepcopy(a) for a in self.tables["alerts"].values()
                if (status is None or a["status"] == status) and (employee_id is None or a["employee_id"] == employee_id)]
        return sorted(rows, key=lambda a: a["created_at"], reverse=True)

    def add_feedback(self, row):
        if row["review_outcome"] not in REVIEW_OUTCOMES:
            raise ConstraintViolation("invalid review_outcome")
        a = self._alert_by_id(row["alert_id"])
        if a is None:
            raise ConstraintViolation("foreign key: alert does not exist")
        out = dict(row, id=str(uuid.uuid4()))
        out["reviewed_at"] = _ts(row.get("reviewed_at") or _now()).isoformat()
        if _ts(out["reviewed_at"]) < _ts(a["created_at"]):
            raise ConstraintViolation("feedback reviewed_at precedes alert creation")
        self.tables["analyst_feedback"][(out["id"],)] = out
        self._audit("insert", "analyst_feedback", out["id"], {"alert_id": row["alert_id"],
                                                             "review_outcome": row["review_outcome"]})
        return copy.deepcopy(out)

    def log_audit(self, action, resource_type, resource_id, details=None):
        self._audit(action, resource_type, resource_id, details)

    def get_audit_logs(self, resource_type=None, limit=100):
        rows = [a for a in self.audit_logs if resource_type is None or a["resource_type"] == resource_type]
        return copy.deepcopy(rows[::-1][:limit])

    # -- adaptive risk scoring (migration 004, emulated) -------------------
    def publish_risk_config(self, config, config_sha256):
        row = risk_config_row(config, config_sha256)
        key = (row["scoring_version"],)
        ex = self.tables["risk_scoring_config"].get(key)
        if ex:
            if ex["config_sha256"] != config_sha256:
                raise ConstraintViolation(f"scoring_version {row['scoring_version']} already exists with different "
                                          "content; configurations are immutable - publish a new version")
            return {**copy.deepcopy(ex), "created": False}
        b = row["band_thresholds"]
        if not 0 < b["medium"] < b["high"] < b["critical"] <= 100:
            raise ConstraintViolation("rsc_bands_ordered")
        row = {**_json_safe(row), "created_by": f"service_role:{self.actor}", "created_at": _now()}
        self.tables["risk_scoring_config"][key] = row
        self._audit("insert", "risk_scoring_config", row["scoring_version"],
                    {"config_sha256": config_sha256, "aggregation_method": row["aggregation_method"]})
        return {**copy.deepcopy(row), "created": True}

    def get_detections(self, employee_id, feature_extraction_version=None, model_version=None):
        rows = [copy.deepcopy(d) for d in self.tables["detection_results"].values()
                if d["employee_id"] == employee_id
                and (feature_extraction_version is None or d["feature_extraction_version"] == feature_extraction_version)
                and (model_version is None or d["model_version"] == model_version)]
        return sorted(rows, key=lambda d: d["activity_date"])

    def get_risk_config(self, scoring_version):
        r = self.tables["risk_scoring_config"].get((scoring_version,))
        return copy.deepcopy(r) if r else None

    def insert_risk_assessment(self, row):
        validate_risk_assessment_row(row)
        self._require_employee(row["employee_id"])
        if self.get_risk_config(row["scoring_version"]) is None:
            raise ConstraintViolation("foreign key: scoring_version not published")
        did = row.get("detection_id")
        if did is not None:
            d = self._detection_by_id(did)
            if d is None or any(_iso(d[k]) != _iso(row[k]) if k.endswith("date") else d[k] != row[k]
                                for k in ("employee_id", "activity_date", "feature_extraction_version",
                                          "model_version")):
                raise ConstraintViolation("ra_detection_consistent: detection belongs to another employee, date or "
                                          "version")
        out, inserted = self._upsert_local("risk_assessments", row, "uuid", ignore_duplicates=True)
        if inserted:
            self._audit("insert", "risk_assessments", None, {"n_rows": 1})
        return {**out, "created": inserted}

    def get_risk_assessments(self, employee_id, start_date=None, end_date_exclusive=None, scoring_version=None):
        rows = [copy.deepcopy(r) for r in self.tables["risk_assessments"].values()
                if r["employee_id"] == employee_id
                and (start_date is None or r["activity_date"] >= _iso(start_date))
                and (end_date_exclusive is None or r["activity_date"] < _iso(end_date_exclusive))
                and (scoring_version is None or r["scoring_version"] == scoring_version)]
        return sorted(rows, key=lambda r: r["activity_date"])

    def attach_alert_risk(self, alert_id, assessment):
        a = self._alert_by_id(alert_id)
        if a is None:
            raise ConstraintViolation("alert does not exist")
        if assessment.get("employee_id") != a["employee_id"]:
            raise ConstraintViolation("alerts_risk_assessment_same_employee")
        if a.get("risk_scoring_version") and a["risk_scoring_version"] != assessment["scoring_version"]:
            return {**copy.deepcopy(a), "attached": False,
                    "reason": f"alert already scored by {a['risk_scoring_version']}; not replaced"}
        if a.get("risk_assessment_id") == assessment["id"]:
            return {**copy.deepcopy(a), "attached": False, "reason": "already attached"}
        if assessment.get("daily_score") is None:
            return {**copy.deepcopy(a), "attached": False, "reason": "assessment has no score (not_assessed)"}
        a.update({"risk_score": round(float(assessment["daily_score"]), 2), "risk_assessment_id": assessment["id"],
                  "risk_scoring_version": assessment["scoring_version"], "updated_at": _now()})
        self._audit("risk_score_set", "alerts", alert_id, {"risk_score": a["risk_score"],
                                                          "risk_assessment_id": assessment["id"],
                                                          "risk_scoring_version": assessment["scoring_version"]})
        return {**copy.deepcopy(a), "attached": True}

    # -- agent intelligence (migration 005, emulated) -----------------------
    def insert_agent_result(self, row):
        validate_agent_result_row(row)
        ra = next((r for r in self.tables["risk_assessments"].values() if r["id"] == row["risk_assessment_id"]), None)
        keys = ("employee_id", "activity_date", "feature_extraction_version", "model_version", "scoring_version")
        if ra is None or any((_iso(ra[k]) != _iso(row[k])) if k.endswith("date") else ra[k] != row[k] for k in keys):
            raise ConstraintViolation("ar_assessment_consistent: assessment belongs to another employee, day or version")
        out, inserted = self._upsert_local("agent_results", row, "uuid", ignore_duplicates=True)
        if inserted:
            self._audit("insert", "agent_results", None, {"n_rows": 1})
        return {**out, "created": inserted}

    def insert_agent_results_batch(self, rows: list[dict], batch_size: int = 200) -> dict:
        created = sum(1 for r in rows if self.insert_agent_result(r)["created"])
        return {"submitted": len(rows), "created": created, "existing": len(rows) - created}

    def get_agent_results(self, risk_assessment_id=None, employee_id=None):
        rows = [copy.deepcopy(r) for r in self.tables["agent_results"].values()
                if (risk_assessment_id is None or r["risk_assessment_id"] == risk_assessment_id)
                and (employee_id is None or r["employee_id"] == employee_id)]
        return sorted(rows, key=lambda r: (r["activity_date"], r["agent_name"]))

    def insert_agent_narrative(self, row):
        validate_agent_narrative_row(row)
        ar = next((r for r in self.tables["agent_results"].values() if r["id"] == row["agent_result_id"]), None)
        if ar is None or ar["employee_id"] != row["employee_id"]:
            raise ConstraintViolation("an_result_same_employee")
        out, inserted = self._upsert_local("agent_narratives", row, "uuid", ignore_duplicates=True)
        if inserted:
            self._audit("insert", "agent_narratives", None, {"n_rows": 1})
        return {**out, "created": inserted}

    def log_llm_invocation(self, row):
        validate_llm_invocation_row(row)
        self.llm_invocations.append({**copy.deepcopy(row), "id": len(self.llm_invocations) + 1,
                                     "actor": f"service_role:{self.actor}", "invoked_at": _now()})

    def table_counts(self):
        c = {t: len(v) for t, v in self.tables.items()}
        c["llm_invocations"] = len(self.llm_invocations)
        c["audit_logs"] = len(self.audit_logs)
        return c

    def storage_usage(self):
        """Payload-size estimate (JSON bytes; embeddings counted as 4 bytes/dim
        like pgvector). Excludes Postgres row/index overhead."""
        sizes = {}
        for t, rows in self.tables.items():
            total = 0
            for r in rows.values():
                if t == "behavioral_memory":
                    total += len(json.dumps({k: v for k, v in r.items() if k != "embedding"})) + 4 * 384 + 8
                else:
                    total += len(json.dumps(r))
            sizes[t] = total
        sizes["audit_logs"] = sum(len(json.dumps(a)) for a in self.audit_logs)
        return {"method": "local JSON payload estimate (no Postgres overhead/indexes)",
                "tables": sizes, "total_bytes": int(sum(sizes.values()))}

    def save_snapshot(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        data = {t: list(v.values()) for t, v in self.tables.items()}
        data["audit_logs"] = self.audit_logs
        data["_seq"] = self._seq
        path.write_text(json.dumps(data), encoding="utf-8")

    @classmethod
    def load_snapshot(cls, path: Path, **kw) -> "LocalRepository":
        repo = cls(**kw)
        data = json.loads(path.read_text(encoding="utf-8"))
        for t in repo.tables:
            for r in data.get(t, []):
                key = (r["id"],) if t == "analyst_feedback" else repo._key(t, r)
                repo.tables[t][key] = r
        repo.audit_logs = data.get("audit_logs", [])
        repo._seq = data.get("_seq", 0)
        return repo


def get_repository(backend: str | None = None, settings: Settings | None = None, **kw) -> AuraRepository:
    """Return the configured repository. backend: 'supabase' | 'local' | None (from settings)."""
    settings = settings or load_settings()
    backend = backend or settings.db_backend
    if backend == "supabase":
        return SupabaseRepository(settings=settings, **kw)
    return LocalRepository(**kw)
