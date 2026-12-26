"""Business queries for the API over a request-scoped backend.

Every query selects an explicit column allow-list (never `*` for responses) and every employee-scoped
query is ALSO filtered by the caller's datasets in Python (AccessContext), on top of RLS in the database.
Objects outside the caller's scope are reported as "not found" so their existence is not revealed.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import date

from backend.api.data.backend import Query
from backend.api.pagination import Page

FEATURES = ("logon_count", "logoff_count", "after_hours_logon", "weekend_logon", "distinct_pcs", "usb_connect",
            "usb_disconnect", "usb_connect_after_hours", "http_visits", "http_after_hours", "http_job_sites",
            "http_leak_sites", "http_cloud_storage", "day_of_week", "is_weekend")
EMPLOYEE_COLS = ("id", "source_dataset", "source_user_id", "department", "role", "business_unit",
                 "functional_unit", "team", "is_active", "created_at")          # no directory_snapshot
ACTIVITY_COLS = ("id", "employee_id", "activity_date", "feature_extraction_version", "activity_present",
                 "completeness_status", "data_completeness", "email_evidence", "file_evidence", *FEATURES)
BASELINE_COLS = ("id", "employee_id", "baseline_date", "window_days", "day_scope", "n_observations",
                 "min_required", "status", "history_start", "history_end", "feature_means", "feature_stds",
                 "feature_medians", "feature_mads", "robust_stats", "baseline_version", "feature_extraction_version")
RISK_LIST_COLS = ("id", "employee_id", "activity_date", "daily_score", "accumulated_score", "risk_band",
                  "assessment_status", "coverage", "scoring_version", "model_version", "feature_extraction_version",
                  "baseline_version", "detection_id", "created_at")
RISK_DETAIL_COLS = RISK_LIST_COLS + ("contributions", "corroboration", "temporal", "supporting_evidence",
                                     "data_quality_warnings")
DETECTION_COLS = ("id", "employee_id", "activity_date", "xgboost_score", "classification", "threshold_value",
                  "threshold_version", "model_version", "isolation_forest_score", "shap_explanations",
                  "behavioral_deviations", "data_quality_warnings", "feature_extraction_version",
                  "baseline_version", "created_at")
AGENT_COLS = ("id", "risk_assessment_id", "employee_id", "activity_date", "agent_name", "agent_version",
              "result_kind", "status", "signal_strength", "finding", "evidence", "historical_context",
              "missing_information", "data_quality_warnings", "details", "disclaimer", "schema_version",
              "scoring_version", "latency_ms", "created_at")
ALERT_COLS = ("id", "employee_id", "detection_id", "status", "alert_source", "risk_score", "risk_assessment_id",
              "risk_scoring_version", "created_at", "updated_at")
ALERT_DETAIL_COLS = ALERT_COLS + ("supporting_evidence",)
FEEDBACK_COLS = ("id", "alert_id", "analyst_id", "review_outcome", "review_notes", "reviewed_at")
TIMELINE_COLS = ("id", "employee_id", "source_dataset", "activity_date", "risk_assessment_id", "alert_id", "mode",
                 "window_start", "window_end", "cutoff", "timeline_key", "normalization_version", "index_version",
                 "builder_version", "sequence_rules_version", "url_category_version", "n_items", "items",
                 "patterns", "stats", "warnings", "disclaimer", "created_at")
MAPPING_COLS = ("id", "timeline_id", "technique_id", "technique_name", "tactics", "attack_version",
                "mapping_rule_id", "mapping_rule_version", "mapping_table_version", "status", "evidence_strength",
                "supporting_patterns", "event_refs", "observed_behavior", "required_unobserved", "limitations",
                "reference_url", "phase", "post_assessment_context", "disclaimer")
REC_COLS = ("id", "timeline_id", "recommendation_id", "rule_version", "kb_version", "framework",
            "framework_version", "control_id", "official_text", "trigger", "explanation", "organizational_action",
            "source_url", "limitations", "disclaimer")
AUDIT_COLS = ("id", "actor", "action", "resource_type", "resource_id", "created_at")     # details omitted
ALERT_STATUSES = ("open", "under_review", "closed_benign", "closed_policy_violation", "escalated", "dismissed")
BANDS = ("low", "medium", "high", "critical")
ASSESSMENT_STATUSES = ("complete", "incomplete", "not_assessed")


class Gateway:
    def __init__(self, backend, datasets: frozenset):
        self.b = backend
        self.datasets = frozenset(datasets)

    # ---- scope ------------------------------------------------------------------------------------
    def scoped_employee_ids(self) -> list[str]:
        rows = self.b.select(Query("employees", ("id",), [("source_dataset", "in", sorted(self.datasets))],
                                   order=[("id", False)], limit=10000))
        return [r["id"] for r in rows]

    def employee(self, emp_id: str) -> dict | None:
        rows = self.b.select(Query("employees", EMPLOYEE_COLS, [("id", "eq", emp_id)], limit=1))
        return rows[0] if rows and rows[0]["source_dataset"] in self.datasets else None

    def employee_by_code(self, code: str, dataset: str) -> dict | None:
        if dataset not in self.datasets:
            return None
        rows = self.b.select(Query("employees", EMPLOYEE_COLS, [("source_user_id", "eq", code),
                                                                ("source_dataset", "eq", dataset)], limit=1))
        return rows[0] if rows else None

    def _in_scope(self, row: dict | None) -> dict | None:
        if row is None:
            return None
        return row if self.employee(row["employee_id"]) is not None else None

    # ---- employees --------------------------------------------------------------------------------
    def list_employees(self, page: Page, department: str | None, role: str | None, dataset: str | None):
        ds = sorted(self.datasets if dataset is None else (self.datasets & {dataset}))
        if not ds:
            return []
        f = [("source_dataset", "in", ds)]
        if department:
            f.append(("department", "eq", department))
        if role:
            f.append(("role", "eq", role))
        order = [(page.sort, page.desc), ("id", page.desc)]
        ks = (page.sort, page.desc, page.after[0], page.after[1]) if page.after else None
        return self.b.select(Query("employees", EMPLOYEE_COLS, f, order, page.limit + 1, ks))

    def latest_risk(self, emp_ids: list[str], scoring_version: str) -> dict:
        """Latest employee risk := the assessment with the greatest activity_date for the current scoring
        version (any assessment status). Employees without one get None (never 'low')."""
        if not emp_ids:
            return {}
        rows = self.b.select(Query("risk_assessments", ("employee_id", "activity_date", "daily_score",
                                                        "accumulated_score", "risk_band", "assessment_status", "id"),
                                   [("employee_id", "in", emp_ids), ("scoring_version", "eq", scoring_version)],
                                   [("activity_date", True), ("id", True)], limit=min(20000, 1000 * len(emp_ids))))
        out = {}
        for r in rows:
            out.setdefault(r["employee_id"], r)
        return out

    def activity(self, emp_id, d_from: date, d_to: date, limit: int):
        return self.b.select(Query("daily_activity_features", ACTIVITY_COLS,
                                   [("employee_id", "eq", emp_id), ("activity_date", "gte", d_from.isoformat()),
                                    ("activity_date", "lte", d_to.isoformat())], [("activity_date", False)], limit))

    def baselines(self, emp_id, d: date):
        return self.b.select(Query("behavioral_baselines", BASELINE_COLS,
                                   [("employee_id", "eq", emp_id), ("baseline_date", "eq", d.isoformat())],
                                   [("window_days", False), ("day_scope", False), ("id", False)], 50))

    def risk_history(self, emp_id, page: Page, scoring_version: str, d_from=None, d_to=None):
        f = [("employee_id", "eq", emp_id), ("scoring_version", "eq", scoring_version)]
        if d_from:
            f.append(("activity_date", "gte", d_from.isoformat()))
        if d_to:
            f.append(("activity_date", "lte", d_to.isoformat()))
        ks = (page.sort, page.desc, page.after[0], page.after[1]) if page.after else None
        return self.b.select(Query("risk_assessments", RISK_LIST_COLS, f, [(page.sort, page.desc), ("id", page.desc)],
                                   page.limit + 1, ks))

    def assessment(self, ra_id):
        rows = self.b.select(Query("risk_assessments", RISK_DETAIL_COLS, [("id", "eq", ra_id)], limit=1))
        return self._in_scope(rows[0] if rows else None)

    def detection(self, det_id):
        rows = self.b.select(Query("detection_results", DETECTION_COLS, [("id", "eq", det_id)], limit=1))
        return self._in_scope(rows[0] if rows else None)

    def agents(self, ra_id):
        return self.b.select(Query("agent_results", AGENT_COLS, [("risk_assessment_id", "eq", ra_id)],
                                   [("agent_name", False), ("id", False)], 20))

    # ---- alerts -----------------------------------------------------------------------------------
    def list_alerts(self, page: Page, emp_ids: list[str], status=None, source=None, employee_id=None):
        f = [("employee_id", "in", [employee_id] if employee_id else emp_ids)]
        if status:
            f.append(("status", "eq", status))
        if source:
            f.append(("alert_source", "eq", source))
        ks = (page.sort, page.desc, page.after[0], page.after[1]) if page.after else None
        return self.b.select(Query("alerts", ALERT_COLS, f, [(page.sort, page.desc), ("id", page.desc)],
                                   page.limit + 1, ks))

    def alert(self, alert_id, detail=True):
        rows = self.b.select(Query("alerts", ALERT_DETAIL_COLS if detail else ALERT_COLS, [("id", "eq", alert_id)],
                                   limit=1))
        return self._in_scope(rows[0] if rows else None)

    def cas_alert_status(self, alert_id, expected_status, expected_updated_at, new_status):
        """Atomic compare-and-set: ONE `UPDATE alerts SET status=… WHERE id=… AND status=… AND updated_at=…`."""
        return self.b.update_where("alerts", {"status": new_status},
                                   [("id", "eq", alert_id), ("status", "eq", expected_status),
                                    ("updated_at", "eq", expected_updated_at)])

    def feedback(self, alert_id):
        return self.b.select(Query("analyst_feedback", FEEDBACK_COLS, [("alert_id", "eq", alert_id)],
                                   [("reviewed_at", True), ("id", True)], 200))

    def add_feedback(self, row):
        return self.b.insert("analyst_feedback", row)

    # ---- dashboard --------------------------------------------------------------------------------
    def dashboard_counts(self, emp_ids, scoring_version, backend_factory, d_from=None, d_to=None) -> dict:
        """COUNT queries only (no table scans into Python). Run concurrently, each on its own backend."""
        e = [("employee_id", "in", emp_ids)]
        dr = []
        if d_from:
            dr.append(("activity_date", "gte", d_from.isoformat()))
        if d_to:
            dr.append(("activity_date", "lte", d_to.isoformat()))
        ra = e + dr + [("scoring_version", "eq", scoring_version)]
        jobs = {"assessed": ("risk_assessments", ra), "feature_days": ("daily_activity_features", e + dr),
                "detections": ("detection_results", e + dr),
                "ml_flags": ("detection_results", e + dr + [("classification", "eq", "suspicious")]),
                "alerts": ("alerts", e), "band_none": ("risk_assessments", ra + [("risk_band", "is_null", None)])}
        for b in BANDS:
            jobs[f"band_{b}"] = ("risk_assessments", ra + [("risk_band", "eq", b)])
        for s in ASSESSMENT_STATUSES:
            jobs[f"status_{s}"] = ("risk_assessments", ra + [("assessment_status", "eq", s)])
        for s in ALERT_STATUSES:
            jobs[f"alert_status_{s}"] = ("alerts", e + [("status", "eq", s)])
        for s in ("xgboost_threshold", "risk_engine"):
            jobs[f"alert_source_{s}"] = ("alerts", e + [("alert_source", "eq", s)])

        def run(item):
            k, (t, f) = item
            b = backend_factory()
            try:
                return k, b.count(t, f), getattr(b, "round_trips", 1)
            finally:
                b.close()
        with ThreadPoolExecutor(max_workers=6) as ex:
            res = list(ex.map(run, jobs.items()))
        return {"counts": {k: v for k, v, _ in res}, "round_trips": sum(n for _, _, n in res)}

    def trend_rows(self, emp_ids, scoring_version, d_from: date, d_to: date):
        """Bounded fetch of two narrow columns for a date range of at most `trends_max_days`."""
        out, after = [], None
        while True:
            ks = ("activity_date", False, after[0], after[1]) if after else None
            rows = self.b.select(Query("risk_assessments", ("id", "activity_date", "risk_band", "assessment_status"),
                                       [("employee_id", "in", emp_ids), ("scoring_version", "eq", scoring_version),
                                        ("activity_date", "gte", d_from.isoformat()),
                                        ("activity_date", "lte", d_to.isoformat())],
                                       [("activity_date", False), ("id", False)], 1000, ks))
            out += rows
            if len(rows) < 1000:
                return out
            after = (rows[-1]["activity_date"], rows[-1]["id"])

    def versions(self, scoring_version) -> dict:
        cfg = self.b.select(Query("risk_scoring_config", ("scoring_version", "config_sha256", "band_basis",
                                                          "band_thresholds", "aggregation_method", "half_life_days"),
                                  [("scoring_version", "eq", scoring_version)], limit=1))
        emp = self.scoped_employee_ids()[:200]
        det = self.b.select(Query("detection_results", ("threshold_value", "threshold_version", "model_version",
                                                        "feature_extraction_version"),
                                  [("employee_id", "in", emp)], [("created_at", True)], 1)) if emp else []
        return {"scoring": cfg[0] if cfg else None, "detection": det[0] if det else None}

    # ---- investigations / frameworks ---------------------------------------------------------------
    def timeline(self, tid):
        rows = self.b.select(Query("investigation_timelines", TIMELINE_COLS, [("id", "eq", tid)], limit=1))
        r = rows[0] if rows else None
        return r if r and r["source_dataset"] in self.datasets and self.employee(r["employee_id"]) else None

    def mappings(self, tid):
        return self.b.select(Query("attack_mappings", MAPPING_COLS, [("timeline_id", "eq", tid)],
                                   [("technique_id", False), ("id", False)], 100))

    def recommendations(self, tid):
        return self.b.select(Query("security_recommendations", REC_COLS, [("timeline_id", "eq", tid)],
                                   [("recommendation_id", False), ("framework", False), ("id", False)], 500))

    def risk_assessment_for_day(self, emp_id, d: date, scoring_version):
        rows = self.b.select(Query("risk_assessments", ("id", "employee_id", "activity_date", "risk_band"),
                                   [("employee_id", "eq", emp_id), ("activity_date", "eq", d.isoformat()),
                                    ("scoring_version", "eq", scoring_version)], limit=1))
        return rows[0] if rows else None

    def alert_for_day(self, emp_id, d: date):
        dets = self.b.select(Query("detection_results", ("id",), [("employee_id", "eq", emp_id),
                                                                  ("activity_date", "eq", d.isoformat())], limit=5))
        if not dets:
            return None
        rows = self.b.select(Query("alerts", ALERT_COLS, [("detection_id", "in", [x["id"] for x in dets])], limit=1))
        return rows[0] if rows else None

    # ---- audit ------------------------------------------------------------------------------------
    def audit_logs(self, page: Page, resource_type=None, action=None):
        f = []
        if resource_type:
            f.append(("resource_type", "eq", resource_type))
        if action:
            f.append(("action", "eq", action))
        ks = (page.sort, page.desc, page.after[0], page.after[1]) if page.after else None
        return self.b.select(Query("audit_logs", AUDIT_COLS, f, [(page.sort, page.desc), ("id", page.desc)],
                                   page.limit + 1, ks))
