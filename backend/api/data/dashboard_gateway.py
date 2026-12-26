"""Phase 10A+ dashboard reads (G1 agent findings, G2 agent trends, G3 investigation list, G4 queue counts,
G5 framework summary) over a request-scoped USER backend (user JWT + RLS; never the service key).

Every query uses an explicit column allow-list and an employee-in-scope filter (AccessContext) on top of RLS.
Reads are bounded: a keyset-paged scan stops at a hard cap and the caller is told to narrow the date range
(422 window_too_large) instead of silently truncating aggregates.

Data volume note (documented in reports/phase10a_plus_backend_implementation.md): G1/G2 aggregate narrow
columns in Python (5 round trips for the 16-employee live subset). For a production-size population a
server-side aggregate (a read-only SECURITY INVOKER view or RPC) would replace the scan; that is a proposed
migration and is NOT applied in this phase.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta

from backend.api.data.backend import Query
from backend.api.data.gateway import Gateway
from backend.api.errors import ApiError

DOMAINS = ("behavior", "device", "communication", "file_access")
AGENT_STATUSES = ("ok", "insufficient_history", "not_available", "failed")
STATUS_CATEGORIES = ("finding", "no_finding", "invalid_evidence", "insufficient_history", "not_available", "failed")
CONSENSUS_CATEGORIES = ("assessed", "insufficient_history", "not_available", "failed")
AGENT_SCAN_COLS = ("id", "risk_assessment_id", "employee_id", "activity_date", "agent_name", "agent_version",
                   "result_kind", "status", "signal_strength", "created_at")
ASSESS_SCAN_COLS = ("id", "employee_id", "activity_date", "risk_band", "assessment_status")
TIMELINE_LIST_COLS = ("id", "employee_id", "source_dataset", "activity_date", "risk_assessment_id", "alert_id",
                      "mode", "window_start", "window_end", "cutoff", "n_items", "patterns", "stats",
                      "builder_version", "sequence_rules_version", "normalization_version", "index_version",
                      "created_at")
MAPPING_SCAN_COLS = ("id", "timeline_id", "technique_id", "technique_name", "status", "phase", "evidence_strength",
                     "post_assessment_context", "attack_version", "mapping_table_version")
REC_SCAN_COLS = ("id", "timeline_id", "recommendation_id", "framework", "control_id", "kb_version",
                 "framework_version")
STATUS_RANK = {"candidate_mapping": 3, "context_only": 2, "no_mapping": 1}
AGENT_SCAN_CAP = 60000
ASSESS_SCAN_CAP = 20000
TIMELINE_SCAN_CAP = 2000
IN_CHUNK = 100


def categorize(row: dict) -> str:
    """One status category per DOMAIN agent result (005: strength is null unless status = ok).
      ok + strength > 0   -> finding
      ok + strength = 0   -> no_finding (assessed, nothing notable)
      ok + strength null  -> invalid_evidence (allowed by the 005 constraint and the agent contract, but it carries no
                             assessable signal: never converted to 0, never a finding, never a no_finding)
      insufficient_history / not_available / failed -> themselves
    An unknown status (impossible under the 005 CHECK) is reported as failed rather than hidden."""
    st = row.get("status")
    if st == "ok":
        s = row.get("signal_strength")
        if s is None:
            return "invalid_evidence"
        return "finding" if float(s) > 0 else "no_finding"
    return st if st in AGENT_STATUSES else "failed"


def categorize_consensus(row: dict) -> str:
    """Consensus rows never carry a strength (005: rk_consensus_no_strength), so status ok means 'assessed'."""
    st = row.get("status")
    if st == "ok":
        return "assessed"
    return st if st in AGENT_STATUSES else "failed"


def _empty_totals(names) -> dict:
    return {n: {**{c: 0 for c in STATUS_CATEGORIES}, "total": 0} for n in names}


def _empty_consensus() -> dict:
    return {**{c: 0 for c in CONSENSUS_CATEGORIES}, "total": 0}


class DashboardGateway(Gateway):

    # ---- bounded scans -----------------------------------------------------------------------------
    def _scan(self, table: str, cols: tuple, filters: list, cap: int) -> list[dict]:
        out, after = [], None
        while True:
            n = min(1000, cap + 1 - len(out))
            rows = self.b.select(Query(table, cols, filters, [("id", False)], n,
                                       None if after is None else ("id", False, after, after)))
            out += rows
            if len(out) > cap:
                raise ApiError(422, "window_too_large", f"More than {cap} {table} rows match; narrow the date range.")
            if len(rows) < n:
                return out
            after = rows[-1]["id"]

    def _scan_in(self, table: str, cols: tuple, col: str, values: list, cap: int) -> list[dict]:
        out = []
        for i in range(0, len(values), IN_CHUNK):
            out += self._scan(table, cols, [(col, "in", values[i:i + IN_CHUNK])], cap - len(out))
        return out

    def employee_codes(self) -> dict:
        rows = self.b.select(Query("employees", ("id", "source_user_id"),
                                   [("source_dataset", "in", sorted(self.datasets))], [("id", False)], 10000))
        return {r["id"]: r["source_user_id"] for r in rows}

    @staticmethod
    def _date_filters(d_from: date | None, d_to: date | None) -> list:
        f = []
        if d_from:
            f.append(("activity_date", "gte", d_from.isoformat()))
        if d_to:
            f.append(("activity_date", "lte", d_to.isoformat()))
        return f

    # ---- G1 / G2 base data ---------------------------------------------------------------------------
    def agent_base(self, emp_ids: list[str], scoring_version: str, d_from, d_to) -> dict:
        """Current-scoring-version agent results joined to their assessment, de-duplicated to ONE row per
        (risk_assessment_id, agent_name) (the newest created_at, then agent_version, then id)."""
        if not emp_ids:
            return {"rows": [], "assessments": {}, "duplicates_removed": 0, "excluded_other_version": 0}
        df = self._date_filters(d_from, d_to)
        scope = [("employee_id", "in", emp_ids)]
        ra = self._scan("risk_assessments", ASSESS_SCAN_COLS,
                        scope + df + [("scoring_version", "eq", scoring_version)], ASSESS_SCAN_CAP)
        ag = self._scan("agent_results", AGENT_SCAN_COLS,
                        scope + df + [("scoring_version", "eq", scoring_version)], AGENT_SCAN_CAP)
        amap = {r["id"]: r for r in ra}
        best, excluded = {}, 0
        for r in ag:
            if r["risk_assessment_id"] not in amap:
                excluded += 1                     # agent row of an assessment outside this scoring version/scope
                continue
            k = (r["risk_assessment_id"], r["agent_name"])
            cur = best.get(k)
            rank = (str(r.get("created_at") or ""), str(r.get("agent_version") or ""), str(r["id"]))
            if cur is None or rank > cur[0]:
                best[k] = (rank, r)
        rows = [v[1] for v in best.values()]
        return {"rows": rows, "assessments": amap, "duplicates_removed": len(ag) - excluded - len(rows),
                "excluded_other_version": excluded}

    @staticmethod
    def totals(rows: list[dict], assessments: dict, domains=DOMAINS) -> dict:
        """Per-domain status totals (agent rows only)."""
        t = _empty_totals(list(domains))
        for r in rows:
            if r.get("result_kind") == "consensus" or r["agent_name"] not in t:
                continue
            c = categorize(r)
            t[r["agent_name"]][c] += 1
            t[r["agent_name"]]["total"] += 1
        return t

    @staticmethod
    def consensus_totals(rows: list[dict]) -> dict:
        t = _empty_consensus()
        for r in rows:
            if r.get("result_kind") == "consensus":
                t[categorize_consensus(r)] += 1
                t["total"] += 1
        return t

    # ---- G3 -------------------------------------------------------------------------------------------
    def list_timelines(self, page, emp_ids, dataset=None, mode=None, employee_id=None, d_from=None, d_to=None):
        ds = sorted(self.datasets if dataset is None else (self.datasets & {dataset}))
        if not ds or not emp_ids:
            return []
        f = [("source_dataset", "in", ds), ("employee_id", "in", [employee_id] if employee_id else emp_ids)]
        if mode:
            f.append(("mode", "eq", mode))
        f += self._date_filters(d_from, d_to)
        ks = (page.sort, page.desc, page.after[0], page.after[1]) if page.after else None
        return self.b.select(Query("investigation_timelines", TIMELINE_LIST_COLS, f,
                                   [(page.sort, page.desc), ("id", page.desc)], page.limit + 1, ks))

    def mappings_for(self, timeline_ids: list[str]) -> list[dict]:
        return self._scan_in("attack_mappings", MAPPING_SCAN_COLS, "timeline_id", timeline_ids, 50000) \
            if timeline_ids else []

    def recs_for(self, timeline_ids: list[str]) -> list[dict]:
        return self._scan_in("security_recommendations", REC_SCAN_COLS, "timeline_id", timeline_ids, 100000) \
            if timeline_ids else []

    # ---- G5 -------------------------------------------------------------------------------------------
    def timelines_in_scope(self, emp_ids, dataset=None, d_from=None, d_to=None) -> list[dict]:
        ds = sorted(self.datasets if dataset is None else (self.datasets & {dataset}))
        if not ds or not emp_ids:
            return []
        return self._scan("investigation_timelines", ("id", "employee_id", "activity_date", "mode", "source_dataset"),
                          [("source_dataset", "in", ds), ("employee_id", "in", emp_ids),
                           *self._date_filters(d_from, d_to)], TIMELINE_SCAN_CAP)


# =====================================================================================================
# pure aggregation helpers (unit-tested directly)
# =====================================================================================================
def period_start(d: date, bucket: str) -> date:
    return d if bucket == "day" else d - timedelta(days=d.weekday())        # ISO week, Monday start


def trend_points(rows: list[dict], assessments: dict, bucket: str, min_strength: float, domains) -> dict:
    """Per period: risk assessments (denominator), their status breakdown, findings per domain and
    employee-days with >=1 finding. Periods without any assessment are NOT emitted (gaps, not zeros)."""
    pts = defaultdict(lambda: {"risk_assessments": 0, "complete": 0, "incomplete": 0, "not_assessed": 0,
                               "findings": Counter(), "days_with_findings": set(), "agent_unavailable": 0,
                               "insufficient_history": 0, "invalid": 0})
    for a in assessments.values():
        p = pts[period_start(date.fromisoformat(str(a["activity_date"])[:10]), bucket)]
        p["risk_assessments"] += 1
        st = a.get("assessment_status")
        if st in ("complete", "incomplete", "not_assessed"):
            p[st] += 1
    for r in rows:
        if r.get("result_kind") == "consensus" or r["agent_name"] not in domains:
            continue
        p = pts[period_start(date.fromisoformat(str(r["activity_date"])[:10]), bucket)]
        c = categorize(r)
        if c == "finding" and r["signal_strength"] >= min_strength:
            p["findings"][r["agent_name"]] += 1
            p["days_with_findings"].add(r["risk_assessment_id"])
        elif c in ("not_available", "failed"):
            p["agent_unavailable"] += 1
        elif c == "invalid_evidence":
            p["invalid"] += 1
        elif c == "insufficient_history":
            p["insufficient_history"] += 1
    out = []
    for k in sorted(pts):
        p = pts[k]
        out.append({"period_start": k, "period_end": k if bucket == "day" else k + timedelta(days=6),
                    "risk_assessments": p["risk_assessments"],
                    "assessed_employee_days": p["complete"] + p["incomplete"],
                    "assessment_status": {"complete": p["complete"], "incomplete": p["incomplete"],
                                          "not_assessed": p["not_assessed"]},
                    "findings": {d: p["findings"].get(d, 0) for d in domains},
                    "employee_days_with_findings": len(p["days_with_findings"]),
                    "agent_results_insufficient_history": p["insufficient_history"],
                    "agent_results_unavailable_or_failed": p["agent_unavailable"],
                    "agent_results_invalid_evidence": p["invalid"]})
    gaps = []
    if out:
        step = timedelta(days=1 if bucket == "day" else 7)
        cur, have = out[0]["period_start"], {o["period_start"] for o in out}
        while cur <= out[-1]["period_start"]:
            if cur not in have:
                gaps.append(cur)
            cur += step
    return {"points": out, "periods_without_data": gaps}


def framework_counts(timelines: list[dict], mappings: list[dict], recs: list[dict]) -> dict:
    """Counting units (no double counting across the two investigation views of one employee-day):
      * ATT&CK unit = (employee_id, activity_date, technique_id). If any DETECTION-TIME timeline of that
        employee-day holds the technique, the unit is a detection-time unit with its strongest status
        there; otherwise it is a retrospective-only unit (it exists only with post-assessment evidence).
      * NIST unit = (employee_id, activity_date, recommendation_id), same precedence.
    Raw stored-row counts are reported separately."""
    tl = {t["id"]: t for t in timelines}
    att = {}
    raw_status = Counter()
    phase_counts = Counter()
    versions = {"attack_version": set(), "mapping_table_version": set(), "kb_version": set()}
    names = {}
    for m in mappings:
        t = tl.get(m["timeline_id"])
        if t is None:
            continue
        raw_status[m["status"]] += 1
        phase_counts[m["phase"]] += 1
        versions["attack_version"].add(m.get("attack_version"))
        versions["mapping_table_version"].add(m.get("mapping_table_version"))
        names[m["technique_id"]] = m.get("technique_name")
        k = (t["employee_id"], str(t["activity_date"]), m["technique_id"])
        e = att.setdefault(k, {"dt": None, "retro": None, "post": False})
        slot = "dt" if t["mode"] == "detection_time" else "retro"
        if e[slot] is None or STATUS_RANK[m["status"]] > STATUS_RANK[e[slot]]:
            e[slot] = m["status"]
        e["post"] = e["post"] or bool(m.get("post_assessment_context"))
    dt_units, retro_units, per_tech = Counter(), Counter(), defaultdict(Counter)
    for (emp, d, tech), e in att.items():
        if e["dt"] is not None:
            dt_units[e["dt"]] += 1
            per_tech[tech][f"detection_time_{e['dt']}"] += 1
        else:
            retro_units[e["retro"]] += 1
            per_tech[tech][f"retrospective_only_{e['retro']}"] += 1
    techniques = sorted(
        ({"technique_id": t, "technique_name": names.get(t),
          "detection_time_candidate_units": c.get("detection_time_candidate_mapping", 0),
          "detection_time_context_units": c.get("detection_time_context_only", 0),
          "retrospective_only_candidate_units": c.get("retrospective_only_candidate_mapping", 0),
          "retrospective_only_context_units": c.get("retrospective_only_context_only", 0)}
         for t, c in per_tech.items()
         if any(k.endswith(("candidate_mapping", "context_only")) for k in c)),
        key=lambda x: (-(x["detection_time_candidate_units"] + x["retrospective_only_candidate_units"]),
                       x["technique_id"]))
    nist, by_fw_raw = {}, Counter()
    for r in recs:
        t = tl.get(r["timeline_id"])
        if t is None:
            continue
        by_fw_raw[r["framework"]] += 1
        versions["kb_version"].add(r.get("kb_version"))
        k = (t["employee_id"], str(t["activity_date"]), r["recommendation_id"])
        e = nist.setdefault(k, {"dt": False, "fw": r["framework"], "control": r["control_id"]})
        e["dt"] = e["dt"] or t["mode"] == "detection_time"
    fw_units, ctrl = Counter(), Counter()
    for e in nist.values():
        fw_units[(e["fw"], "detection_time" if e["dt"] else "retrospective_only")] += 1
        ctrl[(e["fw"], e["control"])] += 1
    employee_days = {(t["employee_id"], str(t["activity_date"])) for t in timelines}
    return {
        "investigations": {"timelines": len(timelines),
                           "by_mode": dict(Counter(t["mode"] for t in timelines)),
                           "employee_days": len(employee_days)},
        "attack": {
            "unit": "employee-day x technique (detection-time view takes precedence; see definitions)",
            "detection_time_units": {s: dt_units.get(s, 0) for s in STATUS_RANK},
            "retrospective_only_units": {s: retro_units.get(s, 0) for s in STATUS_RANK},
            "stored_rows_by_status": {s: raw_status.get(s, 0) for s in STATUS_RANK},
            "stored_rows_by_phase": dict(phase_counts),
            "techniques": techniques[:25]},
        "nist": {
            "unit": "employee-day x recommendation (detection-time view takes precedence)",
            "units_by_framework": [{"framework": fw, "view": v, "units": n} for (fw, v), n in sorted(fw_units.items())],
            "stored_rows_by_framework": dict(by_fw_raw),
            "top_controls": [{"framework": fw, "control_id": c, "employee_day_units": n}
                             for (fw, c), n in sorted(ctrl.items(), key=lambda x: (-x[1], x[0]))[:15]]},
        "versions": {k: sorted(v for v in vs if v) for k, vs in versions.items()},
    }


def run_counts(jobs: dict, backend_factory) -> dict:
    """COUNT-only queries, concurrently, each on its own user backend (same pattern as dashboard_counts)."""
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
