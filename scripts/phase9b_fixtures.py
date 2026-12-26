"""Representative seed data for the Phase 9b local SQL / HTTP tests (throwaway database only).

Seeded BEFORE 009 is applied (as an existing deployment would be): the risk_v1.0 configuration row (real content of
models/risk_scoring/scoring_config_v1.json, mapped by repositories.risk_config_row), employees in two datasets,
daily features, detections, risk assessments, alerts, behavioural memory and two investigations with NIST
recommendations. Nothing here is CERT data: codes and values are synthetic.
"""

from __future__ import annotations

import json
from datetime import date, timedelta

from backend.core.config import PROJECT_ROOT
from validate_migrations_local import vec

DS_A, DS_B = "cert_r4.2", "cert_r5.2"
USERS = {  # name -> (uuid, role, datasets, cross_employee)
    "analyst_a": ("a0000000-0000-4000-8000-000000000001", "analyst", [DS_A], False),
    "analyst_a2": ("a0000000-0000-4000-8000-000000000002", "analyst", [DS_A], False),
    "senior_a": ("a0000000-0000-4000-8000-000000000003", "senior_analyst", [DS_A], True),
    "senior_b": ("a0000000-0000-4000-8000-000000000004", "senior_analyst", [DS_A], False),
    "admin": ("a0000000-0000-4000-8000-000000000005", "admin", [DS_A, DS_B], True),
    "admin2": ("a0000000-0000-4000-8000-000000000006", "admin", [DS_A], False),
    "auditor": ("a0000000-0000-4000-8000-000000000007", "auditor", [], False),
    "analyst_b": ("a0000000-0000-4000-8000-000000000008", "analyst", [DS_B], False),
    "revocable": ("a0000000-0000-4000-8000-000000000009", "analyst", [DS_A], False),
    "outsider": ("a0000000-0000-4000-8000-00000000000f", None, [], False),
}
EMP = {"EA1": ("e0000000-0000-4000-8000-0000000000a1", DS_A, "AAA0001"),
       "EA2": ("e0000000-0000-4000-8000-0000000000a2", DS_A, "BBB0002"),
       "EB1": ("e0000000-0000-4000-8000-0000000000b1", DS_B, "CCC0003")}
DAYS = {"EA1": 12, "EA2": 8, "EB1": 3}
START = date(2010, 6, 1)


def uid(name):
    return USERS[name][0]


def _hex(prefix: str, emp: str, n: int) -> str:
    code = {"EA1": "a1", "EA2": "a2", "EB1": "b1"}[emp]
    return f"{prefix}0000000-0000-4000-8000-0000{code}0000{n:02d}"


def det_id(emp, n):
    return _hex("d", emp, n)


def ra_id(emp, n):
    return _hex("c", emp, n)


def alert_id(emp, n):
    return _hex("f", emp, n)


def daf_ref(emp, n):
    return f"daf-{emp}-{n}"


def day(n) -> date:
    return START + timedelta(days=n - 1)


def risk_v1_row() -> dict:
    from backend.database.repositories import risk_config_row
    from backend.services.feedback.canonical import candidate_config_from_row, config_sha256
    cfg = json.loads((PROJECT_ROOT / "models/risk_scoring/scoring_config_v1.json").read_text(encoding="utf-8"))
    row = risk_config_row(cfg, "0" * 64)
    row["config_sha256"] = config_sha256(candidate_config_from_row(row))
    return row


def _j(v) -> str:
    return "'" + json.dumps(v).replace("'", "''") + "'::jsonb"


def _arr(v) -> str:
    return "'{" + ",".join(v) + "}'"


def seed_sql() -> str:
    r = risk_v1_row()
    out = [
        "insert into risk_scoring_config(scoring_version, aggregation_method, source_weights, required_sources, "
        "optional_sources, normalization, ueba_metric_weights, corroboration, coverage, band_thresholds, band_basis, "
        f"temporal, half_life_days, config_sha256, provenance) values ('risk_v1.0', '{r['aggregation_method']}', "
        f"{_j(r['source_weights'])}, {_arr(r['required_sources'])}, {_arr(r['optional_sources'])}, "
        f"{_j(r['normalization'])}, {_j(r['ueba_metric_weights'])}, {_j(r['corroboration'])}, {_j(r['coverage'])}, "
        f"{_j(r['band_thresholds'])}, '{r['band_basis']}', {_j(r['temporal'])}, {r['half_life_days']}, "
        f"'{r['config_sha256']}', {_j(r['provenance'])});"]
    for name, (u, role, ds, cross) in USERS.items():
        if role:
            out.append(f"insert into aura_user_access(user_id, app_role, allowed_source_datasets, "
                       f"can_view_reviewed_incidents) values ('{u}', '{role}', {_arr(ds)}, {str(cross).lower()});")
    for code, (eid, ds, src) in EMP.items():
        out.append(f"insert into employees(id, source_dataset, source_user_id, role) values ('{eid}', '{ds}', '{src}', "
                   f"'Engineer');")
        for n in range(1, DAYS[code] + 1):
            d = day(n)
            dw = d.weekday()
            out.append(
                "insert into daily_activity_features(employee_id, activity_date, logon_count, logoff_count, "
                "after_hours_logon, weekend_logon, distinct_pcs, usb_connect, usb_disconnect, usb_connect_after_hours, "
                "http_visits, http_after_hours, http_job_sites, http_leak_sites, http_cloud_storage, day_of_week, "
                "is_weekend, data_completeness, completeness_status, activity_present, feature_extraction_version) "
                f"values ('{eid}', '{d}', {2 + n % 3}, 2, {n % 2}, 0, 1, {n % 4}, {n % 4}, 0, {20 + n}, 0, 0, 0, 0, "
                f"{dw}, {int(dw >= 5)}, '{{\"logon\":true}}', 'complete', true, 'fx1');")
            suspicious = n % 2 == 1
            score = 0.97 if suspicious else 0.2
            out.append(
                "insert into detection_results(id, employee_id, activity_date, daily_feature_id, xgboost_score, "
                "classification, threshold_value, feature_extraction_version, model_version, threshold_version) "
                f"select '{det_id(code, n)}', '{eid}', '{d}', id, {score}, "
                f"'{'suspicious' if suspicious else 'normal'}', 0.9271, 'fx1', 'm', 'thr_v1' from daily_activity_features "
                f"where employee_id='{eid}' and activity_date='{d}' and feature_extraction_version='fx1';")
            band = "high" if suspicious else "low"
            out.append(
                "insert into risk_assessments(id, employee_id, activity_date, detection_id, feature_extraction_version, "
                "model_version, baseline_version, scoring_version, daily_score, accumulated_score, risk_band, "
                f"assessment_status, coverage, contributions) values ('{ra_id(code, n)}', '{eid}', '{d}', "
                f"'{det_id(code, n)}', 'fx1', 'm', 'b1', 'risk_v1.0', {95.0 if suspicious else 10.0}, "
                f"{60.0 if suspicious else 5.0}, '{band}', 'complete', 1, '[]');")
            out.append(f"insert into alerts(id, employee_id, detection_id, created_at) values ('{alert_id(code, n)}', "
                       f"'{eid}', '{det_id(code, n)}', '{d + timedelta(days=1)} 09:00+00');")
            out.append("insert into behavioral_memory(employee_id, activity_date, summary, embedding, "
                       "feature_extraction_version, embedding_model_version, summary_template_version) values "
                       f"('{eid}', '{d}', 'synthetic summary {code} day {n}', {vec(3 + (n % 3))}, 'fx1', 'm1', 't1');")
    # investigations with NIST recommendations (detection-time) for EA1 day 5 and EA2 day 1
    for code, n in (("EA1", 5), ("EA2", 1)):
        eid = EMP[code][0]
        d = day(n)
        out.append(
            "insert into investigation_timelines(employee_id, source_dataset, activity_date, risk_assessment_id, "
            "alert_id, mode, window_start, window_end, cutoff, normalization_version, index_version, builder_version, "
            "sequence_rules_version, url_category_version, timeline_key, items, patterns, n_items, disclaimer) values "
            f"('{eid}', '{DS_A}', '{d}', '{ra_id(code, n)}', '{alert_id(code, n)}', 'detection_time', "
            f"'{d - timedelta(days=3)}', '{d}', ('{d}'::date + 1)::timestamp, 'norm_v2', 'idx_v1', 'tb_v1', "
            f"'rules_v1', 'url_v1', '{(code + str(n)).encode().hex():0>64}', '[]'::jsonb, '[]'::jsonb, 0, "
            "'decision support');")
        for rid, fw, cid, url in (("REC-TRIAGE", "NIST CSF 2.0", "RS.MA-02", "https://doi.org/10.6028/NIST.CSWP.29"),
                                  ("REC-MEDIA-POLICY", "NIST SP 800-53 Rev. 5", "MP-7",
                                   "https://doi.org/10.6028/NIST.SP.800-53r5")):
            out.append(
                "insert into security_recommendations(timeline_id, employee_id, recommendation_id, rule_version, "
                "kb_version, framework, framework_version, control_id, official_text, trigger, explanation, "
                "organizational_action, source_url, disclaimer) select id, employee_id, "
                f"'{rid}', 'rules_v1', 'kb_v1', '{fw}', 'v', '{cid}', 'Official text', '{{\"type\":\"evidence\"}}'::jsonb, "
                f"'Synthetic explanation.', 'Organisational review only.', '{url}', 'organisational review only' "
                f"from investigation_timelines where alert_id='{alert_id(code, n)}';")
    return "\n".join(out)
