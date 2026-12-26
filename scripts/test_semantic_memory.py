"""Tests for MiniLM semantic behavioral memory and vector retrieval."""

from __future__ import annotations

import json
import re
import time
from datetime import date, timedelta

import numpy as np

from aura_test_harness import Results, ground_truth, load_local_repo, manifest

from backend.core.access import AccessContext, AccessDenied
from backend.core.config import (EMBEDDING_MODEL_VERSION, FEATURE_EXTRACTION_VERSION, SOURCE_DATASET_R42,
                                 SUMMARY_TEMPLATE_VERSION)
from backend.database.repositories import _ts
from backend.services.semantic_memory import SemanticMemory, build_summary
from test_behavioral_memory import syn_row

SYN = "synthetic_unit"
CERT = "cert_r4.2_records"


def main():
    R = Results("semantic_memory")
    repo = load_local_repo()
    man = manifest()
    emps = {e["source_user_id"]: e for e in repo.list_employees(SOURCE_DATASET_R42)}
    sem = SemanticMemory(repo)

    # ---------------- synthetic ----------------
    def t_load_once():
        t0 = time.perf_counter()
        m1 = SemanticMemory.model()
        first = time.perf_counter() - t0
        t0 = time.perf_counter()
        m2 = SemanticMemory(repo).model()
        second = time.perf_counter() - t0
        R.extra["minilm_load_sec"] = round(SemanticMemory.load_seconds, 3)
        return m1 is m2 and second < 0.01 and str(m1.device) == "cpu", \
            f"first={first:.2f}s second={second * 1000:.2f}ms device={m1.device}"
    R.run("MiniLM loaded once on CPU and reused", SYN, t_load_once)

    def t_dims():
        e = sem.embed(["Weekday activity on a Monday. One logons."])
        return e.shape == (1, 384) and abs(float(np.linalg.norm(e[0])) - 1) < 1e-5, f"shape={e.shape}"
    R.run("embeddings are 384-d and L2-normalised", SYN, t_dims)

    def t_deterministic():
        r = syn_row(date(2010, 6, 30), logon=3, http=80, usb=2)
        s1, s2 = build_summary(r), build_summary(dict(r))
        e1, e2 = sem.embed([s1])[0], sem.embed([s2])[0]
        return s1 == s2 and np.allclose(e1, e2, atol=1e-6), s1
    R.run("summaries and embeddings are deterministic", SYN, t_deterministic)

    def t_missing_text():
        comp = {"logon": True, "device": True, "http": False, "email": False, "file": True}
        s = build_summary(syn_row(date(2010, 6, 30), comp=comp))
        return "Web activity not available." in s and "Email activity not available." in s, s
    R.run("summary distinguishes unavailable streams from zero activity", SYN, t_missing_text)

    # ---------------- CERT r4.2 ----------------
    mems = list(repo.tables["behavioral_memory"].values())

    def t_pii():
        uid = re.compile(r"\b[A-Z]{3}\d{4}\b")
        bad = [m["summary"] for m in mems
               if uid.search(m["summary"]) or "@" in m["summary"] or "http" in m["summary"].lower()
               or ".com" in m["summary"] or re.search(r"\d", m["summary"]) or "PC-" in m["summary"]]
        R.extra["example_summaries"] = [m["summary"] for m in mems[:3]]
        return not bad and len(mems) == 960, f"{len(mems)} stored summaries; with ids/addresses/urls/digits: {len(bad)}"
    R.run("stored summaries contain no user IDs, addresses, URLs, PCs, file names or raw numbers", CERT, t_pii)

    def t_vectors():
        arr = np.asarray([m["embedding"] for m in mems], dtype=np.float32)
        norms = np.linalg.norm(arr, axis=1)
        return arr.shape == (960, 384) and np.allclose(norms, 1, atol=1e-4), f"shape={arr.shape} norm range={norms.min():.5f}-{norms.max():.5f}"
    R.run("960 stored vectors are 384-d unit vectors", CERT, t_vectors)

    def t_no_future_same_employee():
        viol, n = 0, 0
        for u in man["employees"]:
            e = emps[u]
            rows = repo.get_daily_features(e["id"], "2000-01-01", "2100-01-01", FEATURE_EXTRACTION_VERSION)
            for r in rows[5::11]:
                res = sem.find_similar(r, before_date=r["activity_date"], scope="same_employee", employee_id=e["id"], k=5)
                n += 1
                viol += sum(x["activity_date"] >= r["activity_date"] or x["employee_id"] != e["id"] for x in res)
        return viol == 0 and n > 0, f"{n} queries; future/other-employee results={viol}"
    R.run("same-employee retrieval never returns current/future or other employees' days", CERT, t_no_future_same_employee)

    VERS = dict(embedding_model_version=EMBEDDING_MODEL_VERSION, summary_template_version=SUMMARY_TEMPLATE_VERSION,
                feature_extraction_version=FEATURE_EXTRACTION_VERSION)

    def t_repo_level_filter():
        e = emps["BTL0226"]
        r = repo.get_daily_features(e["id"], "2010-09-15", "2010-09-16", FEATURE_EXTRACTION_VERSION)[0]
        q = sem.embed([build_summary(r)])[0].tolist()
        raw = repo.match_memories(q, source_dataset=SOURCE_DATASET_R42, before_date="2010-09-15", scope="same_employee",
                                  employee_id=e["id"], k=50, **VERS)
        return all(x["activity_date"] < "2010-09-15" for x in raw) and len(raw) > 0, f"{len(raw)} results, all before date"
    R.run("date filter is enforced inside the repository query (not only post-filtered)", CERT, t_repo_level_filter)

    def t_dataset_filter():
        r2 = load_local_repo()
        other = r2.upsert_employees([{"source_dataset": "cert_r5.2", "source_user_id": "BTL0226"}])[0]
        e = emps["BTL0226"]
        src = [m for m in r2.tables["behavioral_memory"].values() if m["employee_id"] == e["id"]][:20]
        r2.upsert_memories([{**{k: v for k, v in m.items() if k not in ("id", "created_at", "updated_at")},
                             "employee_id": other["id"], "activity_date": "2010-01-05"} for m in src[:1]])
        s2 = SemanticMemory(r2)
        q = src[0]["summary"]
        hp = s2.find_similar(q, before_date="2011-01-01", scope="historical_patterns", k=50)
        leaked = [x for x in hp if x["employee_id"] == other["id"]]
        return not leaked and len(hp) > 0, f"{len(hp)} cert_r4.2 results; cross-dataset results={len(leaked)}"
    R.run("retrieval never crosses source datasets (identical vector planted in cert_r5.2)", CERT, t_dataset_filter)

    def t_version_isolation():
        """Same day stored again under another summary template / extraction version must coexist
        (no overwrite) and must never be returned to a query for the current versions."""
        r2 = load_local_repo()
        e = emps["BTL0226"]
        src = [m for m in r2.tables["behavioral_memory"].values() if m["employee_id"] == e["id"]][:3]
        n0 = len(r2.tables["behavioral_memory"])
        base = [{k: v for k, v in m.items() if k not in ("id", "created_at", "updated_at")} for m in src]
        r2.upsert_memories([{**m, "summary_template_version": "summary_template_v0.9"} for m in base])
        r2.upsert_memories([{**m, "feature_extraction_version": "raw_cert_r4.2_fx_v1.0_wh08-17"} for m in base])
        n1 = len(r2.tables["behavioral_memory"])
        res = SemanticMemory(r2).find_similar(src[0]["summary"], before_date="2011-01-01", scope="same_employee",
                                              employee_id=e["id"], k=50)
        ids_new = {m["id"] for m in r2.tables["behavioral_memory"].values()
                   if m["summary_template_version"] != SUMMARY_TEMPLATE_VERSION
                   or m["feature_extraction_version"] != FEATURE_EXTRACTION_VERSION}
        leaked = [x for x in res if x["memory_id"] in ids_new]
        return n1 == n0 + 6 and not leaked and len(res) > 0, \
            f"rows {n0}->{n1} (6 other-version rows coexist); other-version results returned={len(leaked)}"
    R.run("template / extraction-version isolation: other versions coexist and are never retrieved", SYN, t_version_isolation)

    def t_access_context():
        e = emps["BTL0226"]
        s = SemanticMemory(repo)
        analyst = AccessContext.user("u-analyst", "analyst", [SOURCE_DATASET_R42])
        senior = AccessContext.user("u-senior", "senior_analyst", [SOURCE_DATASET_R42], can_view_reviewed_incidents=True)
        other_ds = AccessContext.user("u-r52", "senior_analyst", ["cert_r5.2"], can_view_reviewed_incidents=True)
        auditor = AccessContext.user("u-aud", "auditor", [SOURCE_DATASET_R42])
        out = {}

        def attempt(name, ctx, scope, emp=None):
            try:
                res = s.find_similar("Weekday activity.", before_date="2011-01-01", scope=scope, employee_id=emp,
                                     k=5, access=ctx)
                out[name] = f"allowed({len(res)})"
            except AccessDenied:
                out[name] = "denied"
        attempt("analyst_same_employee", analyst, "same_employee", e["id"])
        attempt("analyst_historical_patterns", analyst, "historical_patterns")
        attempt("analyst_reviewed_incidents", analyst, "reviewed_incidents")
        attempt("senior_historical_patterns", senior, "historical_patterns")
        attempt("other_dataset_senior_same_employee", other_ds, "same_employee", e["id"])
        attempt("auditor_same_employee", auditor, "same_employee", e["id"])
        ok = (out["analyst_same_employee"].startswith("allowed") and out["analyst_historical_patterns"] == "denied"
              and out["analyst_reviewed_incidents"] == "denied" and out["senior_historical_patterns"] == "allowed(5)"
              and out["other_dataset_senior_same_employee"] == "denied" and out["auditor_same_employee"] == "denied")
        return ok, json.dumps(out)
    R.run("AccessContext: analyst same-employee only; senior cross-employee; wrong dataset and auditor denied",
          SYN, t_access_context)

    def t_repo_permission():
        restricted = load_local_repo(allow_cross_employee=False)
        q = sem.embed(["Weekday activity."])[0].tolist()
        try:
            restricted.match_memories(q, source_dataset=SOURCE_DATASET_R42, before_date="2011-01-01",
                                      scope="historical_patterns", k=5, **VERS)
            return False, "cross-employee query was not refused by the repository"
        except PermissionError:
            return True, "repository refuses cross-employee scope for a caller without the permission (mirrors RPC 42501)"
    R.run("repository-level refusal of cross-employee scope (mirrors RPC)", SYN, t_repo_permission)

    def _review_fixture():
        r2 = load_local_repo()
        a = sorted(r2.get_alerts(), key=lambda x: x["created_at"])[0]
        det = next(d for d in r2.tables["detection_results"].values() if d["id"] == a["detection_id"])
        return r2, a, det

    def t_reviewed():
        r2, a, det = _review_fixture()
        reviewed_at = (_ts(a["created_at"]) + timedelta(hours=3)).isoformat()
        before = SemanticMemory(r2).find_similar("Weekday activity.", before_date="2011-06-01", scope="reviewed_incidents", k=10)
        r2.add_feedback({"alert_id": a["id"], "analyst_id": "test-analyst", "review_outcome": "needs_more_information",
                         "review_notes": "synthetic review used only to exercise the reviewed_incidents scope",
                         "reviewed_at": reviewed_at})
        after = SemanticMemory(r2).find_similar("Weekday activity.", before_date="2011-06-01", scope="reviewed_incidents", k=10)
        ok = (len(before) == 0 and len(after) == 1 and after[0]["employee_id"] == det["employee_id"]
              and after[0]["activity_date"] == det["activity_date"] and after[0]["review_outcome"] == "needs_more_information")
        return ok, f"before feedback={len(before)} after={len(after)}"
    R.run("'reviewed incidents' scope only returns days whose alert has analyst feedback", CERT, t_reviewed)

    def t_future_feedback():
        """Task 1.1: feedback recorded after the evaluated day must not influence a historical replay."""
        r2, a, det = _review_fixture()
        alert_t = _ts(a["created_at"])
        fb1 = (alert_t + timedelta(days=2)).isoformat()            # first review: false_positive
        fb2 = (alert_t + timedelta(days=20)).isoformat()           # later revision: true_positive
        for when, outcome in ((fb1, "false_positive"), (fb2, "true_positive")):
            r2.add_feedback({"alert_id": a["id"], "analyst_id": "test-analyst", "review_outcome": outcome,
                             "review_notes": "synthetic replay test", "reviewed_at": when})
        s2 = SemanticMemory(r2)
        q = "Weekday activity."

        def outcome_on(day, cutoff=None):
            res = s2.find_similar(q, before_date=day, scope="reviewed_incidents", k=10, feedback_cutoff=cutoff)
            return [x["review_outcome"] for x in res]
        d_review1 = (alert_t + timedelta(days=2)).date()
        cases = {
            "eval_on_feedback1_day (same-day feedback invisible)": outcome_on(d_review1.isoformat()),
            "eval_day_after_feedback1": outcome_on((d_review1 + timedelta(days=1)).isoformat()),
            "eval_after_feedback2": outcome_on((alert_t + timedelta(days=21)).date().isoformat()),
            "explicit_earlier_cutoff": outcome_on("2011-06-01", cutoff=(alert_t + timedelta(days=10)).isoformat()),
            "future_cutoff_clamped": outcome_on((d_review1 + timedelta(days=1)).isoformat(), cutoff="2030-01-01T00:00:00+00:00"),
        }
        same_emp = s2.find_similar(q, before_date=(d_review1 + timedelta(days=1)).isoformat(), scope="same_employee",
                                   employee_id=det["employee_id"], k=60, feedback_cutoff=None)
        outcomes_seen = {x["review_outcome"] for x in same_emp if x["activity_date"] == det["activity_date"]}
        ok = (cases["eval_on_feedback1_day (same-day feedback invisible)"] == []
              and cases["eval_day_after_feedback1"] == ["false_positive"]
              and cases["eval_after_feedback2"] == ["true_positive"]
              and cases["explicit_earlier_cutoff"] == ["false_positive"]
              and cases["future_cutoff_clamped"] == ["false_positive"]
              and outcomes_seen <= {"false_positive"})
        R.extra["feedback_replay_cases"] = cases
        return ok, json.dumps(cases)
    R.run("future analyst feedback never influences historical retrieval (cutoff <= evaluated day start)", CERT,
          t_future_feedback)

    def t_semantic_relevance():
        gt = ground_truth()
        gt_days = set(zip(gt.user, gt.date))
        q = ("Weekday activity. A few logons, one outside working hours. Several removable USB device connections, "
             "several after hours. Several files copied to removable media (document), several after hours.")
        res = sem.find_similar(q, before_date="2011-06-01", scope="historical_patterns", k=10)
        id2u = {e["id"]: u for u, e in emps.items()}
        hits = [(id2u[x["employee_id"]], x["activity_date"]) for x in res]
        n_gt = sum(h in gt_days for h in hits)
        R.extra["example_semantic_retrieval"] = {"query": q, "results": [
            {"source_user_id": id2u[x["employee_id"]], "activity_date": x["activity_date"], "similarity": x["similarity"],
             "summary": x["summary"], "is_ground_truth_suspicious_day (eval only)": (id2u[x["employee_id"]], x["activity_date"]) in gt_days}
            for x in res]}
        mentions = sum("USB" in x["summary"] for x in res)
        return mentions >= 5, f"top-10: {mentions} mention USB activity; {n_gt} are ground-truth suspicious days (descriptive)"
    R.run("descriptive check: an after-hours-USB query retrieves USB-heavy days", CERT, t_semantic_relevance)

    def t_novelty():
        gt = ground_truth()
        gt_days = set(zip(gt.user, gt.date))
        groups = {"gt_suspicious_day": [], "other_day": []}
        for u in man["employees"]:
            e = emps[u]
            rows = repo.get_daily_features(e["id"], "2000-01-01", "2100-01-01", FEATURE_EXTRACTION_VERSION)
            for r in rows[30:]:
                if not r["activity_present"]:
                    continue
                res = sem.find_similar(r, before_date=r["activity_date"], scope="same_employee", employee_id=e["id"], k=1)
                if res:
                    g = "gt_suspicious_day" if (u, r["activity_date"]) in gt_days else "other_day"
                    groups[g].append(res[0]["similarity"])
        stats = {g: {"n": len(v), "median_top1_similarity": round(float(np.median(v)), 4),
                     "p10_top1_similarity": round(float(np.percentile(v, 10)), 4)} for g, v in groups.items() if v}
        R.extra["novelty_top1_same_employee_similarity"] = stats
        return len(stats) == 2, json.dumps(stats)
    R.run("descriptive: best same-employee similarity on suspicious vs other days (labels used only here)", CERT, t_novelty)

    def t_latency():
        e = emps["BTL0226"]
        rows = repo.get_daily_features(e["id"], "2000-01-01", "2100-01-01", FEATURE_EXTRACTION_VERSION)
        t0 = time.perf_counter()
        for r in rows[20:40]:
            sem.find_similar(r, before_date=r["activity_date"], scope="same_employee", employee_id=e["id"], k=5)
        per = (time.perf_counter() - t0) / 20
        t0 = time.perf_counter()
        sem.embed([m["summary"] for m in mems[:128]])
        emb_rate = 128 / (time.perf_counter() - t0)
        R.extra["retrieval_ms_per_query"] = round(per * 1000, 1)
        R.extra["embedding_texts_per_sec"] = round(emb_rate, 1)
        return per < 1.0, f"{per * 1000:.1f} ms/query (embed + search); {emb_rate:.0f} summaries/s embedding"
    R.run("retrieval and embedding latency", CERT, t_latency)

    R.save()


if __name__ == "__main__":
    main()
