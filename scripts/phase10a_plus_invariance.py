"""Phase 10A+ invariance: live Supabase counts + content fingerprints, model / config / migration file hashes.

Usage:  python scripts/phase10a_plus_invariance.py pre     (before backend changes)
        python scripts/phase10a_plus_invariance.py post    (after; compares with `pre`)

Read-only: service-role SELECTs only (keyset-paged), no writes. A fingerprint is the SHA-256 of the canonical JSON
of every row (all columns), sorted by primary key, so any change to any value of any row changes it.
Writes reports/phase10a_plus_live_invariance.json.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
OUT = ROOT / "reports" / (sys.argv[2] if len(sys.argv) > 2 else "phase10a_plus_live_invariance.json")

TABLES = {  # table: primary-key column
    "employees": "id", "daily_activity_features": "id", "behavioral_memory": "id", "behavioral_baselines": "id",
    "detection_results": "id", "risk_assessments": "id", "agent_results": "id", "alerts": "id",
    "analyst_feedback": "id", "investigation_timelines": "id", "attack_mappings": "id",
    "security_recommendations": "id", "risk_scoring_config": "scoring_version",
    "risk_config_candidates": "candidate_version", "candidate_reviews": "id", "alert_decisions": "id",
    "security_actions": "id", "aura_user_access": "user_id",
}
COUNT_ONLY = ("audit_logs",)       # append-only; reported, expected to change only if something writes
REFERENCE = {"employees": 16, "daily_activity_features": 960, "behavioral_memory": 960, "detection_results": 671,
             "risk_assessments": 671, "agent_results": 3355, "alerts": 24, "investigation_timelines": 12,
             "attack_mappings": 33, "security_recommendations": 187}
FILE_GLOBS = ["models/tabular/*", "models/risk_scoring/*", "backend/database/migrations/*.sql",
              "backend/database/migrations/proposed/009_human_centered_feedback.sql"]


def fingerprint_table(client, table: str, key: str) -> dict:
    rows, after = [], None
    while True:
        q = client.table(table).select("*").order(key).limit(1000)
        if after is not None:
            q = q.gt(key, after)
        d = q.execute().data or []
        rows += d
        if len(d) < 1000:
            break
        after = d[-1][key]
    h = hashlib.sha256()
    for r in rows:
        h.update(json.dumps(r, sort_keys=True, default=str, separators=(",", ":")).encode())
        h.update(b"\n")
    return {"rows": len(rows), "sha256": h.hexdigest()}


def file_hashes() -> dict:
    out = {}
    for g in FILE_GLOBS:
        for f in sorted(ROOT.glob(g)):
            if f.is_file():
                out[f.relative_to(ROOT).as_posix()] = hashlib.sha256(f.read_bytes()).hexdigest()
    return out


def snapshot() -> dict:
    from backend.database.repositories import SupabaseRepository
    c = SupabaseRepository(actor="aura-phase10a-plus-invariance").client
    t0 = time.time()
    tables = {t: fingerprint_table(c, t, k) for t, k in TABLES.items()}
    counts_only = {t: c.table(t).select("id", count="exact").limit(1).execute().count for t in COUNT_ONLY}
    return {"taken_at": datetime.now(timezone.utc).isoformat(), "tables": tables, "count_only": counts_only,
            "files": file_hashes(), "elapsed_sec": round(time.time() - t0, 1)}


def main():
    phase = sys.argv[1] if len(sys.argv) > 1 else "pre"
    data = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() and phase == "post" else {}
    snap = snapshot()
    data[phase] = snap
    data["reference_counts"] = REFERENCE
    data["reference_check"] = {t: {"expected": n, "actual": snap["tables"][t]["rows"], "match": snap["tables"][t]["rows"] == n}
                               for t, n in REFERENCE.items()}
    if phase == "post" and "pre" in data:
        pre = data["pre"]
        diff_t = {t: {"pre": pre["tables"][t], "post": snap["tables"][t]} for t in TABLES
                  if pre["tables"].get(t) != snap["tables"].get(t)}
        diff_f = {f: {"pre": pre["files"].get(f), "post": snap["files"].get(f)}
                  for f in set(pre["files"]) | set(snap["files"]) if pre["files"].get(f) != snap["files"].get(f)}
        data["comparison"] = {"tables_identical": not diff_t, "files_identical": not diff_f,
                              "table_differences": diff_t, "file_differences": diff_f,
                              "audit_logs_pre": pre["count_only"]["audit_logs"],
                              "audit_logs_post": snap["count_only"]["audit_logs"],
                              "n_tables": len(TABLES), "n_files": len(snap["files"])}
    OUT.write_text(json.dumps(data, indent=1, default=str), encoding="utf-8")
    print(json.dumps({k: v for k, v in data.items() if k in ("reference_check", "comparison")}, indent=1)[:3000])
    print(f"{phase}: {len(snap['tables'])} tables, {len(snap['files'])} files fingerprinted in {snap['elapsed_sec']}s")


if __name__ == "__main__":
    main()
