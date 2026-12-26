"""Live replay: feed one employee's recorded CERT days into AURA one at a time, as if they were arriving now.

Each day is scored by the unchanged models, baselines, risk engine and agents and saved, so the console shows
alerts appearing. Everything goes into a separate dataset (aura_live_demo), so the cert_r4.2 records are never
touched and `--reset` removes the replayed data again (audit-log entries remain, by design).

  python scripts/live_replay.py                      # BTL0226, 2010-10-01 .. 2010-10-14, one day every 8 s
  python scripts/live_replay.py --step               # press Enter for each day
  python scripts/live_replay.py --reset              # remove the demo data and the demo account's access
  python scripts/live_replay.py --backend local      # rehearsal in memory; writes nothing to Supabase
"""

from __future__ import annotations

import argparse
import sys
import logging
import os
import time
import warnings
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
sys.stdout.reconfigure(encoding="utf-8")

warnings.filterwarnings("ignore")
logging.disable(logging.INFO)
os.environ.setdefault("HF_HUB_DISABLE_PROGRESS_BARS", "1")

import torch  # noqa: E402,F401  (OpenMP order: torch before xgboost)

from seed_supabase import daily_rows, employee_rows, load_subset  # noqa: E402

from backend.core.config import BASELINE_VERSION, FEATURE_EXTRACTION_VERSION  # noqa: E402
from backend.database.repositories import LocalRepository, SupabaseRepository  # noqa: E402
from backend.services.agents.context_loader import AgentContextLoader  # noqa: E402
from backend.services.agents.orchestrator import AgentOrchestrator  # noqa: E402
from backend.services.agents.persistence import AgentResultService  # noqa: E402
from backend.services.behavioral_analysis import BehavioralAnalysisService  # noqa: E402
from backend.services.risk_scoring.persistence import RiskAssessmentService  # noqa: E402

DATASET = "aura_live_demo"          # hard-coded: reset can only ever delete this dataset
DEMO_EMAIL = "aura-demo@example.com"


def set_access(repo: SupabaseRepository, grant: bool) -> None:
    """Add or remove the demo dataset on the demo account's access row; nothing else about it changes."""
    user = next((u for u in repo.client.auth.admin.list_users(per_page=1000) if u.email == DEMO_EMAIL), None)
    if user is None:
        print(f"note: {DEMO_EMAIL} does not exist; grant the '{DATASET}' dataset to your account yourself")
        return
    table = repo.client.table("aura_user_access")
    row = table.select("allowed_source_datasets").eq("user_id", user.id).execute().data
    if not row:
        print(f"note: {DEMO_EMAIL} has no AURA access row")
        return
    current = row[0]["allowed_source_datasets"] or []
    wanted = [d for d in current if d != DATASET] + ([DATASET] if grant else [])
    if wanted != current:
        repo.client.table("aura_user_access").update({"allowed_source_datasets": wanted}).eq("user_id", user.id).execute()


def reset(repo: SupabaseRepository) -> None:
    gone = repo.client.table("employees").delete().eq("source_dataset", DATASET).execute().data or []
    set_access(repo, False)
    print(f"removed {len(gone)} demo employee(s) and everything recorded for them")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--employee", default="BTL0226")
    ap.add_argument("--start", default="2010-10-01", help="first day to replay; earlier days become history")
    ap.add_argument("--end", default="2010-10-14")
    ap.add_argument("--delay", type=float, default=8.0, help="seconds between days")
    ap.add_argument("--step", action="store_true", help="wait for Enter before each day")
    ap.add_argument("--reset", action="store_true")
    ap.add_argument("--backend", choices=["supabase", "local"], default="supabase")
    a = ap.parse_args()

    repo = SupabaseRepository(actor="aura-live-replay") if a.backend == "supabase" else LocalRepository()
    if a.reset:
        if a.backend == "supabase":
            reset(repo)
        return 0

    emp, daily = load_subset()
    emp = emp[emp.source_user_id == a.employee]
    daily = daily[daily.user == a.employee].sort_values("activity_date")
    if emp.empty:
        print(f"unknown employee {a.employee}; available: {', '.join(sorted(load_subset()[0].source_user_id))}")
        return 2
    day = daily.activity_date.astype(str).str[:10]
    history, replay = daily[day < a.start], daily[(day >= a.start) & (day <= a.end)]
    if replay.empty:
        print("no recorded days in that range")
        return 2

    if a.backend == "supabase":
        reset(repo)                                  # every run starts clean
    stored = repo.upsert_employees([{**r, "source_dataset": DATASET} for r in employee_rows(emp)])
    emp_id = (stored[0] if stored else repo.get_employee(DATASET, a.employee))["id"]
    ids = {a.employee: emp_id}
    repo.upsert_daily_features(daily_rows(history, ids))
    if a.backend == "supabase":
        set_access(repo, True)

    print("loading models...", flush=True)
    analysis = BehavioralAnalysisService(repo, source_dataset=DATASET)
    risk = RiskAssessmentService(repo)
    agents = AgentOrchestrator(loader=AgentContextLoader(repo, analysis), persistence=AgentResultService(repo),
                               narratives=False, case_summary=False)
    print(f"{a.employee}: {len(history)} days of history loaded. Replaying {len(replay)} days.\n"
          f"Open the console, switch on 'Live', and watch.\n", flush=True)

    for row in daily_rows(replay, ids):
        if a.step:
            input("Enter for the next day... ")
        d = str(row["activity_date"])[:10]
        t = time.time()
        repo.upsert_daily_features([row])            # 1. the day's activity arrives
        now = datetime.now(timezone.utc).isoformat()
        res = analysis.analyze(emp_id, d, persist=True, create_alert=True, alert_created_at=now)  # 2. models
        out = risk.assess_and_store(res, alert_created_at=now)                                     # 3. risk engine
        done = agents.run(emp_id, d, analysis=res)                                                 # 4. agents
        r = out["assessment"]
        score = res["supervised"]["xgboost"]["score"] if res["supervised"].get("xgboost") else None
        found = [n for n, v in done["agents"].items() if getattr(v, "status", None) == "ok" and (v.signal_strength or 0) > 0]
        alert = out["alert"] or ({"source": "xgboost_threshold"} if res.get("alert_id") else None)
        print(f"{d}  usb {row['usb_connect']}  after-hours logons {row['after_hours_logon']}  web {row['http_visits']}\n"
              f"            XGBoost {'not scored' if score is None else f'{score:.3f} ' + res['classification']}"
              f" | risk {r.get('daily_score') or 0:.1f} ({r.get('band') or 'not assessed'}), accumulated {r.get('accumulated_score') or 0:.1f}"
              f" | agents: {', '.join(found) or 'nothing notable'}"
              f"{' | >>> ALERT RAISED' if alert else ''}   [{time.time() - t:.1f}s]", flush=True)
        if not a.step:
            time.sleep(a.delay)

    print("\nReplay finished. Remove the demo data with:  python scripts/live_replay.py --reset")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
