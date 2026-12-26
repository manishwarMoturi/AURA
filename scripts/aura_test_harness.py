"""Shared helpers for the persistent-memory / UEBA / semantic / Supabase tests."""

from __future__ import annotations

import json
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")

import pandas as pd  # noqa: E402
import psutil  # noqa: E402

from backend.core.config import LOCAL_DB_DIR, REPORTS_DIR, UEBA_SUBSET_DIR  # noqa: E402
from backend.database.repositories import LocalRepository  # noqa: E402

SNAPSHOT = LOCAL_DB_DIR / "aura_local_db.json"

CATEGORIES = {
    "synthetic_unit": "Synthetic unit test (hand-built inputs, no CERT records)",
    "cert_r4.2_records": "Test on real CERT r4.2 records (bounded subset, LocalRepository backend)",
    "supabase_live": "Live call to the configured Supabase project",
    "local_postgres": "Real PostgreSQL 17 (throwaway cluster) running the SQL migrations",
}


def rss_mb() -> float:
    return psutil.Process().memory_info().rss / 2**20


class Results:
    def __init__(self, suite: str):
        self.suite = suite
        self.items: list[dict] = []
        self.extra: dict = {}
        self.t0 = time.time()

    def add(self, name: str, category: str, passed, detail="", data=None):
        assert category in CATEGORIES, category
        status = "blocked" if passed is None else ("pass" if passed else "fail")
        self.items.append({"test": name, "category": category, "status": status, "detail": str(detail)[:600],
                           **({"data": data} if data is not None else {})})
        print(f"  [{status.upper():7}] ({category}) {name}" + (f" -- {str(detail)[:200]}" if status != "pass" else ""))

    def run(self, name: str, category: str, fn):
        """fn() returns (passed, detail[, data]); exceptions count as failures."""
        try:
            out = fn()
            if not isinstance(out, tuple):
                out = (out, "")
            self.add(name, category, *out)
        except Exception as exc:  # noqa: BLE001
            self.add(name, category, False, f"{type(exc).__name__}: {exc} | {traceback.format_exc()[-400:]}")

    def summary(self) -> dict:
        by_cat = {}
        for it in self.items:
            c = by_cat.setdefault(it["category"], {"pass": 0, "fail": 0, "blocked": 0})
            c[it["status"]] += 1
        return {"suite": self.suite, "n_tests": len(self.items),
                "n_pass": sum(i["status"] == "pass" for i in self.items),
                "n_fail": sum(i["status"] == "fail" for i in self.items),
                "n_blocked": sum(i["status"] == "blocked" for i in self.items),
                "by_category": by_cat, "elapsed_sec": round(time.time() - self.t0, 2), "rss_mb": round(rss_mb(), 1)}

    def save(self) -> Path:
        out = REPORTS_DIR / f"test_results_{self.suite}.json"
        payload = {"summary": self.summary(), "category_definitions": CATEGORIES, "tests": self.items, **self.extra}
        out.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        s = payload["summary"]
        print(f"\n{self.suite}: {s['n_pass']} pass / {s['n_fail']} fail / {s['n_blocked']} blocked "
              f"({s['elapsed_sec']}s, RSS {s['rss_mb']} MB) -> {out.relative_to(ROOT)}")
        return out


def load_local_repo(**kw) -> LocalRepository:
    """Fresh LocalRepository from the seeded snapshot (run seed_supabase.py --backend local first)."""
    if not SNAPSHOT.exists():
        raise FileNotFoundError(f"{SNAPSHOT} missing; run: python scripts/seed_supabase.py --backend local")
    return LocalRepository.load_snapshot(SNAPSHOT, **kw)


def ground_truth() -> pd.DataFrame:
    return pd.read_parquet(UEBA_SUBSET_DIR / "ground_truth_eval_only.parquet")


def manifest() -> dict:
    return json.loads((UEBA_SUBSET_DIR / "manifest.json").read_text(encoding="utf-8"))
