"""
Baseline service: fetches an employee's history from the repository
(strictly before the evaluated date), computes the statistical memory for
all windows/scopes and persists behavioral_baselines rows.
"""

from __future__ import annotations

from datetime import date, timedelta

from backend.core.config import BASELINE_VERSION, FEATURE_EXTRACTION_VERSION
from backend.database.repositories import AuraRepository
from backend.services.statistical_memory import StatisticalMemory, to_baseline_row


class BaselineService:
    def __init__(self, repo: AuraRepository, memory: StatisticalMemory | None = None,
                 feature_version: str = FEATURE_EXTRACTION_VERSION, baseline_version: str = BASELINE_VERSION):
        self.repo = repo
        self.memory = memory or StatisticalMemory()
        self.feature_version = feature_version
        self.baseline_version = baseline_version

    def fetch_history(self, employee_id: str, eval_date) -> list[dict]:
        ed = eval_date if isinstance(eval_date, date) else date.fromisoformat(str(eval_date)[:10])
        longest = max(self.memory.config.windows)
        # Query upper bound is EXCLUSIVE of the evaluated day.
        return self.repo.get_daily_features(employee_id, ed - timedelta(days=longest), ed, self.feature_version)

    def build(self, employee_id: str, eval_date, persist: bool = True, history: list[dict] | None = None) -> dict:
        history = self.fetch_history(employee_id, eval_date) if history is None else history
        foreign = {r.get("feature_extraction_version") for r in history} - {self.feature_version}
        if foreign:
            # Task 1.3: a baseline must never mix extraction versions.
            raise ValueError(f"history contains incompatible feature_extraction_version(s) {sorted(map(str, foreign))}; "
                             f"expected only {self.feature_version}")
        baselines = self.memory.compute_all(history, eval_date)
        if persist:
            rows = [to_baseline_row(employee_id, b, self.baseline_version, self.feature_version) for b in baselines.values()]
            self.repo.upsert_baselines(rows)
        return baselines
