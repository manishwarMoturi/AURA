"""
AURA backend configuration.

Reads settings from the project-root `.env` (via python-dotenv) and the
process environment. Secret values are never printed: `Settings.__repr__`
and `Settings.describe()` mask them, and nothing in this module logs them.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
MODELS_DIR = PROJECT_ROOT / "models"
MINILM_DIR = MODELS_DIR / "all-MiniLM-L6-v2"
DATA_PROCESSED = PROJECT_ROOT / "data" / "processed"
UEBA_SUBSET_DIR = DATA_PROCESSED / "ueba_subset"
LOCAL_DB_DIR = DATA_PROCESSED / "local_db"
REPORTS_DIR = PROJECT_ROOT / "reports"
RAW_CERT_DIR = PROJECT_ROOT / "datasets" / "r4.2"
MIGRATIONS_DIR = PROJECT_ROOT / "backend" / "database" / "migrations"

# ---------------------------------------------------------------------------
# Versions (recorded with every stored artifact for traceability)
# ---------------------------------------------------------------------------
SOURCE_DATASET_R42 = "cert_r4.2"
FEATURE_EXTRACTION_VERSION = "raw_cert_r4.2_fx_v1.1_wh07-20"
BASELINE_VERSION = "stat_baseline_v1.0"
UEBA_VERSION = "ueba_v1.0"
EMBEDDING_MODEL_VERSION = "all-MiniLM-L6-v2_local_norm384"
SUMMARY_TEMPLATE_VERSION = "summary_template_v1.2"
# The deployed XGBoost threshold is the validation-tuned ~1% FPR policy
# from reports/evaluation_results.json. It is read, never changed here.
THRESHOLD_VERSION = "xgb_fpr_1pct_validation_v1"
MODEL_VERSION = "tabular_xgb_v1 (models/tabular/xgboost.json)"

# Working hours: same boundary validated against raw r4.2 in the
# previous phase (07:00 <= hour < 20:00 counts as working hours).
WORKING_HOUR_START = 7
WORKING_HOUR_END = 20
INTERNAL_EMAIL_DOMAIN = "dtaa.com"

# Statistical-memory windows (days) and minimum-history requirements.
BASELINE_WINDOWS = (7, 14, 30, 90)
DEFAULT_MIN_HISTORY = {7: 4, 14: 7, 30: 10, 90: 20}
DEFAULT_MIN_HISTORY_DAY_SCOPE = 4  # for weekday/weekend stratified baselines

# The three HTTP features whose raw-log extraction was only partially
# reproducible in the previous phase (exact-match rates on 130 raw
# user-days). Carried into every analysis as a data-quality warning.
IMPERFECT_HTTP_FEATURES = {
    "http_after_hours": 0.731,
    "http_job_sites": 0.608,
    "http_cloud_storage": 0.854,
}


def ensure_scripts_on_path() -> None:
    """Make the existing, already-validated scripts/ modules importable
    (inference.py, common.py, validate_raw_feature_extraction.py)
    without moving them."""
    p = str(SCRIPTS_DIR)
    if p not in sys.path:
        sys.path.insert(0, p)


def _mask(value: str | None) -> str:
    if not value:
        return "<missing>"
    return f"<set, {len(value)} chars>"


@dataclass(frozen=True)
class Settings:
    supabase_url: str | None = field(default=None, repr=False)
    supabase_secret_key: str | None = field(default=None, repr=False)
    db_backend: str = "local"
    # Publishable (anon) key: used only by live anonymous-access tests.
    supabase_publishable_key: str | None = field(default=None, repr=False)
    # Optional direct Postgres connection string for authorised migration runs.
    database_url: str | None = field(default=None, repr=False)

    @property
    def has_supabase_credentials(self) -> bool:
        return bool(self.supabase_url and self.supabase_secret_key)

    def describe(self) -> dict:
        """Safe-to-log description (no secret values)."""
        return {
            "supabase_url": _mask(self.supabase_url),
            "supabase_secret_key": _mask(self.supabase_secret_key),
            "db_backend": self.db_backend,
            "supabase_publishable_key": _mask(self.supabase_publishable_key),
            "database_url": _mask(self.database_url),
        }

    def __repr__(self) -> str:  # never leak secrets through repr()
        return f"Settings({self.describe()})"


def load_settings(env_file: Path | None = None) -> Settings:
    load_dotenv(env_file or PROJECT_ROOT / ".env", override=False)
    url = (os.getenv("SUPABASE_URL") or "").strip() or None
    key = (os.getenv("SUPABASE_SECRET_KEY") or "").strip() or None
    backend = (os.getenv("AURA_DB_BACKEND") or "").strip().lower()
    if backend not in ("supabase", "local"):
        backend = "supabase" if (url and key) else "local"
    pub = (os.getenv("SUPABASE_PUBLISHABLE_KEY") or "").strip() or None
    dburl = (os.getenv("SUPABASE_DB_URL") or os.getenv("DATABASE_URL") or "").strip() or None
    return Settings(supabase_url=url, supabase_secret_key=key, db_backend=backend,
                    supabase_publishable_key=pub, database_url=dburl)
