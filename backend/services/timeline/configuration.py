"""
Phase 8 timeline configuration: versions, paths and FROZEN rule parameters.

Everything here is declarative and versioned. The sequence-rule parameters
were fixed before any CERT evaluation (see reports/timeline_architecture.md
section "Rule freeze"); they are interpretable defaults, not tuned on
held-out labels or on the 16-employee demonstration subset. Changing any
value means publishing a new version string, never editing a frozen one.
"""

from __future__ import annotations

from backend.core.config import (DATA_PROCESSED, INTERNAL_EMAIL_DOMAIN, PROJECT_ROOT, RAW_CERT_DIR,
                                 WORKING_HOUR_END, WORKING_HOUR_START)

# ----------------------------------------------------------------------------
# versions (part of every timeline identity / persistence key)
# ----------------------------------------------------------------------------
SOURCE_DATASET = "cert_r4.2"
NORMALIZATION_VERSION = "cert_norm_v2.0"        # v1.x normalized only answer-file excerpts
INDEX_VERSION = "event_index_v1"
TIMELINE_BUILDER_VERSION = "timeline_builder_v1.1"
SEQUENCE_RULES_VERSION = "sequence_rules_v1.1"
URL_CATEGORY_VERSION = "url_category_fx_v1.1"   # same keyword rules as feature extraction fx_v1.1

# ----------------------------------------------------------------------------
# paths
# ----------------------------------------------------------------------------
EVENT_INDEX_DIR = DATA_PROCESSED / "event_index" / INDEX_VERSION
EVENT_INDEX_MANIFEST = EVENT_INDEX_DIR / "manifest.json"
FRAMEWORKS_DIR = PROJECT_ROOT / "data" / "frameworks"
RAW_DIR = RAW_CERT_DIR

# ----------------------------------------------------------------------------
# streams: raw file, typed index columns, number of employee hash buckets.
# Buckets keep files large (no tiny-file explosion) while letting an
# employee query open exactly one file per stream.
# ----------------------------------------------------------------------------
STREAMS = {
    "logon":  {"file": "logon.csv",  "buckets": 1},
    "device": {"file": "device.csv", "buckets": 1},
    "file":   {"file": "file.csv",   "buckets": 1},
    "email":  {"file": "email.csv",  "buckets": 4},
    "http":   {"file": "http.csv",   "buckets": 32},
}
RAW_TIMESTAMP_FORMAT = "%m/%d/%Y %H:%M:%S"

# ----------------------------------------------------------------------------
# working hours (unchanged from feature extraction fx_v1.1)
#   after-hours  <=>  hour < 07  or  hour >= 20
#   boundary: 06:59:59 is after-hours, 07:00:00 is working time,
#             19:59:59 is working time, 20:00:00 is after-hours.
# ----------------------------------------------------------------------------
WORK_START_HOUR = WORKING_HOUR_START
WORK_END_HOUR = WORKING_HOUR_END
TIMEZONE_NOTE = ("CERT r4.2 timestamps carry no timezone. They are used as naive local times with no "
                 "conversion; every timeline carries the warning 'timezone_unknown'.")

# URL categories: substring keywords on the lower-cased full URL, exactly as in
# scripts/validate_raw_feature_extraction.py (fx_v1.1). Imperfect by design and
# documented as such (http_after_hours / http_job_sites / http_cloud_storage).
URL_CATEGORY_KEYWORDS = {
    "job_site": ("monster.com", "indeed.com", "careerbuilder", "linkedin.com/jobs", "job"),
    "leak_site": ("wikileaks", "leak"),
    "cloud_storage": ("dropbox.com", "drive.google.com", "box.com", "onedrive", "cloud"),
}
INTERNAL_DOMAIN = INTERNAL_EMAIL_DOMAIN

# ----------------------------------------------------------------------------
# investigation windows
# ----------------------------------------------------------------------------
DEFAULT_WINDOW_DAYS_BEFORE = 3
DEFAULT_WINDOW_DAYS_AFTER = 3
MAX_WINDOW_SPAN_DAYS = 30            # total calendar days, inclusive of the assessed day
MODES = ("detection_time", "retrospective")

# ----------------------------------------------------------------------------
# reconstruction parameters (frozen)
# ----------------------------------------------------------------------------
TIMELINE_PARAMS = {
    # a logon with no logoff on the same computer within this many hours is left open
    "session_max_hours": 24,
    # a USB connect with no disconnect within this many hours is left open
    "usb_window_max_hours": 12,
    # emails from one employee with gaps <= this many minutes form one burst
    "email_burst_gap_minutes": 15,
    "email_burst_min_messages": 3,
    # web visits are summarised per hour block (no URLs are kept)
    "web_block_minutes": 60,
    # caps on event references returned/persisted per timeline item
    "max_refs_per_item": 25,
    "max_events_returned": 5000,
}

SEQUENCE_RULE_PARAMS = {
    # P1: removable-media copies inside an observed USB connect window on the same computer
    "P1_min_copies": 1,
    # P2: an after-hours session containing USB or removable-media activity
    "P2_requires_device_activity": True,
    # P3: cloud-storage-category visit within N minutes before/after a removable-media copy
    "P3_window_minutes": 60,
    # P4: external email with >=1 attachment within N minutes AFTER device or file activity
    "P4_window_minutes": 120,
    "P4_min_attachments": 1,
    # P5: the same kind of after-hours device activity in >= N distinct sessions in the window
    "P5_min_sessions": 2,
}
