# Task 4/5 — Feature Mapping, Assumptions and Compatibility Finding

## 1. Original training-time feature definitions: not recoverable

Investigated: `mdhuzaifa12/CERT-SLM-Dataset-v1`'s dataset card and
`dataset_metadata.json` (no preprocessing code, only a feature list
and summary statistics), its two provenance repos
`Aslam10/Group_2_CERT_Dataset` and `mdhuzaifa12/Group_2_CERT_Dataset`
(file listings only — pre-aggregated tabular splits, no preprocessing
script either), and the entire local project (no training/preprocessing
script anywhere — already established in `serialization_report.md`
for CERT-SLM-v1 and reconfirmed here for the tabular dataset). **No
working-hour definition, URL categorization rule, timezone
convention, or aggregation logic for the original 15 features exists
anywhere accessible.** The definitions below are this project's own,
explicitly documented, and their compatibility with the trained
models is **empirically tested** below — not assumed.

## 2. This project's assumptions (`scripts/extract_daily_features.py`)

| Assumption | Value used | Confidence |
|---|---|---|
| Working hours | 08:00–17:00; after-hours = outside this range | Unverified guess |
| Timezone | None — timestamps used as-is (naive); source has no timezone field | Unverified — only option available |
| `day_of_week` encoding | pandas convention: Monday=0 … Sunday=6 | Unverified against HF's actual encoding |
| Job-site URL categorization | Substring match: `monster.com`, `indeed.com`, `careerbuilder`, `linkedin.com/jobs`, `job` | Approximation, not the original rule |
| Leak-site URL categorization | Substring match: `wikileaks`, `leak` | Approximation, not the original rule |
| Cloud-storage URL categorization | Substring match: `dropbox.com`, `drive.google.com`, `box.com`, `onedrive`, `cloud` | Approximation, not the original rule |

## 3. Scenario-numbering cross-check: resolved

`datasets/answers/insiders.csv`'s native `scenario` field (1, 2, 3 for
CERT r4.2) was checked against `CERT-SLM-Dataset-v1`'s `scenario`
column for the same 70 users (via `scripts/map_ground_truth.py`):
**exact match for all 70/70 users.** This one caveat from the earlier
probing phase is resolved — HF's scenario numbering for r4.2 matches
the native CERT answer key directly.

## 4. Compatibility finding: empirically mismatched, not just unverified

`scripts/extract_daily_features.py` was run against the only raw-ish
data available (the 70 known insiders' observable event excerpts,
normalized in Task 3) and the resulting feature distributions were
compared directly against the HF training distribution for the same
15 features. Full numbers: `reports/daily_feature_extraction_comparison.json`.

| Feature | HF training mean | Extracted mean | Ratio |
|---|---|---|---|
| logon_count | 1.44 | 0.10 | 0.07× |
| logoff_count | 1.18 | 0.10 | 0.09× |
| after_hours_logon | 0.43 | 0.10 | 0.23× |
| weekend_logon | 0.04 | 0.01 | 0.19× |
| distinct_pcs | 1.17 | 1.06 | 0.91× |
| usb_connect | 0.61 | 1.41 | 2.31× |
| usb_disconnect | 0.61 | 1.41 | 2.32× |
| usb_connect_after_hours | 0.04 | 0.24 | 5.40× |
| http_visits | 85.39 | 3.91 | 0.05× |
| http_after_hours | 4.97 | 0.54 | 0.11× |
| http_job_sites | 2.70 | 1.68 | 0.62× |
| http_leak_sites | 0.00 | 0.07 | ~990× |
| http_cloud_storage | 1.87 | 0.00 | 0× |
| day_of_week | 2.06 | 2.11 | 1.02× |
| is_weekend | 0.02 | 0.01 | 0.55× |

**Interpretation**: this is not a uniform scale error — it is a
selection-bias signature. Count features that reflect *overall daily
volume* (`http_visits`, `logon_count`, `logoff_count`,
`http_after_hours`) are drastically **undercounted** (as low as 5% of
the training mean), because the per-insider observable files contain
only the specific flagged events on specific flagged days — not a
complete daily log. Features tied directly to the scenario's signature
behavior (`http_leak_sites`, `usb_connect_after_hours`) are
**wildly overcounted** relative to the general population, because
these 986 user-days are drawn exclusively from known-incident windows
by construction. `http_cloud_storage` is zero throughout only because
none of the URLs in this small sample happened to match the keyword
heuristic — not evidence the heuristic is correct.

**Conclusion: feature compatibility between this extraction pipeline
and the trained models is confirmed incompatible on the only data
available, not merely "unverified."** Per instruction, this is
reported rather than silently treated as acceptable. Valid daily
feature extraction requires the full general-population raw logs
(`logon.csv`, `device.csv`, `http.csv`, `email.csv`, `file.csv`),
which do not exist in this project (`reports/raw_cert_analysis.md`).

## 4b. Addendum — validated against the complete raw CERT r4.2 logs (later phase)

The full raw CERT r4.2 logs (`datasets/r4.2/{logon,device,http,email,file}.csv`,
`LDAP/`) have since been obtained. `scripts/validate_raw_feature_extraction.py`
re-ran the same 15-feature extraction logic against **130 real user-days**
(80 normal + 50 known-suspicious, all from users confirmed present in
r4.2's raw population — see the critical caveat below) and compared
each extracted value **row-for-row** against the HF dataset's own
value for that exact (user, date), not population averages.

**Critical caveat discovered in this phase**: the HF dataset's unique
users (3,000 across train+val+test) is **3× the 1,000-user population
that actually exists in this r4.2 raw release**. Only 148/450 (33%)
of HF test-split users could even be found in `logon.csv`. This
confirms `CERT-SLM-Dataset-v1` blends **multiple CERT releases**
together, of which only r4.2 is available locally — the comparison
below is valid only for the ~third of users who are genuinely r4.2.

### Result: 10 of 15 features match exactly on real data

| Feature | Exact match | Note |
|---|---|---|
| logon_count, logoff_count, weekend_logon, distinct_pcs, usb_connect, usb_disconnect, http_visits, http_leak_sites, day_of_week, is_weekend | **100%** | Perfect on all 130 real user-days |
| after_hours_logon | 96.9% (was 45.4%) | Fixed — see below |
| usb_connect_after_hours | 96.9% (was 89.2%) | Fixed — see below |
| http_after_hours | 73.1% (was 19.2%) | Improved, not fully resolved |
| http_cloud_storage | 85.4% | Unresolved — URL-category heuristic |
| http_job_sites | 60.8% | Unresolved — URL-category heuristic |

### Working-hour boundary corrected: 08:00–17:00 → 07:00–20:00

The original 08:00–17:00 assumption was diagnosed as wrong by tracing
individual mismatched rows back to their real raw timestamps (using
each feature's own recorded value for comparison, never the
suspicious/normal label — no feature definition was tuned against
held-out suspicious labels). Five independent real logon-time patterns
(e.g. a lone 07:09 logon HF marks as NOT after-hours; a 7-logon day
where HF counts exactly the 4 logons before 07:00 as after-hours and
none of the ones at 07:31/11:26/17:45) were all explained perfectly by
a **07:00–20:00** boundary, and none were explained by 08:00–17:00.
Updating `WORKING_HOUR_START/END` to 7/20 in
`scripts/extract_daily_features.py` raised `after_hours_logon` and
`usb_connect_after_hours` exact-match from 45–89% to **96.9%** each.
`http_after_hours` improved (19%→73%) but did not reach the same
level — http-specific after-hours timing may use a slightly different
boundary than logon/device activity, not fully resolved here.

### URL categorization: root cause identified, not fully fixed

Inspecting actual mismatched rows directly: `http.csv`'s `content`
field (free-text topic keywords) was checked as an alternative
signal and ruled out — e.g. the literal word "wikileaks" appears as
incidental topic-keyword noise on completely unrelated, normal pages
(`usbank.com`, `mashable.com`), so content-based matching would
massively over-count; URL-based matching (as already implemented) is
the right approach and explains `http_leak_sites`' perfect 100% match.
For job-sites/cloud-storage, the keyword-substring heuristic both
over- and under-counts: the dataset's URL paths are frequently
ROT13-scrambled random text (confirmed by direct inspection, e.g.
`pbzzvffvba` under a ROT13 shift reads as ordinary English), and a
generic substring like `"job"` incidentally matches scrambled noise
on unrelated domains (false positives) while a real job site
(`yahoo.com/hotjobs`) is correctly caught — there is no evidence of a
single clean fixable rule within the time available; the original
categorization most likely uses a curated domain allow-list this
project does not have access to. This remains an open, documented
limitation, not a silently-accepted guess.

## 5. Additional evidence (Task 5) — kept separate from the 15-feature model

- **Email** (`scripts/extract_email_features.py`, 470 real events, 258
  user-days): total emails sent, external-recipient counts (domain
  `!= dtaa.com`, the only internal domain observed), attachment
  counts/sizes, after-hours counts, and previously-unseen recipient
  domains per user. Full output: `data/processed/evidence/email_evidence.parquet`,
  `reports/email_evidence_summary.json`.
- **File** (`scripts/extract_file_features.py`, only **10** real events
  across all 70 insiders — too few for any volume/outlier statistic,
  which was explicitly not fabricated): file activity counts,
  extensions seen (all `.exe` in this sample — consistent with
  scenario 3's keylogger-transfer description in `scenarios.txt`),
  after-hours counts, and a documented (not schema-confirmed)
  heuristic linking file events to a nearby device-Connect event as
  "removable-device-related."
- **Neither extraction's output is passed to XGBoost, Random Forest or
  Isolation Forest** — confirmed by inspection of
  `scripts/run_detection_pipeline.py`, which only ever constructs the
  15-feature dict from `extract_daily_features.py`'s output.
