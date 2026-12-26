# Task 2 — Raw CERT r4.2 Dataset Location & Inventory

## Finding: the full raw CERT r4.2 activity logs are NOT present anywhere in this project.

A search of the entire project (`datasets/`, `project/`, `models/`,
scripts, and common external locations — Downloads, Desktop, other
drives) found **no** `logon.csv`, `device.csv`, `http.csv`,
`email.csv`, `file.csv`, or `LDAP/` directory for CERT r4.2 or any
other release. The two Hugging Face repositories this project's
tabular dataset was reconstructed from
(`Aslam10/Group_2_CERT_Dataset`, `mdhuzaifa12/Group_2_CERT_Dataset`)
were also checked by file listing (not downloaded) — both contain only
pre-aggregated `train/validation/test` tabular splits, not raw CERT
activity logs either. **Nothing was downloaded as part of this check.**

## What actually exists: `datasets/answers/` (ground-truth / insider-observable extracts)

| File / directory | Size | Contents |
|---|---|---|
| `datasets/answers/insiders.csv` | 13.8 KB, 191 data rows | Master ground-truth index: `dataset, scenario, details, user, start, end` — one row per known insider across CERT releases 2, 3.1, 3.2, 4.1, **4.2 (70 rows)**, 5.1, 5.2, 6.1, 6.2. |
| `datasets/answers/scenarios.txt` | small text file | Plain-English description of 5 canonical CERT insider-threat scenario types (e.g. scenario 1: after-hours USB upload to wikileaks.org; scenario 2: job-site browsing + thumb-drive theft before leaving). |
| `datasets/answers/license.txt` | 3.9 KB | ExactData/CMU SEI End User Agreement covering all these files. |
| `datasets/answers/r4.2-1/` (30 files) | 128 KB | Per-insider detailed observable-event CSVs for CERT r4.2 **scenario 1** insiders. |
| `datasets/answers/r4.2-2/` (30 files) | 2.4 MB | Per-insider detailed observable-event CSVs for CERT r4.2 **scenario 2** insiders. |
| `datasets/answers/r4.2-3/` (10 files) | 108 KB | Per-insider detailed observable-event CSVs for CERT r4.2 **scenario 3** insiders. |
| (other releases: r2, r3.1, r3.2, r4.1, r5.1, r5.2) | — | Same pattern: master index rows in `insiders.csv`, some with their own per-insider observable subfolders. |

### Per-insider observable file format (sample)

`datasets/answers/r4.2-1/r4.2-1-AAM0658.csv` (one of 70 r4.2 insiders'
files, 345 rows for this particular user):

```
logon,{K3V4-Y4OK65SI-1583GEOQ},10/23/2010 01:34:19,AAM0658,PC-9923,Logon
device,{H1L0-X7RH83FI-5967VUQY},10/23/2010 06:18:48,AAM0658,PC-9923,Connect
http,{Y4Q9-U5VQ11UG-1279ZPTL},10/23/2010 06:26:01,AAM0658,PC-9923,http://wikileaks.org/...,<keyword list>
device,{W7C0-G1SW41KB-1991BUTL},10/23/2010 06:26:48,AAM0658,PC-9923,Disconnect
logon,{C7T3-B4IY16JF-6945LOFC},10/23/2010 06:28:17,AAM0658,PC-9923,Logoff
```

Columns (no header row): `event_type, event_id, timestamp, user, pc,
action/url/detail[, extra fields depending on event_type]`. Event
types actually observed across the three r4.2 subfolders: `logon`,
`device`, `http` (scenario 1); `device`, `email`, `http` (scenario 2);
`device`, `email`, `file`, `http`, `logon` (scenario 3). Row counts:
r4.2-1 345 total rows across 30 files, r4.2-2 6,765 rows across 30
files, r4.2-3 213 rows across 10 files.

**These are the known-insider's own flagged event excerpts only** —
not the full logon/device/http/email/file logs for the entire user
population (normal and suspicious) that would be needed to compute
the 15 daily behavioral features for every user-day, the way
`mdhuzaifa12/CERT-SLM-Dataset-v1` presumably was built. `insiders.csv`
date ranges (e.g. `AAM0658: 10/23/2010 01:34:19 to 10/29/2010
05:23:28`) match the HF dataset's overall `2010-01-02` to
`2011-06-02` date range, consistent with the same underlying CERT r4.2
release, but this is corroboration, not proof of identical
preprocessing.

## Scenario-numbering caveat

CERT r4.2's own `insiders.csv` scenario field only takes values **1,
2, 3** for the 70 r4.2 insiders present. The Hugging Face
`CERT-SLM-Dataset-v1`'s `scenario` column (inspected earlier) takes
values **0, 1, 2, 3, 4**, where 0 presumably means "no incident"
(normal). Whether HF scenario `1` means the same underlying
CERT-native scenario as `insiders.csv` scenario `1` is **not
confirmed** — this must not be assumed identical without checking
actual user/date overlap between the two sources (attempted in Task 6
below, to the extent possible without the full raw logs).

## What this blocks

Tasks 3, 4, 5, 7 and 8 of the broader pipeline (raw event
normalization, the daily-feature-extraction pipeline, email/file
evidence extraction, and the end-to-end raw-to-inference pipeline with
real held-out raw records) all require the **full** raw CERT r4.2
logon/device/http/email/file logs for the general user population,
which are not present in this project. They cannot be implemented
against real data without either:

1. Downloading the full CERT r4.2 raw release (a large download — the
   public CERT Insider Threat Test Dataset r4.2 is commonly
   distributed as a multi-gigabyte compressed archive; `http.csv`
   alone is typically tens of gigabytes uncompressed for r4.2), or
2. Scoping this phase down to what the 70-insider observable extracts
   and `insiders.csv` actually support (ground-truth mapping and
   schema/pipeline design against a documented sample), without
   claiming general-population daily feature extraction was performed
   against real raw logs.

This was flagged rather than silently downloading a multi-gigabyte
dataset or fabricating raw-log access.
