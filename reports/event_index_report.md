# AURA Phase 8: Normalized CERT r4.2 event index (`event_index_v1`)

Built 2026-12-16 by `scripts/build_event_index.py` (log: `reports/event_index_build.log`).
Code: `backend/services/timeline/indexer.py`, `configuration.py`, `event_store.py`.

## 1. What was indexed

The **operational activity logs only**, from `datasets/r4.2/`: `logon.csv`, `device.csv`, `file.csv`,
`email.csv`, `http.csv`. The answers directory (`datasets/answers/`, insiders.csv, scenario files) was
**not read**; the manifest records `answers_dir_used: false`. No ground-truth label or incident boundary
is stored in the index.

| Stream | Raw size | Rows read | Rows indexed | Users | Buckets | Parquet size | Build time | Peak RSS |
|---|---|---|---|---|---|---|---|---|
| logon  | 58.5 MB  | 854,859    | 854,859    | 1,000 | 1  | 21.8 MiB  | 6.6 s   | 1,342 MB |
| device | 29.0 MB  | 405,380    | 405,380    | 265   | 1  | 10.4 MiB  | 2.9 s   | 300 MB   |
| file   | 193.1 MB | 445,581    | 445,581    | 264   | 1  | 10.9 MiB  | 4.4 s   | 528 MB   |
| email  | 1.36 GB  | 2,629,979  | 2,629,979  | 1,000 | 4  | 77.3 MiB  | 87.8 s  | 947 MB   |
| http   | 14.54 GB | 28,434,423 | 28,434,423 | 1,000 | 32 | 694.2 MiB | 234.9 s | 3,027 MB |
| **Total** | **16.2 GB** | **32,770,222** | **32,770,222** | | **39 files** | **814.6 MiB** | **337 s** | |

Event time range: 2010-01-02 06:49 to 2011-05-17 06:43.
Quality counts (all streams): 0 invalid timestamps, 0 missing users, 0 unknown actions,
0 duplicate event IDs (exact or conflicting).
Disk: about 116.4 GiB free before, **115.6 GiB free after**. The estimate step (`--estimate-only`) runs
before any write.

Indexing memory is reported separately from query memory. The 3.0 GB peak is the one-off `http.csv`
pass, which streams 64 MB chunks into per-bucket staging files. Timeline **queries** stay below 600 MB
(see section 5).

## 2. Layout and why

`data/processed/event_index/event_index_v1/<stream>/bucket=<k>.parquet`, plus `coverage/` and
`manifest.json`.

* Each employee hashes to a fixed bucket (crc32 of user id mod bucket count). Rows are sorted by
  (user, timestamp, source row) and zstd-compressed in 64k-row groups. An employee/date query reads one
  file per stream and skips row groups using Parquet min/max statistics.
* The 39 files avoid the "tiny file" problem of per-user or per-day partitioning (that would be 1,000 ×
  500 files).
* `coverage/` holds the first and last event per (stream, employee). The timeline uses it to tell
  "employee never seen in this stream" apart from "no events in this window".

## 3. Schema (`cert_norm_v2.0`)

Common columns: `source_dataset`, `stream`, `source_event_id` (the original CERT id, unique **per CSV
only**), `source_row`, `user_id`, `ts`, `computer_id`, `event_type`, `action`, `source`, `destination`,
`normalization_version`, `warnings`.

Typed per-stream metadata (explicit nulls where the source has nothing):

| Stream | Kept | Not available in the source (null, never invented) |
|---|---|---|
| logon | action Logon/Logoff | session id, authentication result, unlock vs logon |
| device | action Connect/Disconnect | **device identifier**, vendor, serial |
| file | `extension`, `extension_class` | path, size, destination device, content |
| email | recipient counts (to/cc/bcc, internal/external), external domain list (local only), `sender_internal`, size, attachment count | message body is **not** indexed |
| http | domain, `cat_job_site`, `cat_leak_site`, `cat_cloud_storage` (url_category_fx_v1.1) | full URL path/query is **not** kept |

The raw CSVs remain untouched in `datasets/r4.2/` as the record of origin. Every event keeps
`(stream, source_event_id, source_row)` so it can be traced back to its raw row.

## 4. Idempotency, resumability, fingerprints

* **Full-file integrity:** `scripts/hash_raw_dataset.py` records the full-file SHA-256 of the 5 index inputs
  and the 18 LDAP snapshots in `event_index_v1/raw_sha256.json` (16.2 GB in 35 s). `--verify` re-hashes
  and compares; `test_phase8_review.py` runs it and checks the sizes against the manifest. The hashes are
  listed in `research_evidence_manifest.md`. `LDAP/2009-12.csv` and `LDAP/2010-01.csv` are byte-identical.
* For fast staleness checks, each stream also records a light input fingerprint: size, mtime and SHA-256
  of the first and last 4 MiB.
  It also records row counts, duplicate handling counts, error samples, timings and peak RSS.
* A stream whose fingerprint and versions match is skipped; `--rebuild` forces it. An interrupted stream
  stays `status != complete` and is rebuilt. A re-run with no changes skipped all five streams.
* Duplicates are dropped by (stream, source_event_id): exact copies and conflicting copies are counted
  separately. There were none.

## 5. Verification

* Row counts equal the raw line counts for every stream (`test_event_store.py`).
* **Reproduction check:** daily features recomputed from the index match the independently extracted
  Phase 6 UEBA subset for **all 960 user-days × 14 measures**, exactly.
* Query performance for a ±3-day window (BDV0168, 1,102 events): cold 221 ms, warm 166–182 ms,
  RSS 569 MB. The 671-day bulk run is in `phase8_summary.md`.
* The 14.5 GB `http.csv` is read once, at index time, and never again per investigation.
* Nothing from the index is uploaded to Supabase.

## 6. Limitations

* **No time zone:** CERT timestamps carry none, so they are treated as local wall-clock time. The
  07:00–20:00 working-hour boundary is applied to that local time.
* **Ingestion time:** the source has no ingestion time, so event time stands in for when each record
  would have been available (detection-time view).
* **Logon records:** per the CERT readme, screen unlocks are recorded as logons and some logons are
  intentionally unrecorded. Sessions therefore carry pairing warnings rather than invented logoffs.
* **URL categories:** the categories are keyword rules (`url_category_fx_v1.1`), the same rules behind
  the three imperfectly mapped HTTP features (`http_after_hours`, `http_job_sites`,
  `http_cloud_storage`). They are not authoritative site classifications.
* **Shared provenance:** this data shares provenance with the model training data. Nothing derived from
  it is independent validation.
