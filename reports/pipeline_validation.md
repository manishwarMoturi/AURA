# Task 8 — Pipeline Validation Report

No raw-CERT 'normal day' record exists locally (only the 70 known insiders' flagged observable events are present — see reports/raw_cert_analysis.md). The normal-vs-suspicious model check below therefore reuses a real held-out HF test-set record (already validated end-to-end in scripts/test_tabular_models.py), not a fabricated raw-CERT normal record.

## real_suspicious_user_day_has_ground_truth

**Result:** PASS

user=AAF0535, date=2010-06-28, scenario=2

## normal_record_runs_without_error

**Result:** PASS

xgboost_score=0.43697

## missing_activity_types_handled

**Result:** PASS

logon_count=1, usb_connect=0, http_visits=0 (all absent types correctly zero)

## invalid_timestamp_rejected_not_crashed

**Result:** PASS

1 invalid-timestamp row(s) dropped via coercion, 1 valid row(s) retained, no exception raised

## duplicate_event_ids_not_deduplicated

**Result:** PASS

2 rows ingested with only 1 unique event_id — pipeline currently counts both occurrences; this is a known gap, not a crash, and should be revisited if real data can contain genuine duplicate event_ids (unverified either way).

## hand_computed_feature_aggregation_matches

**Result:** PASS

all expected values matched

## model_feature_compatibility_unverified_and_confirmed_mismatched

**Result:** PASS

9/15 features have mean ratio (extracted/HF-training) outside [0.3, 3.0]: {'logon_count': 0.06993241476294579, 'logoff_count': 0.085265526130086, 'after_hours_logon': 0.23380181510288087, 'weekend_logon': 0.19238878811380516, 'usb_connect_after_hours': 5.404443921807722, 'http_visits': 0.045846681334423156, 'http_after_hours': 0.10876208887221211, 'http_leak_sites': 989.7368452451975, 'http_cloud_storage': 0.0}. Confirms compatibility is NOT just unverified in theory — it is empirically mismatched on the only available raw-ish data.

## performance_within_cpu_16gb_budget

**Result:** PASS

engine load: 1.75s; 100 predictions: 24.98s (249.8ms/prediction); process RSS 313MB -> 334MB; traced Python heap peak 5.8MB

## Overall conclusion

Pipeline *mechanics* (parsing, aggregation, robustness to missing fields/invalid timestamps, performance) work correctly on the data actually available. Pipeline *validity* for real deployment does not hold yet: feature compatibility with the trained models is empirically mismatched (see test 7 and reports/daily_feature_extraction_comparison.json), because the only raw-ish data available is sparse flagged-event excerpts, not complete general-population daily logs. Deployment should wait on the full CERT r4.2 raw logs (logon.csv, device.csv, http.csv, email.csv, file.csv), which are not present in this project (reports/raw_cert_analysis.md).
