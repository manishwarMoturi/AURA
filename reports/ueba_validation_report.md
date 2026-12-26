# Personalised UEBA: Validation Report

Code: `backend/services/ueba_service.py`, `backend/services/behavioral_analysis.py`
Tests: `scripts/test_ueba.py` → `reports/test_results_ueba.json` (**19/19 pass**: 10 synthetic, 9 on CERT records)

## 1. Method

The service compares each employee-day with **that employee's own** baselines; the persistent memory report describes how those baselines are built.

| Requested deviation | Metric |
|---|---|
| Login frequency | `logon_count` |
| After-hours logins | `after_hours_logon` |
| Weekend activity | `weekend_logon` (weekend days only, compared with the employee's weekend history) |
| Distinct computers | `distinct_pcs` |
| USB connection frequency | `usb_connect` |
| After-hours USB | `usb_connect_after_hours` |
| Web browsing volume | `http_visits` |
| Email volume | `emails_sent` |
| External recipients | `external_recipient_count` |
| Removable-media file copies | `removable_media_file_copies` (every r4.2 `file.csv` row is a copy to removable media, per the readme) |
| Context | `after_hours_email_count`, `new_external_domain_count`, `http_job_sites` (flagged as an imperfect mapping) |

### Reference baseline

Tried in this order:

1. 30-day window, same day type
2. 90-day window, same day type
3. 30-day window, all days
4. 90-day window, all days
5. 14-day window, all days

The first one with enough observations is used, and the output records which one it was.

### Score

1. **Robust z** = (x − median) / (1.4826·MAD).
2. If MAD = 0 (zero-inflated counts), the **standard z** is used instead.
3. If std = 0 (constant history), **no z is computed**. The result is labelled `constant_history` (no change) or `novel_vs_constant_history`.
4. A per-metric **scale floor** applies (0.5 for small counts, 5 for web visits, 1 for emails), so tiny spreads can't inflate z.
5. |z| is **capped at 10**. Scores are never infinite or NaN; this is verified on all 671 real profiles.

### Exceedance

The output also reports an empirical exceedance rate, (k+1)/(n+1): the share of earlier days at or above today's value.

### Notable

A metric is flagged notable only when **all** of these hold:

- it is an increase;
- z ≥ 3;
- exceedance ≤ 10%;
- the absolute change is at least the metric's minimum.

A notable result becomes "strong" when z ≥ 5 and the value exceeds the historical maximum. Decreases are reported but never flagged.

### Explanations

Each explanation states the current value, the typical value and its basis (n, window, day type), the historical maximum and the method. It also ends with:

- "a statistical deviation, not evidence of wrongdoing";
- a metric-specific caveat where relevant. Job searching, working late and USB use are each described as possibly legitimate. The job-site metric also cites its 60.8% mapping-match rate.

UEBA output is **not** combined with XGBoost or Isolation Forest, and no risk score is produced (`alerts.risk_score` stays NULL).

## 2. Results on CERT r4.2 records (671 analysed active days, 16 employees)

Ground-truth labels were used **only** for this descriptive table, never for setting thresholds. The thresholds above were fixed before any labels were looked at.

| Group | Days | ≥1 notable UEBA increase | Mean notable increases | XGBoost suspicious rate (unchanged 1%-FPR threshold) |
|---|---|---|---|---|
| Ground-truth suspicious days (insiders) | 28 | **28.6%** | 0.61 | **42.9%** |
| Other days of the same insiders | 127 | 7.1% | 0.07 | 4.7% |
| Days of the 12 non-insider users | 516 | **4.7%** | 0.05 | 0.6% |

Most common notable metrics:

- **Suspicious days:** `usb_connect` (4), `http_job_sites` (3), `usb_connect_after_hours` (3), `removable_media_file_copies` (3), `logon_count` (2)
- **Normal users:** `external_recipient_count` (13), `http_job_sites` (8)

Per insider (active days in window):

| Insider (scenario) | Suspicious days | With notable UEBA | XGBoost-suspicious | Insider's other days with notable UEBA |
|---|---|---|---|---|
| BTL0226 (1) | 7 | 3 | 3 | 4 / 36 |
| BDV0168 (1) | 8 | 2 | 1 | 2 / 34 |
| CCL0068 (2) | 11 | 1 | 8 | 3 / 26 |
| BBS0039 (3) | 2 | **2** | **0** | 0 / 31 |

### Reading the results

- UEBA and XGBoost catch **different** days, so they complement each other:
  - CCL0068 (scenario 2, slow data theft) is caught mostly by XGBoost.
  - BBS0039 (scenario 3, sysadmin) is caught only by UEBA, on both of its days. XGBoost scored neither as suspicious.
- This is descriptive evidence from 4 insiders and 28 days. It **does not** establish detection performance and is not independent validation, since raw r4.2 shares provenance with the training data.
- On normal users, 4.7% of active days carry at least one notable flag, about one flag per three working weeks per employee. Most of these are external-email spikes, which is a reminder that a deviation is not evidence of anything.

## 3. Example: unusual day (BDV0168, Salesman, 2010-07-30, first ground-truth incident day)

- **XGBoost:** score 0.043, which is **normal** at the unchanged threshold of 0.9271.
  - SHAP: `http_visits` −3.34, `http_leak_sites` +3.03, `http_job_sites` −1.58.
  - Isolation Forest (experimental): 0.699.
- **UEBA:** 5 notable increases, compared with the 22 previous weekdays:
  - USB connections: 6 vs always 0 (novel)
  - After-hours USB: 6 vs always 0 (novel)
  - Files copied to removable media: 15 vs always 0 (novel)
  - After-hours logons: 1 vs always 0
  - Logons: 3 vs typical 1 (z = +4.0, scale floor applied)
- **Evidence:** 15 removable-media copies (.doc ×8, .pdf ×4, .jpg ×2, .zip ×1), all after hours. The original CERT event IDs are attached.
- **Semantic memory:** the best match among this employee's earlier days is only 0.869, compared with ≥ 0.97 for routine days. Nothing like this day exists in the employee's history.

Here the supervised model and the personalised view disagree. That is exactly why the outputs are reported side by side and not merged.

## 4. Example: normal day (JCR0921, Physicist, 2010-08-12)

- XGBoost 0.019, **normal**. Isolation Forest 0.339.
- 12 metrics scored, **0 notable** (max |z| 0.67).
- The nearest earlier day has similarity 1.00, i.e. an identical behaviour pattern.

## 5. Other behaviour checks (CERT records)

| Check | Result |
|---|---|
| http and email not ingested on a real day | XGBoost `not_scored`; http and email metrics `current_stream_missing`; warning emitted |
| Cold-start employee-day (day 3 of history) | 0 metrics scored, explicit cold-start warning |
| Separation | No combined or risk-score field in the output. XGBoost threshold equals the engine's validation-derived value. |
| Latency | **359 ms** average per full analysis (model + SHAP + 7 baselines + UEBA + 3 semantic queries). The first call in a process also loads MiniLM (~1–1.5 s). |

## 6. Limitations

- **Thresholds:** z ≥ 3, exceedance ≤ 10% and the per-metric floors are hand-set defaults. They aren't tuned, and shouldn't be tuned on these 28 labelled days.
- **Small sample:** 4 insiders and 28 suspicious days are far too few for performance claims.
- **Cold start:** no personalised deviations exist for roughly the first 10 days. Weekend baselines need at least 4 weekend days.
- **Zero-inflated metrics:** a first-ever event shows up as "novel" (e.g. first USB use). That is informative but common, so the caveats matter.
- **HTTP mappings:** the three imperfect HTTP mappings still feed XGBoost, and `http_job_sites` also feeds UEBA context.
- **Not intent:** no output is evidence of intent, and none should drive employment or disciplinary decisions.
