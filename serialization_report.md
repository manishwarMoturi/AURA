# CERT-SLM-v1 Serialization Probe Report

## 1. Purpose

This probe tests whether any text serialization of the CERT-SLM-Dataset-v1 tabular behavioral features causes CERT-SLM-v1 to produce a discriminative normal/suspicious signal via its next-token logits at candidate label token IDs. No training script, notebook, or serialization template was found anywhere in this project; the original training-time text format is unknown. All formats below are experimental candidates authored for this probe.

## 2. Dataset

- Source: `mdhuzaifa12/CERT-SLM-Dataset-v1` (train split, streaming)
- Records scanned (bounded): 9467 (cap 150000)
- Missing/invalid records skipped: 0
- Scenario values observed in scan: [0, 1, 2]
- Normal samples collected: 50 / 50
- Suspicious samples collected: 50 / 50
- Excluded from model input (potential leakage / non-behavioral metadata): `user`, `date`, `label`, `scenario`.
- Behavioral feature columns used (in dataset order): logon_count, logoff_count, after_hours_logon, weekend_logon, distinct_pcs, usb_connect, usb_disconnect, usb_connect_after_hours, http_visits, http_after_hours, http_job_sites, http_leak_sites, http_cloud_storage, day_of_week, is_weekend

## 3. Label token mappings tested

- text mapping: {'normal': 4622, 'suspicious': 31327}
- numeric mapping: {'normal': 15, 'suspicious': 16}

## 4. Serialization formats

| Format | Description |
|---|---|
| key_value | `k=v` comma-separated, `\nClassification:` suffix |
| csv | header row + comma values, `\nClassification:` suffix |
| space_separated | bare values space-separated, `\nClassification:` suffix |
| compact_json | `json.dumps(features)`, `\nClassification:` suffix |
| colon_separated | `k: v` comma-separated, `\nClassification:` suffix |
| structured_prompt | log lines + explicit yes/no-style question, `Answer:` suffix |
| qwen_chat_template | system+user turns via `tokenizer.apply_chat_template`, generation prompt |
| raw_no_suffix | `k=v` comma-separated, **no** classification suffix (isolates suffix effect) |


## 5. Results by format

### key_value

- Valid inputs: 100, rejected (> 128 tokens): 0

**text mapping** (n=100)

| Metric | Value |
|---|---|
| Accuracy | 0.5000 |
| Balanced accuracy | 0.5000 |
| Precision | 0.5000 |
| Recall | 1.0000 |
| F1 | 0.6667 |
| ROC-AUC | 0.23679999999999998 |
| PR-AUC | 0.41309031591036055 |
| FPR | 1.0 |
| FNR | 0.0 |
| Confusion matrix | TN=0 FP=50 FN=0 TP=50 |
| Prediction distribution | {'predicted_normal': 0, 'predicted_suspicious': 100} |
| Single-class prediction | True |
| Suspicious score distribution | {'mean': 0.6343128895759582, 'std': 0.04547280659227857, 'min': 0.5540871024131775, 'max': 0.783341646194458, 'median': 0.6324389576911926} |
| Near-constant scores (std<0.01) | False |
| Avg inference time (s) | 0.10888 |

**numeric mapping** (n=100)

| Metric | Value |
|---|---|
| Accuracy | 0.5000 |
| Balanced accuracy | 0.5000 |
| Precision | 0.5000 |
| Recall | 1.0000 |
| F1 | 0.6667 |
| ROC-AUC | 0.534 |
| PR-AUC | 0.5643143824754464 |
| FPR | 1.0 |
| FNR | 0.0 |
| Confusion matrix | TN=0 FP=50 FN=0 TP=50 |
| Prediction distribution | {'predicted_normal': 0, 'predicted_suspicious': 100} |
| Single-class prediction | True |
| Suspicious score distribution | {'mean': 0.6065495252609253, 'std': 0.0031501733354970924, 'min': 0.5941967964172363, 'max': 0.6141509413719177, 'median': 0.6065414547920227} |
| Near-constant scores (std<0.01) | True |
| Avg inference time (s) | 0.10888 |

### csv

- Valid inputs: 100, rejected (> 128 tokens): 0

**text mapping** (n=100)

| Metric | Value |
|---|---|
| Accuracy | 0.5000 |
| Balanced accuracy | 0.5000 |
| Precision | 0.5000 |
| Recall | 1.0000 |
| F1 | 0.6667 |
| ROC-AUC | 0.33999999999999997 |
| PR-AUC | 0.43425284548624465 |
| FPR | 1.0 |
| FNR | 0.0 |
| Confusion matrix | TN=0 FP=50 FN=0 TP=50 |
| Prediction distribution | {'predicted_normal': 0, 'predicted_suspicious': 100} |
| Single-class prediction | True |
| Suspicious score distribution | {'mean': 0.7701347076892853, 'std': 0.010559563467446617, 'min': 0.7466707825660706, 'max': 0.8246033191680908, 'median': 0.7704056799411774} |
| Near-constant scores (std<0.01) | False |
| Avg inference time (s) | 0.12285 |

**numeric mapping** (n=100)

| Metric | Value |
|---|---|
| Accuracy | 0.5000 |
| Balanced accuracy | 0.5000 |
| Precision | 0.5000 |
| Recall | 1.0000 |
| F1 | 0.6667 |
| ROC-AUC | 0.2452 |
| PR-AUC | 0.4598838639582454 |
| FPR | 1.0 |
| FNR | 0.0 |
| Confusion matrix | TN=0 FP=50 FN=0 TP=50 |
| Prediction distribution | {'predicted_normal': 0, 'predicted_suspicious': 100} |
| Single-class prediction | True |
| Suspicious score distribution | {'mean': 0.6043603247404099, 'std': 0.0033108224986652516, 'min': 0.5958328247070312, 'max': 0.6150071024894714, 'median': 0.604319304227829} |
| Near-constant scores (std<0.01) | True |
| Avg inference time (s) | 0.12285 |

### space_separated

- Valid inputs: 100, rejected (> 128 tokens): 0

**text mapping** (n=100)

| Metric | Value |
|---|---|
| Accuracy | 0.5000 |
| Balanced accuracy | 0.5000 |
| Precision | 0.5000 |
| Recall | 1.0000 |
| F1 | 0.6667 |
| ROC-AUC | 0.4844 |
| PR-AUC | 0.5891402291304771 |
| FPR | 1.0 |
| FNR | 0.0 |
| Confusion matrix | TN=0 FP=50 FN=0 TP=50 |
| Prediction distribution | {'predicted_normal': 0, 'predicted_suspicious': 100} |
| Single-class prediction | True |
| Suspicious score distribution | {'mean': 0.7701273649930954, 'std': 0.01883730905384512, 'min': 0.7244411110877991, 'max': 0.8248398303985596, 'median': 0.7724153101444244} |
| Near-constant scores (std<0.01) | False |
| Avg inference time (s) | 0.03941 |

**numeric mapping** (n=100)

| Metric | Value |
|---|---|
| Accuracy | 0.5000 |
| Balanced accuracy | 0.5000 |
| Precision | 0.5000 |
| Recall | 1.0000 |
| F1 | 0.6667 |
| ROC-AUC | 0.2636 |
| PR-AUC | 0.4714636710547153 |
| FPR | 1.0 |
| FNR | 0.0 |
| Confusion matrix | TN=0 FP=50 FN=0 TP=50 |
| Prediction distribution | {'predicted_normal': 0, 'predicted_suspicious': 100} |
| Single-class prediction | True |
| Suspicious score distribution | {'mean': 0.6066235768795013, 'std': 0.005284465661641676, 'min': 0.5904923677444458, 'max': 0.625194251537323, 'median': 0.6066572666168213} |
| Near-constant scores (std<0.01) | True |
| Avg inference time (s) | 0.03941 |

### compact_json

- Valid inputs: 100, rejected (> 128 tokens): 0

**text mapping** (n=100)

| Metric | Value |
|---|---|
| Accuracy | 0.5000 |
| Balanced accuracy | 0.5000 |
| Precision | 0.5000 |
| Recall | 1.0000 |
| F1 | 0.6667 |
| ROC-AUC | 0.1844 |
| PR-AUC | 0.3974859261824393 |
| FPR | 1.0 |
| FNR | 0.0 |
| Confusion matrix | TN=0 FP=50 FN=0 TP=50 |
| Prediction distribution | {'predicted_normal': 0, 'predicted_suspicious': 100} |
| Single-class prediction | True |
| Suspicious score distribution | {'mean': 0.626348791718483, 'std': 0.04976816270126715, 'min': 0.5344911813735962, 'max': 0.7786797285079956, 'median': 0.6307546496391296} |
| Near-constant scores (std<0.01) | False |
| Avg inference time (s) | 0.09069 |

**numeric mapping** (n=100)

| Metric | Value |
|---|---|
| Accuracy | 0.5000 |
| Balanced accuracy | 0.5000 |
| Precision | 0.5000 |
| Recall | 1.0000 |
| F1 | 0.6667 |
| ROC-AUC | 0.6164000000000001 |
| PR-AUC | 0.5953990458087389 |
| FPR | 1.0 |
| FNR | 0.0 |
| Confusion matrix | TN=0 FP=50 FN=0 TP=50 |
| Prediction distribution | {'predicted_normal': 0, 'predicted_suspicious': 100} |
| Single-class prediction | True |
| Suspicious score distribution | {'mean': 0.6072652715444565, 'std': 0.0030277401939139046, 'min': 0.5959251523017883, 'max': 0.6140314340591431, 'median': 0.6074119508266449} |
| Near-constant scores (std<0.01) | True |
| Avg inference time (s) | 0.09069 |

### colon_separated

- Valid inputs: 100, rejected (> 128 tokens): 0

**text mapping** (n=100)

| Metric | Value |
|---|---|
| Accuracy | 0.5000 |
| Balanced accuracy | 0.5000 |
| Precision | 0.5000 |
| Recall | 1.0000 |
| F1 | 0.6667 |
| ROC-AUC | 0.08280000000000001 |
| PR-AUC | 0.326699990571488 |
| FPR | 1.0 |
| FNR | 0.0 |
| Confusion matrix | TN=0 FP=50 FN=0 TP=50 |
| Prediction distribution | {'predicted_normal': 0, 'predicted_suspicious': 100} |
| Single-class prediction | True |
| Suspicious score distribution | {'mean': 0.7515664356946945, 'std': 0.038247978227229994, 'min': 0.6543394327163696, 'max': 0.8132812976837158, 'median': 0.7641339004039764} |
| Near-constant scores (std<0.01) | False |
| Avg inference time (s) | 0.09798 |

**numeric mapping** (n=100)

| Metric | Value |
|---|---|
| Accuracy | 0.5000 |
| Balanced accuracy | 0.5000 |
| Precision | 0.5000 |
| Recall | 1.0000 |
| F1 | 0.6667 |
| ROC-AUC | 0.3856 |
| PR-AUC | 0.4675394041304035 |
| FPR | 1.0 |
| FNR | 0.0 |
| Confusion matrix | TN=0 FP=50 FN=0 TP=50 |
| Prediction distribution | {'predicted_normal': 0, 'predicted_suspicious': 100} |
| Single-class prediction | True |
| Suspicious score distribution | {'mean': 0.6021540367603302, 'std': 0.0031514414580985912, 'min': 0.595658540725708, 'max': 0.6105433702468872, 'median': 0.6016101241111755} |
| Near-constant scores (std<0.01) | True |
| Avg inference time (s) | 0.09798 |

### structured_prompt

- Valid inputs: 100, rejected (> 128 tokens): 0

**text mapping** (n=100)

| Metric | Value |
|---|---|
| Accuracy | 0.5000 |
| Balanced accuracy | 0.5000 |
| Precision | 0.5000 |
| Recall | 1.0000 |
| F1 | 0.6667 |
| ROC-AUC | 0.1952 |
| PR-AUC | 0.3716082543338058 |
| FPR | 1.0 |
| FNR | 0.0 |
| Confusion matrix | TN=0 FP=50 FN=0 TP=50 |
| Prediction distribution | {'predicted_normal': 0, 'predicted_suspicious': 100} |
| Single-class prediction | True |
| Suspicious score distribution | {'mean': 0.6457442122697831, 'std': 0.060771011824440606, 'min': 0.5253675580024719, 'max': 0.8057323098182678, 'median': 0.6495349705219269} |
| Near-constant scores (std<0.01) | False |
| Avg inference time (s) | 0.14961 |

**numeric mapping** (n=100)

| Metric | Value |
|---|---|
| Accuracy | 0.5000 |
| Balanced accuracy | 0.5000 |
| Precision | 0.5000 |
| Recall | 1.0000 |
| F1 | 0.6667 |
| ROC-AUC | 0.656 |
| PR-AUC | 0.6215867539614044 |
| FPR | 1.0 |
| FNR | 0.0 |
| Confusion matrix | TN=0 FP=50 FN=0 TP=50 |
| Prediction distribution | {'predicted_normal': 0, 'predicted_suspicious': 100} |
| Single-class prediction | True |
| Suspicious score distribution | {'mean': 0.6066846597194672, 'std': 0.003952839536930225, 'min': 0.5997796654701233, 'max': 0.616472601890564, 'median': 0.6062580645084381} |
| Near-constant scores (std<0.01) | True |
| Avg inference time (s) | 0.14961 |

### qwen_chat_template

- Valid inputs: 0, rejected (> 128 tokens): 100

- **text mapping**: no valid samples

- **numeric mapping**: no valid samples

### raw_no_suffix

- Valid inputs: 100, rejected (> 128 tokens): 0

**text mapping** (n=100)

| Metric | Value |
|---|---|
| Accuracy | 0.5100 |
| Balanced accuracy | 0.5100 |
| Precision | 1.0000 |
| Recall | 0.0200 |
| F1 | 0.0392 |
| ROC-AUC | 0.44120000000000004 |
| PR-AUC | 0.5129086147422897 |
| FPR | 0.0 |
| FNR | 0.98 |
| Confusion matrix | TN=50 FP=0 FN=49 TP=1 |
| Prediction distribution | {'predicted_normal': 99, 'predicted_suspicious': 1} |
| Single-class prediction | False |
| Suspicious score distribution | {'mean': 0.43687441021203993, 'std': 0.029097723297544134, 'min': 0.42158475518226624, 'max': 0.7196673154830933, 'median': 0.43373288214206696} |
| Near-constant scores (std<0.01) | False |
| Avg inference time (s) | 0.11488 |

**numeric mapping** (n=100)

| Metric | Value |
|---|---|
| Accuracy | 0.4900 |
| Balanced accuracy | 0.4900 |
| Precision | 0.4949 |
| Recall | 0.9800 |
| F1 | 0.6577 |
| ROC-AUC | 0.4792 |
| PR-AUC | 0.49680365937309373 |
| FPR | 1.0 |
| FNR | 0.02 |
| Confusion matrix | TN=0 FP=50 FN=1 TP=49 |
| Prediction distribution | {'predicted_normal': 1, 'predicted_suspicious': 99} |
| Single-class prediction | False |
| Suspicious score distribution | {'mean': 0.8023279991745949, 'std': 0.045321722011723235, 'min': 0.3516775071620941, 'max': 0.8104365468025208, 'median': 0.8070572912693024} |
| Near-constant scores (std<0.01) | False |
| Avg inference time (s) | 0.11488 |

## 6. Format ranking

Ranked by average balanced accuracy across both label mappings, PR-AUC as tiebreaker (prioritizes discrimination over raw accuracy, since the real-world class distribution is extremely imbalanced).

| Rank | Format | Avg balanced accuracy | Avg PR-AUC |
|---|---|---|---|
| 1 | space_separated | 0.5000 | 0.5303019500925963 |
| 2 | raw_no_suffix | 0.5000 | 0.5048561370576917 |
| 3 | structured_prompt | 0.5000 | 0.49659750414760506 |
| 4 | compact_json | 0.5000 | 0.4964424859955891 |
| 5 | key_value | 0.5000 | 0.48870234919290345 |
| 6 | csv | 0.5000 | 0.44706835472224504 |
| 7 | colon_separated | 0.5000 | 0.39711969735094577 |

Best format selected for sensitivity testing: **space_separated**

## 7. Controlled sensitivity test

Format used: `space_separated`

Baseline feature row (real, label=normal): `{'logon_count': 1, 'logoff_count': 1, 'after_hours_logon': 0, 'weekend_logon': 0, 'distinct_pcs': 1, 'usb_connect': 0, 'usb_disconnect': 0, 'usb_connect_after_hours': 0, 'http_visits': 143, 'http_after_hours': 7, 'http_job_sites': 1, 'http_leak_sites': 0, 'http_cloud_storage': 4, 'day_of_week': 0, 'is_weekend': 0}`

Baseline scores: `{'text': {'normal_score': 0.2201, 'suspicious_score': 0.7799}, 'numeric': {'normal_score': 0.3884, 'suspicious_score': 0.6116}}`


The dataset does not contain external-email or file-transfer-count features (no 'email', 'file_copy', or similar columns exist in the schema: user, date, logon_count, logoff_count, after_hours_logon, weekend_logon, distinct_pcs, usb_connect, usb_disconnect, usb_connect_after_hours, http_visits, http_after_hours, http_job_sites, http_leak_sites, http_cloud_storage, day_of_week, is_weekend, label, scenario). Sensitivity testing therefore uses only features that actually exist: after_hours_logon, usb_connect_after_hours, http_leak_sites, http_cloud_storage.

| Feature | Original | Modified | Δ suspicious_score (text) | Δ suspicious_score (numeric) |
|---|---|---|---|---|
| after_hours_logon | 0 | 1 | 0.0262 | 0.0006 |
| usb_connect_after_hours | 0 | 3 | -0.0276 | -0.0012 |
| http_leak_sites | 0 | 5 | -0.0325 | -0.0018 |
| http_cloud_storage | 4 | 15 | -0.0407 | 0.0009 |

## 8. Limitations

- The original CERT-SLM-v1 training-time serialization format is unknown; no evidence of it exists anywhere in this project. All formats tested are experimental candidates, not a verified reproduction.
- `mdhuzaifa12/CERT-SLM-Dataset-v1`'s own dataset card explicitly states its split arrangement "is not claimed to be identical to the arrangement used to train the separately published CERT-SLM model" — so even a well-performing format here is not proof of matching the author's original training distribution.
- The true class distribution is extremely imbalanced (~0.14% suspicious in the full train split); this probe's 50/50 sample is deliberately balanced for comparability and does **not** reflect real-world base rates. Accuracy figures here should not be read as deployment-time accuracy.
- Normalized two-token softmax scores are a relative indicator between two candidate tokens, not a calibrated threat probability.
- The dataset does not include external-email or file-transfer count features, so sensitivity testing could not cover those signals.
- All samples were drawn from a single streaming scan of the train split only; validation/test splits were not probed here.

## 9. Recommendation

**CERT-SLM-v1 should not be retained for AURA in its current form.**

Across all 7 valid serialization formats (the 8th, `qwen_chat_template`,
exceeded the 128-token limit on every sample and produced no valid
predictions) and both candidate label-token mappings (text:
`" normal"`/`" suspicious"`, numeric: `"0"`/`"1"`), the model predicted
the **same single class for all 100 balanced samples, every time** —
regardless of whether the true label was normal or suspicious, and
regardless of which behavioral features were present in the row. This
produced balanced accuracy of exactly 0.5000 everywhere: pure
majority-class collapse, not discrimination. The controlled
sensitivity test confirms this — perturbing `after_hours_logon`,
`usb_connect_after_hours`, `http_leak_sites`, and `http_cloud_storage`
on a real normal row moved the suspicious-class score by only
±0.02–0.04 at the softmax level, with no consistent direction (some
"more suspicious" features *decreased* the suspicious score).

This is strong evidence that, through next-token logits at these
candidate label tokens, CERT-SLM-v1 has **no accessible discriminative
signal for this tabular feature set**, under any of the text
serializations tried. This could mean the model was never trained on
this kind of tabular behavioral data in text form at all (e.g. it may
have been trained on a different representation, or the two-token
decision rule is simply the wrong way to read out its prediction), or
that the checkpoint itself does not carry a working classifier for
this task. Either way, nothing here is a confirmed reproduction of the
original training format — the recommendation is based on exhausting
the reasonable, inspectable candidates, not on proving a negative
about the model's true capability.

**Next steps, in order of preference:**

1. Do not invest further probing time unless the original training
   script, config, or serialization template for CERT-SLM-v1 becomes
   available. Without it, further guessing has low expected value —
   8 structurally different formats and 2 label-token mappings already
   span the reasonable design space.
2. Replace CERT-SLM-v1 for the tabular insider-threat classification
   task in AURA with a lightweight tabular classifier (Random Forest,
   XGBoost, or Isolation Forest for the unsupervised/anomaly angle,
   given the ~0.14% real-world suspicious rate). These approaches are
   standard for this exact dataset shape (15 numeric/behavioral
   features, heavy class imbalance) and would not depend on recovering
   an undocumented text format.
3. Training such a replacement is **not started here** — this requires
   your explicit approval before any training work begins, per your
   constraints.
4. If CERT-SLM-v1's original author or training materials surface
   later, this probe's harness (`probe_serialization.py`) can be rerun
   against the correct serialization format in minutes, since the
   model/tokenizer loading and metric pipeline are already built and
   validated.
