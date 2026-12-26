"""
CERT-SLM-v1 serialization probe.

Determines whether any text serialization of the CERT-SLM-Dataset-v1
tabular behavioral features causes CERT-SLM-v1 to produce a
discriminative normal/suspicious signal, since the original
training-time text format is undocumented and not recoverable from
this project's files.

No training script, notebook or serialization template was found
anywhere in this project (models/, project/, or elsewhere). All
formats below are experimental candidates, not a reproduction of the
author's training format.
"""

import sys
import json
import time
from pathlib import Path
from collections import OrderedDict

import numpy as np
import pandas as pd
import torch
from transformers import AutoTokenizer
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    balanced_accuracy_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix,
)

sys.stdout.reconfigure(encoding="utf-8")

ROOT = Path(__file__).resolve().parent
MODEL_DIR = ROOT / "models" / "CERT-SLM-v1"
sys.path.insert(0, str(MODEL_DIR))

from model import CERTQwen3  # noqa: E402

DEVICE = torch.device("cpu")
MAX_SEQ_LEN = 128
DATASET_NAME = "mdhuzaifa12/CERT-SLM-Dataset-v1"

TEXT_IDS = {"normal": 4622, "suspicious": 31327}
NUMERIC_IDS = {"normal": 15, "suspicious": 16}
LABEL_MAPPINGS = {"text": TEXT_IDS, "numeric": NUMERIC_IDS}

# Behavioral feature columns, in dataset-declared order.
# user, date, label, scenario are metadata / leakage sources and are
# excluded from model input.
FEATURE_COLUMNS = [
    "logon_count",
    "logoff_count",
    "after_hours_logon",
    "weekend_logon",
    "distinct_pcs",
    "usb_connect",
    "usb_disconnect",
    "usb_connect_after_hours",
    "http_visits",
    "http_after_hours",
    "http_job_sites",
    "http_leak_sites",
    "http_cloud_storage",
    "day_of_week",
    "is_weekend",
]

TARGET_NORMAL = 50
TARGET_SUSPICIOUS = 50
MAX_SCAN = 150_000
BATCH_SIZE = 16


# --------------------------------------------------------------------
# Model / tokenizer loading
# --------------------------------------------------------------------

def load_model_and_tokenizer():
    with open(MODEL_DIR / "config.json") as f:
        config = json.load(f)

    tokenizer = AutoTokenizer.from_pretrained(
        str(MODEL_DIR / "tokenizer"),
        local_files_only=True,
        trust_remote_code=False,
    )
    tokenizer.model_max_length = MAX_SEQ_LEN
    tokenizer.padding_side = "right"
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    model = CERTQwen3(config)

    checkpoint = torch.load(
        MODEL_DIR / "cert_qwen3_best_model.pth",
        map_location="cpu",
        weights_only=True,
    )

    if "model_state_dict" in checkpoint:
        state_dict = checkpoint["model_state_dict"]
    elif "state_dict" in checkpoint:
        state_dict = checkpoint["state_dict"]
    else:
        state_dict = checkpoint

    model.load_state_dict(state_dict, strict=True)
    del checkpoint, state_dict

    model.to(DEVICE)
    model.eval()

    return model, tokenizer, config


# --------------------------------------------------------------------
# Bounded streaming dataset collection
# --------------------------------------------------------------------

def collect_samples(split="train"):
    from datasets import load_dataset

    ds = load_dataset(DATASET_NAME, streaming=True)[split]

    normal, suspicious = [], []
    scanned = 0
    missing_invalid = 0
    scenario_values = set()

    for row in ds:
        scanned += 1

        required = FEATURE_COLUMNS + ["label"]
        if any(row.get(c) is None for c in required):
            missing_invalid += 1
        else:
            scenario_values.add(row.get("scenario"))

            if row["label"] == 0 and len(normal) < TARGET_NORMAL:
                normal.append(row)
            elif row["label"] == 1 and len(suspicious) < TARGET_SUSPICIOUS:
                suspicious.append(row)

        if len(normal) >= TARGET_NORMAL and len(suspicious) >= TARGET_SUSPICIOUS:
            break
        if scanned >= MAX_SCAN:
            break

    return {
        "normal": normal,
        "suspicious": suspicious,
        "scanned": scanned,
        "missing_invalid": missing_invalid,
        "scenario_values": sorted(v for v in scenario_values if v is not None),
    }


def to_feature_dict(row):
    return OrderedDict((c, row[c]) for c in FEATURE_COLUMNS)


# --------------------------------------------------------------------
# Serialization formats
# --------------------------------------------------------------------

def fmt_key_value(feat):
    return ", ".join(f"{k}={v}" for k, v in feat.items()) + "\nClassification:"


def fmt_csv(feat):
    header = ",".join(feat.keys())
    values = ",".join(str(v) for v in feat.values())
    return f"{header}\n{values}\nClassification:"


def fmt_space(feat):
    return " ".join(str(v) for v in feat.values()) + "\nClassification:"


def fmt_json(feat):
    return json.dumps(feat, separators=(",", ":")) + "\nClassification:"


def fmt_colon(feat):
    return ", ".join(f"{k}: {v}" for k, v in feat.items()) + "\nClassification:"


def fmt_structured_prompt(feat):
    lines = "\n".join(f"{k} = {v}" for k, v in feat.items())
    return (
        "User activity log:\n"
        f"{lines}\n"
        "Question: Is this activity normal or suspicious?\n"
        "Answer:"
    )


def fmt_qwen_chat(feat, tokenizer):
    body = ", ".join(f"{k}={v}" for k, v in feat.items())
    messages = [
        {
            "role": "system",
            "content": (
                "You are CERT-SLM, an insider threat detection "
                "classifier. Classify the activity as normal or "
                "suspicious."
            ),
        },
        {
            "role": "user",
            "content": (
                f"Activity features: {body}\n"
                "Classify this activity as normal or suspicious."
            ),
        },
    ]
    return tokenizer.apply_chat_template(
        messages, tokenize=False, add_generation_prompt=True
    )


def fmt_raw_no_suffix(feat):
    return ", ".join(f"{k}={v}" for k, v in feat.items())


FORMATS = OrderedDict(
    [
        ("key_value", lambda feat, tok: fmt_key_value(feat)),
        ("csv", lambda feat, tok: fmt_csv(feat)),
        ("space_separated", lambda feat, tok: fmt_space(feat)),
        ("compact_json", lambda feat, tok: fmt_json(feat)),
        ("colon_separated", lambda feat, tok: fmt_colon(feat)),
        ("structured_prompt", lambda feat, tok: fmt_structured_prompt(feat)),
        ("qwen_chat_template", fmt_qwen_chat),
        ("raw_no_suffix", lambda feat, tok: fmt_raw_no_suffix(feat)),
    ]
)


# --------------------------------------------------------------------
# Inference
# --------------------------------------------------------------------

def run_format(model, tokenizer, format_name, rows):
    """Run one serialization format over all rows. Returns per-sample records."""

    build_prompt = FORMATS[format_name]

    prompts = []
    token_counts = []
    accepted_idx = []
    rejected = 0

    for i, row in enumerate(rows):
        feat = to_feature_dict(row)
        prompt = build_prompt(feat, tokenizer)
        ids = tokenizer(prompt, add_special_tokens=False)["input_ids"]
        token_counts.append(len(ids))

        if len(ids) > MAX_SEQ_LEN:
            rejected += 1
            continue

        prompts.append(prompt)
        accepted_idx.append(i)

    records = [None] * len(rows)
    total_time = 0.0

    for start in range(0, len(prompts), BATCH_SIZE):
        batch_prompts = prompts[start : start + BATCH_SIZE]
        batch_rows_idx = accepted_idx[start : start + BATCH_SIZE]

        encoded = tokenizer(
            batch_prompts,
            return_tensors="pt",
            padding=True,
            truncation=False,
            add_special_tokens=False,
        )

        t0 = time.perf_counter()
        with torch.inference_mode():
            logits = model(
                encoded["input_ids"].to(DEVICE),
                attention_mask=encoded["attention_mask"].to(DEVICE),
            )
        elapsed = time.perf_counter() - t0
        total_time += elapsed
        per_sample_time = elapsed / len(batch_prompts)

        top_values, top_ids = torch.topk(logits, 5, dim=-1)

        for j, row_idx in enumerate(batch_rows_idx):
            sample_logits = logits[j]

            mapping_scores = {}
            for mapping_name, ids_map in LABEL_MAPPINGS.items():
                sel = sample_logits[[ids_map["normal"], ids_map["suspicious"]]]
                probs = torch.softmax(sel, dim=0)
                mapping_scores[mapping_name] = {
                    "normal_score": probs[0].item(),
                    "suspicious_score": probs[1].item(),
                    "prediction": "suspicious" if probs[1] > probs[0] else "normal",
                }

            top_tokens = [
                {
                    "token_id": tid.item(),
                    "token": tokenizer.decode([tid.item()]),
                    "logit": round(val.item(), 4),
                }
                for tid, val in zip(top_ids[j], top_values[j])
            ]

            records[row_idx] = {
                "token_count": token_counts[row_idx],
                "rejected": False,
                "inference_time": per_sample_time,
                "mapping_scores": mapping_scores,
                "top_tokens": top_tokens,
            }

    for i in range(len(rows)):
        if records[i] is None:
            records[i] = {
                "token_count": token_counts[i],
                "rejected": True,
                "inference_time": None,
                "mapping_scores": None,
                "top_tokens": None,
            }

    return records, rejected


# --------------------------------------------------------------------
# Metrics
# --------------------------------------------------------------------

def compute_metrics(y_true, y_pred_label, y_score):
    y_true = np.array(y_true)
    y_pred = np.array([1 if p == "suspicious" else 0 for p in y_pred_label])
    y_score = np.array(y_score)

    n_classes_true = len(set(y_true.tolist()))
    n_classes_pred = len(set(y_pred.tolist()))

    metrics = {
        "n_samples": int(len(y_true)),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "balanced_accuracy": float(balanced_accuracy_score(y_true, y_pred)),
    }

    if n_classes_true > 1:
        try:
            metrics["roc_auc"] = float(roc_auc_score(y_true, y_score))
        except ValueError:
            metrics["roc_auc"] = None
        try:
            metrics["pr_auc"] = float(average_precision_score(y_true, y_score))
        except ValueError:
            metrics["pr_auc"] = None
    else:
        metrics["roc_auc"] = None
        metrics["pr_auc"] = None

    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    metrics["confusion_matrix"] = {
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)
    }
    metrics["false_positive_rate"] = float(fp / (fp + tn)) if (fp + tn) > 0 else None
    metrics["false_negative_rate"] = float(fn / (fn + tp)) if (fn + tp) > 0 else None

    metrics["prediction_distribution"] = {
        "predicted_normal": int((y_pred == 0).sum()),
        "predicted_suspicious": int((y_pred == 1).sum()),
    }
    metrics["single_class_prediction"] = n_classes_pred == 1

    metrics["suspicious_score_distribution"] = {
        "mean": float(np.mean(y_score)),
        "std": float(np.std(y_score)),
        "min": float(np.min(y_score)),
        "max": float(np.max(y_score)),
        "median": float(np.median(y_score)),
    }
    metrics["near_constant_scores"] = bool(np.std(y_score) < 0.01)

    return metrics


# --------------------------------------------------------------------
# Sensitivity testing
# --------------------------------------------------------------------

SENSITIVITY_PERTURBATIONS = [
    ("after_hours_logon", 1),
    ("usb_connect_after_hours", 3),
    ("http_leak_sites", 5),
    ("http_cloud_storage", 15),
]

UNAVAILABLE_FEATURES_NOTE = (
    "The dataset does not contain external-email or file-transfer-count "
    "features (no 'email', 'file_copy', or similar columns exist in the "
    "schema: user, date, logon_count, logoff_count, after_hours_logon, "
    "weekend_logon, distinct_pcs, usb_connect, usb_disconnect, "
    "usb_connect_after_hours, http_visits, http_after_hours, "
    "http_job_sites, http_leak_sites, http_cloud_storage, day_of_week, "
    "is_weekend, label, scenario). Sensitivity testing therefore uses "
    "only features that actually exist: after_hours_logon, "
    "usb_connect_after_hours, http_leak_sites, http_cloud_storage."
)


def run_sensitivity_test(model, tokenizer, base_normal_row, best_format):
    build_prompt = FORMATS[best_format]
    base_feat = to_feature_dict(base_normal_row)

    def score_feat(feat):
        prompt = build_prompt(feat, tokenizer)
        ids = tokenizer(prompt, add_special_tokens=False)["input_ids"]
        if len(ids) > MAX_SEQ_LEN:
            return None
        encoded = tokenizer(
            prompt, return_tensors="pt", add_special_tokens=False
        )
        with torch.inference_mode():
            logits = model(
                encoded["input_ids"].to(DEVICE),
                attention_mask=encoded["attention_mask"].to(DEVICE),
            )[0]
        out = {}
        for mapping_name, ids_map in LABEL_MAPPINGS.items():
            sel = logits[[ids_map["normal"], ids_map["suspicious"]]]
            probs = torch.softmax(sel, dim=0)
            out[mapping_name] = {
                "normal_score": round(probs[0].item(), 4),
                "suspicious_score": round(probs[1].item(), 4),
            }
        return out

    baseline_scores = score_feat(base_feat)

    perturbation_results = []
    for feature_name, new_value in SENSITIVITY_PERTURBATIONS:
        if feature_name not in base_feat:
            continue
        modified = OrderedDict(base_feat)
        modified[feature_name] = new_value
        scores = score_feat(modified)

        deltas = {}
        if scores is not None:
            for mapping_name in LABEL_MAPPINGS:
                deltas[mapping_name] = round(
                    scores[mapping_name]["suspicious_score"]
                    - baseline_scores[mapping_name]["suspicious_score"],
                    4,
                )

        perturbation_results.append(
            {
                "feature": feature_name,
                "original_value": base_feat[feature_name],
                "modified_value": new_value,
                "scores": scores,
                "suspicious_score_delta": deltas,
            }
        )

    return {
        "format_used": best_format,
        "baseline_feature_row": dict(base_feat),
        "baseline_scores": baseline_scores,
        "perturbations": perturbation_results,
        "note": UNAVAILABLE_FEATURES_NOTE,
    }


# --------------------------------------------------------------------
# Main
# --------------------------------------------------------------------

def main():
    print("=" * 70)
    print("CERT-SLM-v1 SERIALIZATION PROBE")
    print("=" * 70)

    print("\nLoading model and tokenizer (once)...")
    model, tokenizer, config = load_model_and_tokenizer()
    print("Model and tokenizer loaded.")

    print("\nCollecting samples via bounded streaming scan...")
    collection = collect_samples(split="train")
    normal_rows = collection["normal"]
    suspicious_rows = collection["suspicious"]

    print(f"Scanned records: {collection['scanned']} (cap {MAX_SCAN})")
    print(f"Missing/invalid records skipped: {collection['missing_invalid']}")
    print(f"Scenario values observed: {collection['scenario_values']}")
    print(f"Normal samples collected: {len(normal_rows)} / {TARGET_NORMAL}")
    print(f"Suspicious samples collected: {len(suspicious_rows)} / {TARGET_SUSPICIOUS}")

    if len(suspicious_rows) < TARGET_SUSPICIOUS:
        print(
            f"WARNING: insufficient suspicious samples within scan cap "
            f"({len(suspicious_rows)}/{TARGET_SUSPICIOUS}). Proceeding "
            f"with what was found."
        )

    all_rows = normal_rows + suspicious_rows
    y_true = [0] * len(normal_rows) + [1] * len(suspicious_rows)

    format_results = {}
    prediction_rows = []

    for format_name in FORMATS:
        print(f"\nRunning format: {format_name} ...")
        records, rejected = run_format(model, tokenizer, format_name, all_rows)

        accepted_mask = [not r["rejected"] for r in records]
        n_valid = sum(accepted_mask)
        print(f"  valid: {n_valid}, rejected (>{MAX_SEQ_LEN} tokens): {rejected}")

        mapping_metrics = {}
        for mapping_name in LABEL_MAPPINGS:
            y_t, y_pred_label, y_score, times = [], [], [], []

            for i, r in enumerate(records):
                if r["rejected"]:
                    continue
                y_t.append(y_true[i])
                y_pred_label.append(r["mapping_scores"][mapping_name]["prediction"])
                y_score.append(r["mapping_scores"][mapping_name]["suspicious_score"])
                times.append(r["inference_time"])

            if len(y_t) == 0:
                mapping_metrics[mapping_name] = {"error": "no valid samples"}
                continue

            metrics = compute_metrics(y_t, y_pred_label, y_score)
            metrics["avg_inference_time_sec"] = float(np.mean(times))
            metrics["n_valid"] = n_valid
            metrics["n_rejected"] = rejected
            mapping_metrics[mapping_name] = metrics

        sample_top_tokens = next(
            (r["top_tokens"] for r in records if not r["rejected"]), None
        )

        format_results[format_name] = {
            "mapping_metrics": mapping_metrics,
            "sample_top_tokens": sample_top_tokens,
            "n_valid": n_valid,
            "n_rejected": rejected,
        }

        for i, r in enumerate(records):
            row = {
                "sample_index": i,
                "true_label": y_true[i],
                "format": format_name,
                "token_count": r["token_count"],
                "rejected": r["rejected"],
            }
            if not r["rejected"]:
                for mapping_name in LABEL_MAPPINGS:
                    ms = r["mapping_scores"][mapping_name]
                    row[f"{mapping_name}_normal_score"] = round(ms["normal_score"], 4)
                    row[f"{mapping_name}_suspicious_score"] = round(ms["suspicious_score"], 4)
                    row[f"{mapping_name}_prediction"] = ms["prediction"]
                row["inference_time_sec"] = round(r["inference_time"], 5)
            prediction_rows.append(row)

    # Rank formats by balanced accuracy averaged across mappings, falling
    # back to PR-AUC as tiebreaker, ignoring formats with no valid samples.
    ranking = []
    for format_name, result in format_results.items():
        bal_accs = []
        pr_aucs = []
        for mapping_name, m in result["mapping_metrics"].items():
            if "error" in m:
                continue
            bal_accs.append(m["balanced_accuracy"])
            if m["pr_auc"] is not None:
                pr_aucs.append(m["pr_auc"])
        if not bal_accs:
            continue
        ranking.append(
            {
                "format": format_name,
                "avg_balanced_accuracy": float(np.mean(bal_accs)),
                "avg_pr_auc": float(np.mean(pr_aucs)) if pr_aucs else None,
            }
        )

    ranking.sort(
        key=lambda r: (r["avg_balanced_accuracy"], r["avg_pr_auc"] or 0),
        reverse=True,
    )

    best_format = ranking[0]["format"] if ranking else "key_value"

    print("\n" + "=" * 70)
    print("FORMAT RANKING (by avg balanced accuracy, then PR-AUC)")
    for r in ranking:
        print(
            f"  {r['format']:20} bal_acc={r['avg_balanced_accuracy']:.4f} "
            f"pr_auc={r['avg_pr_auc']}"
        )

    print(f"\nBest-performing format selected for sensitivity testing: {best_format}")

    print("\nRunning controlled sensitivity test...")
    if normal_rows:
        sensitivity = run_sensitivity_test(model, tokenizer, normal_rows[0], best_format)
    else:
        sensitivity = {"error": "no normal samples collected"}

    for p in sensitivity.get("perturbations", []):
        print(
            f"  {p['feature']}: {p['original_value']} -> {p['modified_value']} "
            f"| delta(suspicious_score) text={p['suspicious_score_delta'].get('text')} "
            f"numeric={p['suspicious_score_delta'].get('numeric')}"
        )

    # ------------------------------------------------------------
    # Save outputs
    # ------------------------------------------------------------

    results_payload = {
        "dataset": DATASET_NAME,
        "collection": {
            "scanned": collection["scanned"],
            "max_scan": MAX_SCAN,
            "missing_invalid": collection["missing_invalid"],
            "scenario_values": collection["scenario_values"],
            "normal_collected": len(normal_rows),
            "suspicious_collected": len(suspicious_rows),
            "target_normal": TARGET_NORMAL,
            "target_suspicious": TARGET_SUSPICIOUS,
            "insufficient_suspicious": len(suspicious_rows) < TARGET_SUSPICIOUS,
        },
        "feature_columns_used": FEATURE_COLUMNS,
        "label_mappings": LABEL_MAPPINGS,
        "max_seq_len": MAX_SEQ_LEN,
        "format_results": format_results,
        "ranking": ranking,
        "best_format": best_format,
        "sensitivity_test": sensitivity,
        "note": (
            "No training script, notebook, or serialization template "
            "exists anywhere in this project. All serialization formats "
            "tested here are experimental candidates authored for this "
            "probe, not a confirmed reproduction of CERT-SLM-v1's "
            "original training-time text format."
        ),
    }

    with open(ROOT / "serialization_results.json", "w", encoding="utf-8") as f:
        json.dump(results_payload, f, indent=2, ensure_ascii=False, default=str)

    pd.DataFrame(prediction_rows).to_csv(
        ROOT / "serialization_predictions.csv", index=False
    )

    write_report(results_payload)

    print("\nSaved: serialization_results.json")
    print("Saved: serialization_predictions.csv")
    print("Saved: serialization_report.md")
    print("\nDone.")


def write_report(payload):
    lines = []
    lines.append("# CERT-SLM-v1 Serialization Probe Report\n")

    lines.append("## 1. Purpose\n")
    lines.append(
        "This probe tests whether any text serialization of the "
        "CERT-SLM-Dataset-v1 tabular behavioral features causes "
        "CERT-SLM-v1 to produce a discriminative normal/suspicious "
        "signal via its next-token logits at candidate label token "
        "IDs. No training script, notebook, or serialization template "
        "was found anywhere in this project; the original training-time "
        "text format is unknown. All formats below are experimental "
        "candidates authored for this probe.\n"
    )

    lines.append("## 2. Dataset\n")
    c = payload["collection"]
    lines.append(f"- Source: `{payload['dataset']}` (train split, streaming)")
    lines.append(f"- Records scanned (bounded): {c['scanned']} (cap {c['max_scan']})")
    lines.append(f"- Missing/invalid records skipped: {c['missing_invalid']}")
    lines.append(f"- Scenario values observed in scan: {c['scenario_values']}")
    lines.append(
        f"- Normal samples collected: {c['normal_collected']} / "
        f"{c['target_normal']}"
    )
    lines.append(
        f"- Suspicious samples collected: {c['suspicious_collected']} / "
        f"{c['target_suspicious']}"
    )
    if c["insufficient_suspicious"]:
        lines.append(
            "- **WARNING: insufficient suspicious samples found within "
            "the scan cap.**"
        )
    lines.append(
        "- Excluded from model input (potential leakage / non-behavioral "
        "metadata): `user`, `date`, `label`, `scenario`."
    )
    lines.append(
        "- Behavioral feature columns used (in dataset order): "
        f"{', '.join(payload['feature_columns_used'])}\n"
    )

    lines.append("## 3. Label token mappings tested\n")
    lines.append(f"- text mapping: {payload['label_mappings']['text']}")
    lines.append(f"- numeric mapping: {payload['label_mappings']['numeric']}\n")

    lines.append("## 4. Serialization formats\n")
    lines.append(
        "| Format | Description |\n|---|---|\n"
        "| key_value | `k=v` comma-separated, `\\nClassification:` suffix |\n"
        "| csv | header row + comma values, `\\nClassification:` suffix |\n"
        "| space_separated | bare values space-separated, `\\nClassification:` suffix |\n"
        "| compact_json | `json.dumps(features)`, `\\nClassification:` suffix |\n"
        "| colon_separated | `k: v` comma-separated, `\\nClassification:` suffix |\n"
        "| structured_prompt | log lines + explicit yes/no-style question, `Answer:` suffix |\n"
        "| qwen_chat_template | system+user turns via `tokenizer.apply_chat_template`, generation prompt |\n"
        "| raw_no_suffix | `k=v` comma-separated, **no** classification suffix (isolates suffix effect) |\n"
    )

    lines.append("\n## 5. Results by format\n")
    for format_name, result in payload["format_results"].items():
        lines.append(f"### {format_name}\n")
        lines.append(
            f"- Valid inputs: {result['n_valid']}, rejected (> "
            f"{payload['max_seq_len']} tokens): {result['n_rejected']}\n"
        )
        for mapping_name, m in result["mapping_metrics"].items():
            if "error" in m:
                lines.append(f"- **{mapping_name} mapping**: {m['error']}\n")
                continue
            cm = m["confusion_matrix"]
            lines.append(f"**{mapping_name} mapping** (n={m['n_samples']})\n")
            lines.append(
                "| Metric | Value |\n|---|---|\n"
                f"| Accuracy | {m['accuracy']:.4f} |\n"
                f"| Balanced accuracy | {m['balanced_accuracy']:.4f} |\n"
                f"| Precision | {m['precision']:.4f} |\n"
                f"| Recall | {m['recall']:.4f} |\n"
                f"| F1 | {m['f1']:.4f} |\n"
                f"| ROC-AUC | {m['roc_auc']} |\n"
                f"| PR-AUC | {m['pr_auc']} |\n"
                f"| FPR | {m['false_positive_rate']} |\n"
                f"| FNR | {m['false_negative_rate']} |\n"
                f"| Confusion matrix | TN={cm['tn']} FP={cm['fp']} FN={cm['fn']} TP={cm['tp']} |\n"
                f"| Prediction distribution | {m['prediction_distribution']} |\n"
                f"| Single-class prediction | {m['single_class_prediction']} |\n"
                f"| Suspicious score distribution | {m['suspicious_score_distribution']} |\n"
                f"| Near-constant scores (std<0.01) | {m['near_constant_scores']} |\n"
                f"| Avg inference time (s) | {m['avg_inference_time_sec']:.5f} |\n"
            )

    lines.append("## 6. Format ranking\n")
    lines.append(
        "Ranked by average balanced accuracy across both label mappings, "
        "PR-AUC as tiebreaker (prioritizes discrimination over raw "
        "accuracy, since the real-world class distribution is extremely "
        "imbalanced).\n"
    )
    lines.append("| Rank | Format | Avg balanced accuracy | Avg PR-AUC |\n|---|---|---|---|")
    for i, r in enumerate(payload["ranking"], 1):
        lines.append(f"| {i} | {r['format']} | {r['avg_balanced_accuracy']:.4f} | {r['avg_pr_auc']} |")
    lines.append(f"\nBest format selected for sensitivity testing: **{payload['best_format']}**\n")

    lines.append("## 7. Controlled sensitivity test\n")
    sens = payload["sensitivity_test"]
    if "error" in sens:
        lines.append(f"{sens['error']}\n")
    else:
        lines.append(f"Format used: `{sens['format_used']}`\n")
        lines.append(f"Baseline feature row (real, label=normal): `{sens['baseline_feature_row']}`\n")
        lines.append(f"Baseline scores: `{sens['baseline_scores']}`\n")
        lines.append(f"\n{sens['note']}\n")
        lines.append("| Feature | Original | Modified | Δ suspicious_score (text) | Δ suspicious_score (numeric) |\n|---|---|---|---|---|")
        for p in sens["perturbations"]:
            d = p["suspicious_score_delta"]
            lines.append(
                f"| {p['feature']} | {p['original_value']} | {p['modified_value']} | "
                f"{d.get('text')} | {d.get('numeric')} |"
            )
        lines.append("")

    lines.append("## 8. Limitations\n")
    lines.append(
        "- The original CERT-SLM-v1 training-time serialization format is "
        "unknown; no evidence of it exists anywhere in this project. All "
        "formats tested are experimental candidates, not a verified "
        "reproduction.\n"
        "- `mdhuzaifa12/CERT-SLM-Dataset-v1`'s own dataset card explicitly "
        "states its split arrangement \"is not claimed to be identical to "
        "the arrangement used to train the separately published CERT-SLM "
        "model\" — so even a well-performing format here is not proof of "
        "matching the author's original training distribution.\n"
        "- The true class distribution is extremely imbalanced "
        "(~0.14% suspicious in the full train split); this probe's "
        "50/50 sample is deliberately balanced for comparability and "
        "does **not** reflect real-world base rates. Accuracy figures "
        "here should not be read as deployment-time accuracy.\n"
        "- Normalized two-token softmax scores are a relative indicator "
        "between two candidate tokens, not a calibrated threat "
        "probability.\n"
        "- The dataset does not include external-email or file-transfer "
        "count features, so sensitivity testing could not cover those "
        "signals.\n"
        "- All samples were drawn from a single streaming scan of the "
        "train split only; validation/test splits were not probed here.\n"
    )

    lines.append("## 9. Recommendation\n")
    lines.append("(see conversation / final written recommendation)\n")

    with open(ROOT / "serialization_report.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


if __name__ == "__main__":
    main()
