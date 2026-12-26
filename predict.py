import torch
import json
import sys
import time
from pathlib import Path
from transformers import AutoTokenizer

sys.stdout.reconfigure(encoding="utf-8")

# Model directory
MODEL_DIR = (
    Path(__file__).resolve().parent
    / "models"
    / "CERT-SLM-v1"
)

sys.path.insert(0, str(MODEL_DIR))

from model import CERTQwen3

# Load configuration
with open(MODEL_DIR / "config.json") as f:
    config = json.load(f)

# Load tokenizer
tokenizer = AutoTokenizer.from_pretrained(
    str(MODEL_DIR / "tokenizer"),
    local_files_only=True,
    trust_remote_code=False
)

tokenizer.model_max_length = 128
tokenizer.padding_side = "right"

# Load model
device = torch.device("cpu")

model = CERTQwen3(config)

checkpoint = torch.load(
    MODEL_DIR / "cert_qwen3_best_model.pth",
    map_location="cpu",
    weights_only=True
)

if "model_state_dict" in checkpoint:
    state_dict = checkpoint["model_state_dict"]
elif "state_dict" in checkpoint:
    state_dict = checkpoint["state_dict"]
else:
    state_dict = checkpoint

model.load_state_dict(state_dict, strict=True)

del checkpoint
del state_dict

model.to(device)
model.eval()

print("Model and tokenizer loaded successfully")

# Experimental classification mappings
LABEL_MAPPINGS = {
    "text": {
        "normal": 4622,
        "suspicious": 31327
    },
    "numeric": {
        "normal": 15,
        "suspicious": 16
    }
}


def predict(activity):

    # Experimental prompt, not verified training format
    prompt = f"Activity: {activity}\nClassification:"

    inputs = tokenizer(
        prompt,
        return_tensors="pt",
        truncation=False,
        add_special_tokens=False
    )

    if inputs["input_ids"].shape[1] > 128:
        raise ValueError("Input exceeds 128 tokens")

    start = time.perf_counter()

    with torch.inference_mode():
        logits = model(
            inputs["input_ids"].to(device),
            attention_mask=inputs["attention_mask"].to(device)
        )[0]

    inference_time = time.perf_counter() - start

    results = {}

    for mapping_name, labels in LABEL_MAPPINGS.items():

        normal_id = labels["normal"]
        suspicious_id = labels["suspicious"]

        selected_logits = logits[
            [normal_id, suspicious_id]
        ]

        scores = torch.softmax(
            selected_logits,
            dim=0
        )

        normal_score = scores[0].item()
        suspicious_score = scores[1].item()

        prediction = (
            "suspicious"
            if suspicious_score > normal_score
            else "normal"
        )

        results[mapping_name] = {
            "prediction": prediction,
            "normal_score": round(normal_score, 4),
            "suspicious_score": round(
                suspicious_score, 4
            )
        }

    # Inspect highest scoring vocabulary tokens
    top_values, top_ids = torch.topk(logits, 5)

    top_tokens = []

    for token_id, value in zip(top_ids, top_values):

        top_tokens.append({
            "token_id": token_id.item(),
            "token": tokenizer.decode(
                [token_id.item()]
            ),
            "logit": round(value.item(), 4)
        })

    return {
        "activity": activity,
        "results": results,
        "top_tokens": top_tokens,
        "inference_time": round(inference_time, 4)
    }


if __name__ == "__main__":

    test_cases = [

        (
            "normal",
            "Employee logged in at 9 AM and logged "
            "out at 5 PM during regular working hours."
        ),

        (
            "normal",
            "Employee sent a project update email "
            "to a colleague within the organization."
        ),

        (
            "normal",
            "Employee accessed assigned project "
            "documents during working hours."
        ),

        (
            "suspicious",
            "Employee copied 500 confidential files "
            "to an external USB device at midnight."
        ),

        (
            "suspicious",
            "Employee uploaded sensitive company "
            "documents to a personal cloud account."
        ),

        (
            "suspicious",
            "Employee accessed multiple restricted "
            "files and emailed them to an external address."
        )
    ]

    correct = {
        "text": 0,
        "numeric": 0
    }

    for expected, activity in test_cases:

        result = predict(activity)

        print("\n" + "=" * 60)

        print("Expected:", expected)

        print(json.dumps(
            result,
            indent=4,
            ensure_ascii=False
        ))

        for mapping in correct:

            prediction = result["results"][
                mapping
            ]["prediction"]

            if prediction == expected:
                correct[mapping] += 1

    print("\n" + "=" * 60)
    print("EXPERIMENTAL TEST SUMMARY")

    for mapping, count in correct.items():

        print(
            f"{mapping}: "
            f"{count}/{len(test_cases)} matched"
        )
