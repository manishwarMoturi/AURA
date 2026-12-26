from transformers import AutoTokenizer
from pathlib import Path

TOKENIZER_DIR = (
    Path(__file__).resolve().parent
    / "models"
    / "CERT-SLM-v1"
    / "tokenizer"
)

tokenizer = AutoTokenizer.from_pretrained(
    str(TOKENIZER_DIR),
    local_files_only=True,
    trust_remote_code=False
)

print("Tokenizer loaded successfully")
print("Vocabulary size:", len(tokenizer))
print("Special tokens:", tokenizer.special_tokens_map)

labels = [
    "normal",
    "suspicious",
    "Normal",
    "Suspicious",
    " normal",
    " suspicious",
    "0",
    "1",
    "benign",
    "malicious"
]

print("\nCandidate classification tokens:")

for label in labels:
    ids = tokenizer.encode(
        label,
        add_special_tokens=False
    )

    print(
        f"{label!r:15} -> "
        f"IDs: {ids}, "
        f"Tokens: {tokenizer.convert_ids_to_tokens(ids)}"
    )

activity = (
    "Employee copied confidential files "
    "to a USB device after working hours."
)

encoded = tokenizer(
    activity,
    return_tensors="pt",
    truncation=True,
    max_length=128
)

print("\nSample activity:", activity)
print("Input IDs:", encoded["input_ids"])
print("Input shape:", encoded["input_ids"].shape)
