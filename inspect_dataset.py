from datasets import load_dataset
from itertools import islice
import json
import sys

sys.stdout.reconfigure(encoding="utf-8")

DATASET_NAME = "mdhuzaifa12/CERT-SLM-Dataset-v1"

dataset = load_dataset(
    DATASET_NAME,
    streaming=True
)

print("Available splits:", list(dataset.keys()))

for split_name, split_data in dataset.items():

    print("\n" + "=" * 60)
    print("Split:", split_name)
    print("Features:", split_data.features)

    for i, sample in enumerate(islice(split_data, 5)):

        print(f"\nSample {i + 1}:")

        print(json.dumps(
            sample,
            indent=4,
            ensure_ascii=False,
            default=str
        ))
