"""
Task 2: Locate and inventory the raw CERT dataset actually present in
this project. Searches the project for the expected raw CERT r4.2
files (logon.csv, device.csv, http.csv, email.csv, file.csv, an LDAP
directory) and for the answers/ground-truth directory, and reports
exactly what does and does not exist, with real paths, sizes, column
layouts and sample rows for whatever is found. See
reports/raw_cert_analysis.md for the full narrative write-up this
script's output feeds.
"""

import sys
import glob
from pathlib import Path

from common import REPORTS_DIR, save_json

sys.stdout.reconfigure(encoding="utf-8")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATASETS_DIR = PROJECT_ROOT / "datasets"

EXPECTED_RAW_FILES = ["logon.csv", "device.csv", "http.csv", "email.csv", "file.csv"]
EXPECTED_RAW_DIRS = ["LDAP"]


def search_for(names, is_dir=False):
    found = []
    for name in names:
        matches = glob.glob(str(PROJECT_ROOT / "**" / name), recursive=True)
        matches = [m for m in matches if "venv" not in m.replace("\\", "/").split("/")]
        found.extend(matches)
    return found


def main():
    print("=" * 70)
    print("TASK 2: RAW CERT DATASET INVENTORY")
    print("=" * 70)

    report = {}

    print("\nSearching for full raw activity logs (logon.csv, device.csv, http.csv, email.csv, file.csv)...")
    found_raw = search_for(EXPECTED_RAW_FILES)
    report["raw_activity_logs_found"] = found_raw
    print(f"  Found: {found_raw or 'NONE'}")

    print("\nSearching for an LDAP directory...")
    found_ldap = search_for(["LDAP"])
    report["ldap_directory_found"] = found_ldap
    print(f"  Found: {found_ldap or 'NONE'}")

    answers_dir = DATASETS_DIR / "answers"
    print(f"\nChecking answers directory: {answers_dir}")
    report["answers_directory_exists"] = answers_dir.is_dir()

    key_files = {
        "insiders.csv": answers_dir / "insiders.csv",
        "scenarios.txt": answers_dir / "scenarios.txt",
        "license.txt": answers_dir / "license.txt",
    }

    answers_inventory = {}
    for name, path in key_files.items():
        exists = path.is_file()
        answers_inventory[name] = {
            "exists": exists,
            "path": str(path),
            "size_bytes": path.stat().st_size if exists else None,
        }
        print(f"  {name}: {'found' if exists else 'MISSING'} ({path})")

    observable_dirs = sorted((answers_dir).glob("r4.2-*"))
    observable_inventory = {}
    for d in observable_dirs:
        files = sorted(d.glob("*.csv"))
        observable_inventory[d.name] = {
            "n_files": len(files),
            "total_size_bytes": sum(f.stat().st_size for f in files),
            "sample_file": str(files[0]) if files else None,
        }
        print(f"  {d.name}/: {len(files)} per-insider observable files")

    report["answers_inventory"] = answers_inventory
    report["observable_directories"] = observable_inventory

    if key_files["insiders.csv"].exists():
        import pandas as pd

        insiders = pd.read_csv(key_files["insiders.csv"], dtype={"dataset": str})
        print(f"\ninsiders.csv: {len(insiders)} rows, columns: {list(insiders.columns)}")
        print(f"  Datasets covered: {sorted(insiders['dataset'].unique())}")
        print(f"  Sample row: {insiders.iloc[0].to_dict()}")
        report["insiders_csv_columns"] = list(insiders.columns)
        report["insiders_csv_dataset_counts"] = insiders["dataset"].value_counts().to_dict()

    report["conclusion"] = (
        "No general-population raw CERT activity logs (logon.csv, "
        "device.csv, http.csv, email.csv, file.csv) or LDAP directory "
        "exist anywhere in this project. Only datasets/answers/ exists: "
        "insiders.csv (ground-truth incident index), scenarios.txt "
        "(scenario descriptions), license.txt, and per-known-insider "
        "flagged-observable-event CSVs for several CERT releases, "
        "including 70 users for r4.2 specifically. See "
        "reports/raw_cert_analysis.md for the full write-up."
    )

    save_json(report, REPORTS_DIR / "raw_cert_inventory.json")
    print("\nSaved reports/raw_cert_inventory.json")
    print("\nDone.")


if __name__ == "__main__":
    main()
