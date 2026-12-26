"""Full-file SHA-256 integrity record for the operational CERT r4.2 dataset.

Hashes every file the event index reads (logon, device, file, email, http CSVs) plus the LDAP
snapshots, in 8 MiB chunks (bounded memory). Writes
data/processed/event_index/event_index_v1/raw_sha256.json, or with --verify compares against it.
The answers directory (ground truth) is listed separately and is NOT an index input.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "datasets" / "r4.2"
OUT = ROOT / "data/processed/event_index/event_index_v1/raw_sha256.json"
INDEX_INPUTS = ("logon.csv", "device.csv", "file.csv", "email.csv", "http.csv")


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(8 << 20), b""):
            h.update(b)
    return h.hexdigest()


def collect() -> dict:
    files = [RAW / n for n in INDEX_INPUTS] + sorted((RAW / "LDAP").glob("*.csv"))
    out, t0 = {}, time.perf_counter()
    for p in files:
        t = time.perf_counter()
        out[p.relative_to(ROOT).as_posix()] = {"bytes": p.stat().st_size, "sha256": sha256(p),
                                               "index_input": p.name in INDEX_INPUTS}
        print(f"  {p.name:22s} {p.stat().st_size / 2**20:10.1f} MiB  {time.perf_counter() - t:6.1f} s", flush=True)
    return {"algorithm": "sha256 (full file, 8 MiB chunks)", "dataset": "cert_r4.2", "raw_dir": "datasets/r4.2",
            "computed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "seconds": round(time.perf_counter() - t0, 1), "files": out}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true")
    a = ap.parse_args()
    now = collect()
    if not a.verify:
        OUT.write_text(json.dumps(now, indent=1), encoding="utf-8")
        print(f"wrote {OUT} ({len(now['files'])} files, {now['seconds']} s)")
        return 0
    ref = json.loads(OUT.read_text(encoding="utf-8"))
    bad = [k for k, v in ref["files"].items() if now["files"].get(k, {}).get("sha256") != v["sha256"]]
    bad += [k for k in now["files"] if k not in ref["files"]]
    print("VERIFY", "OK" if not bad else f"MISMATCH {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
