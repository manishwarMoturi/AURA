"""Merge the per-suite test results into reports/integration_test_results.json."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "reports"
sys.stdout.reconfigure(encoding="utf-8")

SUITES = ["supabase", "behavioral_memory", "ueba", "semantic_memory"]


def main():
    out = {"phase": "Supabase integration, persistent behavioral memory, personalised UEBA",
           "suites": {}, "totals": {"pass": 0, "fail": 0, "blocked": 0}, "by_category": {}}
    for s in SUITES:
        p = REPORTS / f"test_results_{s}.json"
        if not p.exists():
            out["suites"][s] = "not run"
            continue
        d = json.loads(p.read_text(encoding="utf-8"))
        out["suites"][s] = {"summary": d["summary"], "tests": d["tests"],
                            **{k: v for k, v in d.items() if k not in ("summary", "tests", "category_definitions")}}
        out["category_definitions"] = d["category_definitions"]
        for t in d["tests"]:
            out["totals"][t["status"]] += 1
            c = out["by_category"].setdefault(t["category"], {"pass": 0, "fail": 0, "blocked": 0})
            c[t["status"]] += 1
    for name in ("seed_summary_local.json", "seed_summary_supabase.json", "migration_validation_local.json"):
        p = REPORTS / name
        if p.exists():
            d = json.loads(p.read_text(encoding="utf-8"))
            out[name.replace(".json", "")] = {k: v for k, v in d.items() if k != "results"} | (
                {"n_results": len(d["results"])} if "results" in d else {})
    sub = ROOT / "data" / "processed" / "ueba_subset" / "manifest.json"
    if sub.exists():
        out["cert_subset_manifest"] = json.loads(sub.read_text(encoding="utf-8"))
    (REPORTS / "integration_test_results.json").write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
    print(json.dumps({"totals": out["totals"], "by_category": out["by_category"]}, indent=2))


if __name__ == "__main__":
    main()
