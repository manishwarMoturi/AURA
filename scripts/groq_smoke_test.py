"""Phase 7a: controlled Groq-only smoke test on ENTIRELY ARTIFICIAL fixtures.

Safety properties (enforced in code):
  * Gemini is never constructed or called (allow-list and routing are Groq-only in-process);
  * the `.env` file is never modified; external access is enabled for this process only and
    AURA_EXTERNAL_LLM_ALLOWED is forced back to "false" in a `finally` block (also on exceptions);
  * at most 10 generation attempts in total, including retries: a dedicated daily budget file
    (data/processed/llm_cache/_groq_smoke_budget.json) persists across re-runs on the same UTC day;
  * fixtures are invented numbers -- nothing is read from CERT, Supabase or the local snapshot;
  * a model-list call (not a generation) checks that the configured model exists before any
    generation; the run stops if it does not, or on an authentication/permission error;
  * API keys are never printed; only metadata is recorded (reports/groq_smoke_test.json).

Run only after the account's Data Controls / retention settings have been checked:
    venv/Scripts/python.exe scripts/groq_smoke_test.py --confirm-data-controls-checked
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")

from backend.core.config import DATA_PROCESSED, REPORTS_DIR  # noqa: E402
from backend.services.llm.configuration import enforce_no_tracing, load_llm_settings  # noqa: E402
from backend.services.llm.contracts import LLMRequest, LLMTask  # noqa: E402
from backend.services.llm.prompts import (AGENT_NARRATIVE_PROMPT_VERSION, AGENT_NARRATIVE_SYSTEM,  # noqa: E402
                                          CASE_SUMMARY_PROMPT_VERSION, CASE_SUMMARY_SYSTEM)
from backend.services.llm.rate_limiter import DailyBudget  # noqa: E402
from backend.services.llm.router import LLMRouter  # noqa: E402
from backend.services.llm.sanitizer import sanitize_agent_evidence, sanitize_case_evidence, scan_text  # noqa: E402

MAX_GENERATION_ATTEMPTS = 10


def dev(key, metric, value, median, hist, z, direction, notable, method="robust_z"):
    return {"key": key, "kind": "deviation", "metric": metric, "value": value, "unit": "count",
            "personal_median": median, "window_days": 30, "history_days": hist, "z": z, "direction": direction,
            "method": method, "notable": notable}


def feat(key, metric, value, unit="count", kind="feature"):
    return {"key": key, "kind": kind, "metric": metric, "value": value, "unit": unit, "direction": "not_compared"}


# ---- artificial fixtures (invented values; not derived from any dataset) -------------------------
FIXTURES = {
    "behavior": {"status": "ok", "facts": [
        dev("fx.b1", "after_hours_logon", 4, 0, 25, None, "increase", True, "novel_vs_constant_history"),
        dev("fx.b2", "logon_count", 3, 2, 25, 1.1, "increase", False),
        feat("fx.b3", "distinct_pcs", 1)],
        "gaps": [{"code": "imperfect_feature_mapping", "metric": "http_after_hours"}]},
    "device": {"status": "ok", "facts": [
        dev("fx.d1", "usb_connect", 7, 1, 25, 4.2, "increase", True),
        feat("fx.d2", "usb_disconnect", 7)], "gaps": []},
    "communication": {"status": "ok", "facts": [
        dev("fx.c1", "emails_sent", 12, 11, 25, 0.3, "increase", False),
        dev("fx.c2", "external_recipient_count", 2, 3, 25, -0.4, "decrease", False),
        feat("fx.c3", "attachment_count", 1, kind="evidence_count")], "gaps": []},
    "file_access": {"status": "ok", "facts": [
        dev("fx.f1", "removable_media_file_copies", 9, 0, 25, None, "increase", True, "novel_vs_constant_history"),
        feat("fx.f2", "files_document", 6, kind="extension_class"),
        feat("fx.f3", "files_archive", 3, kind="extension_class")], "gaps": []},
}


def build_requests():
    reqs = []
    for agent, fx in FIXTURES.items():
        sp = sanitize_agent_evidence(agent, fx["status"], "weekday", fx["facts"], fx["gaps"])
        reqs.append((f"agent:{agent}", LLMRequest(LLMTask.AGENT_NARRATIVE, AGENT_NARRATIVE_PROMPT_VERSION,
                                                  AGENT_NARRATIVE_SYSTEM, sp, 500)))
    sp = sanitize_case_evidence("weekday", [{"agent": a, **fx} for a, fx in FIXTURES.items()],
                                {"domains_with_findings": ["device", "file", "logon"], "disagreements": ["none"],
                                 "completeness": "complete"})
    reqs.append(("case_summary", LLMRequest(LLMTask.CASE_SUMMARY, CASE_SUMMARY_PROMPT_VERSION, CASE_SUMMARY_SYSTEM,
                                            sp, 700)))
    for _, r in reqs:
        assert not scan_text(r.sanitized.payload_json)
    return reqs


def check_model(settings) -> dict:
    """One model-list call (not a generation). Returns availability metadata only."""
    from groq import Groq
    ps = settings.providers["groq"]
    client = Groq(api_key=ps.api_key, max_retries=0, timeout=settings.timeout_sec)
    t0 = time.perf_counter()
    ids = sorted(m.id for m in client.models.list().data)
    return {"configured_model": ps.model, "available": ps.model in ids, "n_models_listed": len(ids),
            "latency_ms": round(1000 * (time.perf_counter() - t0), 1),
            "similar": [i for i in ids if "gpt-oss" in i][:5]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--confirm-data-controls-checked", action="store_true")
    args = ap.parse_args()
    if not args.confirm_data_controls_checked:
        print("Refusing to run: confirm the Groq account's Data Controls / retention first "
              "(--confirm-data-controls-checked).")
        raise SystemExit(3)
    enforce_no_tracing()
    report = {"generated": time.strftime("%Y-%m-%d %H:%M:%S"), "fixtures": "artificial (invented values)",
              "provider_scope": ["groq"], "max_generation_attempts": MAX_GENERATION_ATTEMPTS}
    try:
        os.environ["AURA_EXTERNAL_LLM_ALLOWED"] = "true"            # this process only; .env untouched
        s = load_llm_settings(external_allowed=True, allowed_providers=("groq",),
                              routing={"agent_narrative": ("groq",), "case_summary": ("groq",)},
                              max_retries=1, daily_request_budget=MAX_GENERATION_ATTEMPTS,
                              cache_dir=Path(tempfile.mkdtemp(prefix="aura_groq_smoke_")))
        if not s.providers["groq"].configured:
            report["stopped"] = "GROQ_API_KEY not configured"
            return report
        try:
            report["model_check"] = check_model(s)
        except Exception as exc:  # noqa: BLE001
            report["stopped"] = f"model check failed: {type(exc).__name__}"
            return report
        if not report["model_check"]["available"]:
            report["stopped"] = "configured model not available on this account"
            return report
        budget = DailyBudget(MAX_GENERATION_ATTEMPTS, DATA_PROCESSED / "llm_cache" / "_groq_smoke_budget.json")
        audit = []
        router = LLMRouter(s, audit=audit.append, budget=budget)
        assert set(router.providers) == {"groq"}, list(router.providers)
        results = []
        for name, req in build_requests():
            res = router.run(req)
            results.append({"request": name, "status": res.status, "provider": res.provider, "model": res.model,
                            "attempts": res.attempts, "error_classes": res.error_classes,
                            "input_tokens": res.input_tokens, "output_tokens": res.output_tokens,
                            "latency_ms": round(res.latency_ms, 1), "grounding_passed": res.grounding.get("passed"),
                            "grounding_violations": [v.get("rule") for v in res.grounding.get("violations", [])],
                            "output": res.output.model_dump(mode="json") if res.provider == "groq" else None})
            if any(e.endswith(("auth", "invalid_request")) for e in res.error_classes):
                report["stopped"] = f"unexpected provider error on {name}: {res.error_classes}"
                break
        report["results"] = results
        report["invocations"] = audit
        report["totals"] = {
            "generation_attempts": sum(1 for a in audit if a["provider"] == "groq" and a["attempt"] > 0),
            "groq_ok": sum(1 for r in results if r["provider"] == "groq"),
            "fallback_template": sum(1 for r in results if r["provider"] == "template"),
            "input_tokens": sum(r["input_tokens"] or 0 for r in results),
            "output_tokens": sum(r["output_tokens"] or 0 for r in results),
            "budget_used_today": budget.used}
        return report
    finally:
        os.environ["AURA_EXTERNAL_LLM_ALLOWED"] = "false"
        report["external_switch_after"] = load_llm_settings().external_allowed
        (REPORTS_DIR / "groq_smoke_test.json").write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")


if __name__ == "__main__":
    out = main()
    print(json.dumps({k: v for k, v in out.items() if k not in ("results", "invocations")}, indent=1, default=str))
