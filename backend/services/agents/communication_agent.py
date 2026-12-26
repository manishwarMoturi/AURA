"""Communication Analysis Agent (FR-18): email volume, after-hours email, external
recipients, previously unseen external domains (COUNT only) and attachment counts.
No email addresses, domains, subjects or bodies are read or produced."""

from backend.services.agents.base import BaseAgent


class CommunicationAgent(BaseAgent):
    name = "communication"
    title = "Email communication"
    primary_stream = "email"
    ueba_metrics = ("emails_sent", "after_hours_email_count", "external_recipient_count", "new_external_domain_count")
    caveat = "External correspondence is routine for many roles."

    def extra_facts(self, ctx):
        ev = ctx.analysis.get("email_evidence") or {}
        out = []
        for src, metric in (("total_recipients", "total_recipients"),
                            ("emails_with_external_recipients", "emails_with_external_recipients"),
                            ("attachment_count", "attachment_count"),
                            ("email_history_days_before", "email_history_days")):
            if ev.get(src) is not None:
                out.append({"key": f"communication.evidence.{metric}", "kind": "evidence_count", "metric": metric,
                            "value": float(ev[src]), "unit": "days" if metric == "email_history_days" else "count",
                            "direction": "not_compared"})
        if ev.get("total_size_bytes") is not None:
            out.append({"key": "communication.evidence.attachment_total_kb", "kind": "evidence_count",
                        "metric": "attachment_total_kb", "value": round(float(ev["total_size_bytes"]) / 1024, 1),
                        "unit": "kb", "direction": "not_compared"})
        return out
