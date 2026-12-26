"""Behavior Analysis Agent (FR-16): logons, after-hours and weekend activity, distinct
PCs, web browsing volume and job-site browsing vs the employee's own history."""

from backend.core.config import IMPERFECT_HTTP_FEATURES
from backend.services.agents.base import BaseAgent, imperfect_gaps


class BehaviorAgent(BaseAgent):
    name = "behavior"
    title = "Logon and web behaviour"
    primary_stream = "logon"
    secondary_streams = ("http",)
    features = ("logon_count", "logoff_count", "after_hours_logon", "weekend_logon", "distinct_pcs", "http_visits",
                "http_after_hours", "http_job_sites", "http_leak_sites", "http_cloud_storage")
    ueba_metrics = ("logon_count", "after_hours_logon", "weekend_logon", "distinct_pcs", "http_visits",
                    "http_job_sites")
    shap_features = features
    caveat = ("Working late, weekend work and job-site browsing have ordinary explanations and are not evidence of "
              "wrongdoing.")

    def extra_gaps(self, ctx, facts):
        return imperfect_gaps(facts)

    def extra_warnings(self, ctx):
        return [f"Partially verified feature mapping: {k} ({v:.1%} exact match on validated raw r4.2 days)"
                for k, v in IMPERFECT_HTTP_FEATURES.items()]
