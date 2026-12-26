"""Device Analysis Agent (FR-17): removable USB device connections/disconnections and
after-hours USB use vs the employee's own history (USB total and after-hours USB are one
correlated group, counted once)."""

from backend.services.agents.base import BaseAgent


class DeviceAgent(BaseAgent):
    name = "device"
    title = "Removable-device activity"
    primary_stream = "device"
    features = ("usb_connect", "usb_disconnect", "usb_connect_after_hours")
    ueba_metrics = ("usb_connect", "usb_connect_after_hours")
    shap_features = features
    caveat = "USB storage is often used legitimately (backups, presentations, approved transfers)."
