"""
USB connect/disconnect windows and removable-media copy association.

CERT r4.2 device.csv has NO device identifier (fields: id, date, user, pc,
activity). Consequences, stated in every window:
  * device_identifier is always None (warning device_identity_unknown);
  * pairing is by computer only: a Disconnect closes the most recent open
    Connect on the same computer; if other Connects are still open at that
    moment the pairing is ambiguous and flagged (we cannot know which
    physical device was removed);
  * a Connect with no Disconnect within `usb_window_max_hours` stays open
    (end=None, missing_disconnect); a Disconnect with nothing open becomes an
    orphan_disconnect item.
file.csv rows are documented as copies to removable media. A copy is
associated with every window on the same computer whose interval contains it
(relation inferred_temporal_association); more than one -> ambiguous; none
-> outside_observed_usb_window. Which device received the file is never known.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from backend.services.timeline.configuration import TIMELINE_PARAMS


def build_usb_windows(device_events: list, query_end: datetime, params: dict | None = None) -> tuple[list, list]:
    p = params or TIMELINE_PARAMS
    max_dur = timedelta(hours=p["usb_window_max_hours"])
    by_pc: dict = {}
    for e in device_events:
        by_pc.setdefault(e.computer_id, []).append(e)
    windows, orphans = [], []
    for pc, evs in by_pc.items():
        stack: list = []
        for e in evs:
            if e.action == "Connect":
                stale = [w for w in stack if e.timestamp - w["start"] > max_dur]
                for w in stale:
                    w["end_reason"] = "missing_disconnect"
                    w["warnings"].append("missing_disconnect")
                    windows.append(w)
                    stack.remove(w)
                w = {"computer_id": pc, "start": e.timestamp, "end": None, "end_reason": None, "refs": [e.ref],
                     "device_identifier": None, "warnings": ["device_identity_unknown"]}
                stack.append(w)
                if len(stack) > 1:
                    for x in stack:
                        if "overlapping_connects" not in x["warnings"]:
                            x["warnings"].append("overlapping_connects")
            elif e.action == "Disconnect":
                if stack:
                    w = stack.pop()
                    w["end"], w["end_reason"] = e.timestamp, "disconnect"
                    w["refs"].append(e.ref)
                    if stack:
                        w["warnings"].append("ambiguous_pairing")
                    windows.append(w)
                else:
                    orphans.append({"computer_id": pc, "end": e.timestamp, "ref": e.ref,
                                    "warnings": ["disconnect_without_observed_connect", "device_identity_unknown"]})
        for w in stack:
            if query_end - w["start"] <= max_dur:
                w["end_reason"] = "end_not_observed_before_query_end"
                w["warnings"].append("end_not_observed_before_query_end")
            else:
                w["end_reason"] = "missing_disconnect"
                w["warnings"].append("missing_disconnect")
            windows.append(w)
    windows.sort(key=lambda w: (w["start"], w["computer_id"] or ""))
    return windows, orphans


def window_bounds(w: dict, query_end: datetime, params: dict | None = None) -> tuple[datetime, datetime]:
    p = params or TIMELINE_PARAMS
    if w["end"] is not None:
        return w["start"], w["end"]
    return w["start"], min(query_end, w["start"] + timedelta(hours=p["usb_window_max_hours"]))


def associate_copies(file_events: list, windows: list, query_end: datetime, params: dict | None = None) -> dict:
    """file event ref -> list of window indexes containing it (same computer, inclusive bounds)."""
    out = {}
    for e in file_events:
        hits = []
        for i, w in enumerate(windows):
            if w["computer_id"] != e.computer_id or e.computer_id is None:
                continue
            lo, hi = window_bounds(w, query_end, params)
            if lo <= e.timestamp <= hi:
                hits.append(i)
        out[e.ref] = hits
    return out
