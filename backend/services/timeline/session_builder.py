"""
Logon session reconstruction (per employee, per computer).

Documented source behaviour (datasets/r4.2/readme.txt) that the rules follow:
  * "Screen unlocks are recorded as logons. Screen locks are not recorded."
    -> a Logon while a session is already open on the same computer is counted
       as an additional logon (unlock / re-logon) inside that session, not a new one.
  * "Logoff requires preceding logon", but "a small number of daily logons are
    intentionally not recorded" -> a Logoff with no open session becomes an
    orphan_logoff item (start unobserved; never fabricated).
  * No logoff within `session_max_hours` -> the session stays open-ended
    (end=None, warning missing_logoff); a new Logon after that limit opens a new session.
Sessions on different computers that overlap in time are both flagged.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from backend.services.timeline.configuration import TIMELINE_PARAMS


def build_sessions(logon_events: list, query_end: datetime, params: dict | None = None) -> tuple[list, list]:
    p = params or TIMELINE_PARAMS
    max_dur = timedelta(hours=p["session_max_hours"])
    by_pc: dict = {}
    for e in logon_events:
        by_pc.setdefault(e.computer_id, []).append(e)
    sessions, orphans = [], []
    for pc, evs in by_pc.items():
        open_s = None
        for e in evs:
            if e.action == "Logon":
                if open_s is not None and e.timestamp - open_s["start"] > max_dur:
                    open_s["end"], open_s["end_reason"] = None, "missing_logoff"
                    open_s["warnings"].append("missing_logoff")
                    sessions.append(open_s)
                    open_s = None
                if open_s is None:
                    open_s = {"computer_id": pc, "start": e.timestamp, "end": None, "end_reason": None,
                              "refs": [e.ref], "extra_logons": 0, "warnings": []}
                else:
                    open_s["extra_logons"] += 1
                    open_s["refs"].append(e.ref)
            elif e.action == "Logoff":
                if open_s is not None:
                    open_s["end"], open_s["end_reason"] = e.timestamp, "logoff"
                    open_s["refs"].append(e.ref)
                    sessions.append(open_s)
                    open_s = None
                else:
                    orphans.append({"computer_id": pc, "end": e.timestamp, "ref": e.ref,
                                    "warnings": ["logoff_without_observed_logon"]})
        if open_s is not None:
            if query_end - open_s["start"] <= max_dur:
                open_s["end_reason"] = "end_not_observed_before_query_end"
                open_s["warnings"].append("end_not_observed_before_query_end")
            else:
                open_s["end_reason"] = "missing_logoff"
                open_s["warnings"].append("missing_logoff")
            sessions.append(open_s)
    # overlapping sessions on different computers
    sessions.sort(key=lambda s: (s["start"], s["computer_id"] or ""))
    for i, a in enumerate(sessions):
        a_end = a["end"] or (a["start"] + max_dur)
        for b in sessions[i + 1:]:
            if b["start"] >= a_end:
                break
            if b["computer_id"] != a["computer_id"]:
                for s in (a, b):
                    if "overlapping_sessions_multiple_computers" not in s["warnings"]:
                        s["warnings"].append("overlapping_sessions_multiple_computers")
    return sessions, orphans


def session_bounds(s: dict, query_end: datetime, params: dict | None = None) -> tuple[datetime, datetime]:
    """Interval used for containment checks; open sessions extend to the max duration or query end."""
    p = params or TIMELINE_PARAMS
    if s["end"] is not None:
        return s["start"], s["end"]
    return s["start"], min(query_end, s["start"] + timedelta(hours=p["session_max_hours"]))
