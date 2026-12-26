"""
Deterministic sequence rules (sequence_rules_v1.0, frozen before evaluation).

Each rule reports what was observed, what it would additionally need and
what the data cannot show. A match is a temporal relationship between
recorded events; it is never evidence of upload, exfiltration, file
sensitivity or intent.

  P1 removable_media_copy_in_usb_window
  P2 after_hours_session_with_device_activity
  P3 cloud_storage_visit_near_removable_copy
  P4 external_attachment_email_after_device_activity
  P5 repeated_after_hours_device_activity
Parameters: configuration.SEQUENCE_RULE_PARAMS (interpretable defaults; not tuned
on held-out labels or on the 16-employee demonstration subset).
"""

from __future__ import annotations

from datetime import timedelta

from backend.services.timeline.configuration import SEQUENCE_RULE_PARAMS, SEQUENCE_RULES_VERSION, TIMELINE_PARAMS
from backend.services.timeline.contracts import PatternMatch

DESCRIPTIONS = {
    "P1": "Files were copied to removable media while a USB device connection was open on the same computer.",
    "P2": "An after-hours logon session on a computer contained USB or removable-media activity.",
    "P3": "A website in the cloud-storage keyword category was visited within the rule window of a "
          "removable-media copy.",
    "P4": "An email with attachments to at least one external recipient was sent within the rule window after "
          "USB or removable-media activity.",
    "P5": "After-hours sessions with device activity occurred repeatedly in the investigation window.",
}
COMMON_LIMITS = ("Temporal association only; it does not establish causation, a transfer of data, file "
                 "sensitivity or intent.",
                 "Timestamps carry no timezone; working hours are 07:00-20:00 local as recorded.")
PHASE_ORDER = {"lookback": 0, "before": 1, "assessed_day": 2, "after": 3}


def _cap(refs, n=None):
    n = n or TIMELINE_PARAMS["max_refs_per_item"]
    out = []
    for r in refs:
        if r not in out:
            out.append(r)
    return tuple(out[:n])


AMBIGUOUS_WINDOW = ("overlapping_connects", "ambiguous_pairing", "missing_disconnect",
                    "end_not_observed_before_query_end")
AMBIGUOUS_COPY = ("ambiguous_usb_window", "copy_timestamp_equals_usb_window_boundary")
POST_COMPLETION = "requires_post_assessment_evidence"


def _match(pid, items, refs, params, matched, missing, relation, limits, start, end) -> PatternMatch:
    phases = [i.phase for i in items]
    first = min(phases, key=lambda p: PHASE_ORDER[p]) if phases else "assessed_day"
    post = [i for i in items if i.post_assessment_context]
    if post and len(post) < len(items):
        # begins at or before the assessed day but needs later evidence to complete: the whole match is
        # post-assessment context and can never support a detection-time conclusion
        matched = list(matched) + [POST_COMPLETION]
        limits = tuple(limits) + ("This match is completed only by evidence recorded after the assessed day.",)
    return PatternMatch(
        pattern_id=pid, pattern_version=SEQUENCE_RULES_VERSION, description=DESCRIPTIONS[pid], start=start, end=end,
        item_ids=tuple(i.item_id for i in items), refs=_cap(refs), parameters=params,
        matched_conditions=tuple(matched), missing_conditions=tuple(missing), relation=relation,
        limitations=tuple(limits) + COMMON_LIMITS, phase=first,
        post_assessment_context=any(i.post_assessment_context for i in items))


def match_patterns(items: list, http_cloud_events: list, params: dict | None = None) -> list[PatternMatch]:
    """items: TimelineItems of one timeline (already cut at the mode's cutoff).
    http_cloud_events: (timestamp, ref, computer_id, phase, post_flag) for cloud-category visits."""
    p = params or SEQUENCE_RULE_PARAMS
    by_id = {i.item_id: i for i in items}
    usb = [i for i in items if i.kind == "usb_window"]
    files = [i for i in items if i.kind == "file_copy"]
    sessions = [i for i in items if i.kind == "logon_session"]
    emails = [i for i in items if i.kind == "email"]
    out: list[PatternMatch] = []

    # P1 ---------------------------------------------------------------
    for w in usb:
        copies = [by_id[x] for x in w.summary.get("file_copy_item_ids", ()) if x in by_id]
        if len(copies) >= p["P1_min_copies"]:
            end = w.end or max(c.start for c in copies)
            ambiguous = (any(x in w.warnings for x in AMBIGUOUS_WINDOW)
                         or all(any(x in c.warnings for x in AMBIGUOUS_COPY) for c in copies))
            out.append(_match(
                "P1", [w] + copies, list(w.refs) + [r for c in copies for r in c.refs],
                {"min_copies": p["P1_min_copies"]},
                [f"usb_connect_observed", f"removable_media_copies_observed={len(copies)}", "same_computer",
                 "copy_time_within_connect_window"] + ([] if ambiguous else ["unambiguous_device_pairing"]),
                ["device_identifier", "file_name_and_content", "file_sensitivity", "authorization_status"]
                + (["unambiguous_device_pairing"] if ambiguous else []),
                "inferred_temporal_association",
                ("The source does not identify which device received each copy.",) +
                (("The connect window has no observed disconnect.",) if w.end is None else ()) +
                (("The USB window pairing is ambiguous (overlapping connects, unpaired end or a copy on a window "
                  "boundary); it cannot strengthen any mapping.",) if ambiguous else ()),
                w.start, end))

    # P2 ---------------------------------------------------------------
    p2_sessions = []
    for s in sessions:
        ah_dev = [by_id[x] for x in s.summary.get("after_hours_device_item_ids", ()) if x in by_id]
        if ah_dev:
            p2_sessions.append(s)
            out.append(_match(
                "P2", [s] + ah_dev, list(s.refs) + [r for d in ah_dev for r in d.refs],
                {"requires_device_activity": p["P2_requires_device_activity"], "after_hours": "hour<07 or hour>=20"},
                ["logon_session_observed", f"after_hours_device_or_copy_items={len(ah_dev)}", "same_computer"],
                ["business_justification", "authorization_status", "file_sensitivity"],
                "temporal_containment",
                ("Working late can be ordinary; the rule only records that device activity happened inside it.",) +
                (("The session end was not observed.",) if s.end is None else ()),
                min([s.start] + [d.start for d in ah_dev]), s.end or max(d.start for d in ah_dev)))

    # P3 ---------------------------------------------------------------
    win = timedelta(minutes=p["P3_window_minutes"])
    clusters = []
    for f in files:
        near = [h for h in http_cloud_events if abs(h[0] - f.start) <= win]
        if near:
            clusters.append((f, near))
    merged: list = []
    for f, near in sorted(clusters, key=lambda x: x[0].start):
        lo = min([f.start] + [h[0] for h in near])
        hi = max([f.start] + [h[0] for h in near])
        if merged and lo <= merged[-1]["hi"]:
            m = merged[-1]
            m["files"].append(f)
            m["http"].extend(h for h in near if h not in m["http"])
            m["hi"] = max(m["hi"], hi)
        else:
            merged.append({"files": [f], "http": list(near), "lo": lo, "hi": hi})
    for m in merged:
        same_pc = any(h[2] == f.computer_id for f in m["files"] for h in m["http"])
        out.append(_match(
            "P3", m["files"], [r for f in m["files"] for r in f.refs] + [h[1] for h in m["http"]],
            {"window_minutes": p["P3_window_minutes"]},
            [f"removable_media_copies={len(m['files'])}", f"cloud_storage_category_visits={len(m['http'])}",
             "same_computer" if same_pc else "different_or_unknown_computer"],
            ["upload_or_transfer_evidence", "url_path_and_request_method", "transferred_content"],
            "inferred_temporal_association",
            ("The web log records visits, not uploads; the cloud-storage category is a keyword rule on the URL "
             "(url_category_fx_v1.1) that is imperfect (http_cloud_storage matched 85.4% of reference values).",),
            m["lo"], m["hi"]))

    # P4 ---------------------------------------------------------------
    win4 = timedelta(minutes=p["P4_window_minutes"])
    dev_items = [i for i in items if i.kind in ("usb_window", "file_copy") and i.start is not None]
    for e in emails:
        s = e.summary
        if s.get("n_external_recipients", 0) < 1 or (s.get("attachments") or 0) < p["P4_min_attachments"]:
            continue
        # strictly earlier: an item with the SAME timestamp has no recorded order relative to the email
        prior = [d for d in dev_items if e.start - win4 <= d.start < e.start]
        if prior:
            out.append(_match(
                "P4", prior + [e], [r for d in prior for r in d.refs] + list(e.refs),
                {"window_minutes": p["P4_window_minutes"], "min_attachments": p["P4_min_attachments"]},
                [f"external_recipients={s['n_external_recipients']}", f"attachments={s['attachments']}",
                 f"prior_device_or_copy_items={len(prior)}"],
                ["link_between_copied_files_and_attachments", "attachment_names_and_content",
                 "recipient_relationship"],
                "inferred_temporal_association",
                ("Attachment names and contents are not available; external recipients can be legitimate.",),
                min(d.start for d in prior), e.start))

    # P5 ---------------------------------------------------------------
    # prefer a repetition established without post-assessment sessions; later sessions never extend it
    pre_sessions = [x for x in p2_sessions if not x.post_assessment_context]
    if len(pre_sessions) >= p["P5_min_sessions"]:
        p2_sessions = pre_sessions
    if len(p2_sessions) >= p["P5_min_sessions"]:
        out.append(_match(
            "P5", p2_sessions, [r for s in p2_sessions for r in s.refs],
            {"min_sessions": p["P5_min_sessions"]},
            [f"after_hours_sessions_with_device_activity={len(p2_sessions)}"],
            ["business_justification", "authorization_status"],
            "temporal_containment",
            ("Repetition within a short window is descriptive only.",),
            min(s.start for s in p2_sessions), max((s.end or s.start) for s in p2_sessions)))
    out.sort(key=lambda m: (m.start, m.pattern_id))
    return out
