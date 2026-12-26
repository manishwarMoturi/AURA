"""
AttackMapper (attack_mapping_table_v1.0, ATT&CK Enterprise v20.1).

Input: ONLY a timeline's items and sequence-pattern matches. The mapper has
no access to risk scores, agent signal strength, alerts or ground truth, so
no mapping can come from them. Each rule states the observed behaviour that
triggers it and the behaviour ATT&CK's definition needs that the CERT data
cannot show.

Rules
  M-USB-01    T1052.001 Exfiltration over USB
              P1 (copies inside an observed USB window)         -> candidate_mapping, limited
              P1 together with P2/P5 (after-hours, same items)  -> candidate_mapping, moderate
              device activity without P1 (isolated USB use)     -> no_mapping
              Unauthorised transfer is never asserted: authorisation, device ownership,
              file sensitivity and whether data left organisational control are unobserved.
  M-STAGE-01  T1074.001 Local Data Staging
              Requires evidence of files being collected in a local location before transfer.
              CERT file.csv records only copies to removable media (no paths, no local file
              creation), so this rule returns no_mapping whenever copies exist.
  M-CLOUD-01  T1567.002 Exfiltration to Cloud Storage
              P3 (cloud-category visit near a removable-media copy) -> context_only, weak
              cloud-category visits alone                           -> no_mapping
              No upload/transfer evidence exists in the web log; never candidate.
  M-EMAIL-01  T1048 Exfiltration Over Alternative Protocol
              P4 (external attachment email after device activity) -> context_only, weak
              external email with attachments alone                -> no_mapping
  M-ACCT-01   T1078 Valid Accounts
              after-hours logons or several computers               -> no_mapping
              (unusual hours / extra PCs alone do not establish account misuse; the data
              does not say which computers are assigned to whom)
Strength labels are qualitative. There is no "strong" label: the data cannot
establish any of these techniques on its own.
"""

from __future__ import annotations

from backend.services.frameworks.attack_knowledge_base import AttackKnowledgeBase, load_attack_kb
from backend.services.frameworks.contracts import EVIDENCE_STRENGTHS, MAPPING_STATUSES, AttackMapping
from backend.services.timeline.contracts import Timeline

MAPPING_TABLE_VERSION = "attack_mapping_table_v1.1"
RULE_VERSION = "1.1"
REF_CAP = 50
PHASE_ORDER = {"lookback": 0, "before": 1, "assessed_day": 2, "after": 3}

RULES = {
    "M-USB-01": {"technique_id": "T1052.001", "technique_name": "Exfiltration over USB",
                 "observed_if_candidate": "Files were recorded as copied to removable media while a USB connection "
                                          "was open on the same computer.",
                 "required_unobserved": ("authorisation status of the copy", "identity and ownership of the device",
                                         "file names, contents and sensitivity",
                                         "whether the data left organisational control"),
                 "limitations": ("CERT device records carry no device identifier.",
                                 "Copying files to removable media is common in ordinary work.")},
    "M-STAGE-01": {"technique_id": "T1074.001", "technique_name": "Local Data Staging",
                   "required_unobserved": ("files collected into a local directory or archive before transfer",
                                           "local file creation / file paths"),
                   "limitations": ("CERT file.csv records only copies to removable media, without paths; ordinary "
                                   "copying is not staging.",)},
    "M-CLOUD-01": {"technique_id": "T1567.002", "technique_name": "Exfiltration to Cloud Storage",
                   "observed_if_context": "A cloud-storage-category website was visited close in time to a "
                                          "removable-media copy.",
                   "required_unobserved": ("an upload or transfer to the service", "what was transferred",
                                           "the request method / bytes sent"),
                   "limitations": ("The web log records visits, not uploads.",
                                   "The cloud-storage category is a URL keyword rule (url_category_fx_v1.1) that is "
                                   "imperfect.")},
    "M-EMAIL-01": {"technique_id": "T1048", "technique_name": "Exfiltration Over Alternative Protocol",
                   "observed_if_context": "An email with attachments to an external recipient followed USB or "
                                          "removable-media activity within the rule window.",
                   "required_unobserved": ("a link between the copied files and the attachments",
                                           "attachment names and contents", "a non-standard transfer protocol"),
                   "limitations": ("External email with attachments is common in ordinary work.",
                                   "Email is the organisation's normal channel; the data shows no alternative "
                                   "protocol.")},
    "M-ACCT-01": {"technique_id": "T1078", "technique_name": "Valid Accounts",
                  "required_unobserved": ("use of another person's credentials", "which computers are assigned to "
                                          "the employee", "authentication anomalies"),
                  "limitations": ("After-hours logons and use of several computers are common and do not by "
                                  "themselves indicate account misuse.",)},
}


def _phase(patterns) -> tuple[str, bool]:
    """Phase shown for a mapping: 'assessed_day' if ANY supporting pattern falls on the assessed day;
    otherwise the latest pre-assessment phase; 'after' (post_assessment_context True) when every supporting
    pattern is post-assessment context, including matches that start earlier but complete later."""
    if not patterns:
        return "assessed_day", False
    pre = [p for p in patterns if not p.post_assessment_context]
    if not pre:
        # every supporting match needs post-assessment evidence (even if it STARTS on the assessed day)
        return "after", True
    phases = {p.phase for p in pre}
    if "assessed_day" in phases:
        ph = "assessed_day"
    else:
        pre = [x for x in phases if x != "after"]
        ph = max(pre, key=lambda x: PHASE_ORDER[x]) if pre else "after"
    return ph, all(p.post_assessment_context for p in patterns)


class AttackMapper:
    def __init__(self, kb: AttackKnowledgeBase | None = None):
        self.kb = kb or load_attack_kb()
        # every technique named in the table must exist, be usable and match its official name
        for r in RULES.values():
            self.kb.require_usable(r["technique_id"], r["technique_name"])

    def _mk(self, rule_id, status, strength, patterns, refs, observed, extra_limits=()) -> AttackMapping:
        assert status in MAPPING_STATUSES and strength in EVIDENCE_STRENGTHS
        assert (status == "no_mapping") == (strength == "none")
        r = RULES[rule_id]
        t = self.kb.require_usable(r["technique_id"], r["technique_name"])
        ph, post = _phase(patterns)
        uniq = []
        for x in refs:
            if x not in uniq:
                uniq.append(x)
        return AttackMapping(
            technique_id=t.technique_id, technique_name=t.name, tactics=t.tactics, attack_version=self.kb.version,
            rule_id=rule_id, rule_version=RULE_VERSION, mapping_table_version=MAPPING_TABLE_VERSION, status=status,
            evidence_strength=strength, supporting_patterns=tuple(sorted({p.pattern_id for p in patterns})),
            n_supporting_matches=len(patterns), event_refs=tuple(uniq[:REF_CAP]), observed_behavior=tuple(observed),
            required_unobserved=tuple(r["required_unobserved"]), limitations=tuple(r["limitations"]) + tuple(extra_limits),
            reference_url=t.url, phase=ph, post_assessment_context=post)

    def map(self, tl: Timeline) -> list[AttackMapping]:
        # v1.1: patterns completed only by post-assessment evidence never mix with pre-assessment ones.
        # If any pre-assessment match exists, only those support the mapping; otherwise the mapping is
        # built from the later matches and is marked as post-assessment context (phase 'after').
        allp = {pid: [p for p in tl.patterns if p.pattern_id == pid] for pid in ("P1", "P2", "P3", "P4", "P5")}
        pats = {pid: [p for p in allp[pid] if not p.post_assessment_context] or allp[pid] for pid in allp}
        if any(not p.post_assessment_context for p in allp["P1"]):
            pats["P2"] = [p for p in allp["P2"] if not p.post_assessment_context]
            pats["P5"] = [p for p in allp["P5"] if not p.post_assessment_context]
        items = tl.items
        out = []
        # M-USB-01 ----------------------------------------------------------
        dev_items = [i for i in items if i.kind in ("usb_window", "orphan_disconnect")]
        if pats["P1"]:
            # only UNAMBIGUOUS P1 windows can combine with after-hours context to reach 'moderate'
            clear = [p for p in pats["P1"] if "unambiguous_device_pairing" in p.matched_conditions]
            clear_items = {x for p in clear for x in p.item_ids}
            after = [p for p in pats["P2"] + pats["P5"] if set(p.item_ids) & clear_items]
            strength = "moderate" if after else "limited"
            obs = [RULES["M-USB-01"]["observed_if_candidate"], f"{len(pats['P1'])} USB window(s) with copies"]
            if after:
                obs.append("Some of these copies happened inside after-hours sessions.")
            if len(clear) < len(pats["P1"]):
                obs.append(f"{len(pats['P1']) - len(clear)} of these window(s) have ambiguous device pairing and "
                           "cannot raise the evidence strength.")
            out.append(self._mk("M-USB-01", "candidate_mapping", strength, pats["P1"] + after,
                                [r for p in pats["P1"] + after for r in p.refs], obs))
        elif dev_items:
            out.append(self._mk("M-USB-01", "no_mapping", "none", [], [r for i in dev_items for r in i.refs],
                                ["USB connections were recorded without any removable-media copy inside them."],
                                ("Isolated USB use is ordinary and does not produce a finding.",)))
        # M-STAGE-01 --------------------------------------------------------
        copies = [i for i in items if i.kind == "file_copy"]
        if copies:
            out.append(self._mk("M-STAGE-01", "no_mapping", "none", [], [r for i in copies for r in i.refs],
                                [f"{len(copies)} removable-media copy record(s); no local staging records exist."]))
        # M-CLOUD-01 --------------------------------------------------------
        cloud_blocks = [i for i in items if i.kind == "web_block" and i.summary.get("cloud_storage_visits", 0) > 0]
        if pats["P3"]:
            out.append(self._mk("M-CLOUD-01", "context_only", "weak", pats["P3"], [r for p in pats["P3"] for r in p.refs],
                                [RULES["M-CLOUD-01"]["observed_if_context"]]))
        elif cloud_blocks:
            out.append(self._mk("M-CLOUD-01", "no_mapping", "none", [], [r for i in cloud_blocks for r in i.refs[:3]],
                                ["Cloud-storage-category visits only; no nearby removable-media copy."],
                                ("Website visits alone do not establish an upload.",)))
        # M-EMAIL-01 --------------------------------------------------------
        ext_att = [i for i in items if i.kind == "email" and i.summary.get("n_external_recipients", 0) > 0
                   and (i.summary.get("attachments") or 0) > 0]
        if pats["P4"]:
            out.append(self._mk("M-EMAIL-01", "context_only", "weak", pats["P4"], [r for p in pats["P4"] for r in p.refs],
                                [RULES["M-EMAIL-01"]["observed_if_context"]]))
        elif ext_att:
            out.append(self._mk("M-EMAIL-01", "no_mapping", "none", [], [r for i in ext_att for r in i.refs],
                                ["External email with attachments only; no preceding device activity in the rule "
                                 "window."], ("Email with attachments alone does not establish exfiltration.",)))
        # M-ACCT-01 ---------------------------------------------------------
        sess = [i for i in items if i.kind == "logon_session" and i.phase != "lookback"]
        ah = [i for i in sess if i.summary.get("starts_after_hours")]
        pcs = {i.computer_id for i in sess if i.computer_id}
        if ah or len(pcs) > 1:
            obs = []
            if ah:
                obs.append(f"{len(ah)} session(s) started after hours.")
            if len(pcs) > 1:
                obs.append(f"Sessions on {len(pcs)} computers in the window.")
            out.append(self._mk("M-ACCT-01", "no_mapping", "none", [], [r for i in (ah or sess) for r in i.refs[:2]], obs))
        return out
