"""
Curated, versioned NIST knowledge base (nist_kb_v1.0).

Only identifiers are curated here; every title / outcome statement is copied
verbatim from the official sources at build time and the build fails if an
identifier is missing, withdrawn or (for SP 800-61r3) not cited:

  SP 800-53 Rev. 5   OSCAL catalog, usnistgov/oscal-content tag v1.6.0
                     (catalog metadata version 5.2.0) - control titles + status
  CSF 2.0            OSCAL catalog, usnistgov/oscal-content tag v1.6.0 - outcome statements
  SP 800-61 Rev. 3   NIST publication PDF (April 2025, doi 10.6028/NIST.SP.800-61r3):
                     a CSF 2.0 Community Profile; entries cite CSF 2.0 outcomes that
                     appear in its profile tables (text extracted locally and checked)

Unofficial descriptions are never used as framework definitions; the
`purpose` field below is AURA's own note on why an entry is in the KB and is
labelled as such.
"""

from __future__ import annotations

import hashlib
import json
import re
import zlib
from functools import lru_cache
from pathlib import Path

from backend.services.timeline.configuration import FRAMEWORKS_DIR

KB_VERSION = "nist_kb_v1.0"
NIST_DIR = FRAMEWORKS_DIR / "nist"
KB_FILE = NIST_DIR / "aura_nist_kb_v1.0.json"
SOURCES = {
    "sp800_53r5": {"file": "NIST_SP-800-53_rev5_catalog-min.json",
                   "sha256": "1cbaf5f25aa1c70610324e278323f1d3be380b9183a0e1f44074976d5da55291",
                   "download_url": "https://raw.githubusercontent.com/usnistgov/oscal-content/v1.6.0/nist.gov/SP800-53/"
                                   "rev5/json/NIST_SP-800-53_rev5_catalog-min.json",
                   "publication_url": "https://doi.org/10.6028/NIST.SP.800-53r5"},
    "csf2": {"file": "NIST_CSF_v2.0_catalog.json",
             "sha256": "0ac12904a4bcd877ec91be8e7ddc27278c88b0088c7db77d60ee24918e2563e2",
             "download_url": "https://raw.githubusercontent.com/usnistgov/oscal-content/v1.6.0/nist.gov/CSF/v2.0/json/"
                             "NIST_CSF_v2.0_catalog.json",
             "publication_url": "https://doi.org/10.6028/NIST.CSWP.29"},
    "sp800_61r3": {"file": "NIST.SP.800-61r3.pdf",
                   "sha256": "e5593d6bb85daecec7e8d9549400c7b3473bcc3f06e469c82218073afa7fba2d",
                   "download_url": "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf",
                   "publication_url": "https://doi.org/10.6028/NIST.SP.800-61r3"},
}
FRAMEWORK_NAMES = {"sp800_53r5": "NIST SP 800-53 Rev. 5", "csf2": "NIST CSF 2.0",
                   "sp800_61r3": "NIST SP 800-61 Rev. 3"}

# (source, identifier, AURA purpose note - not an official definition)
CURATED = [
    ("sp800_53r5", "MP-7", "removable media use policy"),
    ("sp800_53r5", "AC-20(2)", "portable storage devices on organizational systems"),
    ("sp800_53r5", "CM-8", "inventory that could identify permitted devices"),
    ("sp800_53r5", "AU-2", "which events are logged"),
    ("sp800_53r5", "AU-3", "content of audit records (e.g. device identifiers)"),
    ("sp800_53r5", "AU-8", "time stamps / time zone in records"),
    ("sp800_53r5", "AU-12", "audit record generation"),
    ("sp800_53r5", "AU-6", "audit record review"),
    ("sp800_53r5", "AU-6(3)", "correlation across log repositories"),
    ("sp800_53r5", "AU-9", "protection of audit information"),
    ("sp800_53r5", "AU-11", "audit record retention"),
    ("sp800_53r5", "SC-7(10)", "exfiltration prevention coverage review"),
    ("sp800_53r5", "SI-4", "system monitoring"),
    ("sp800_53r5", "SI-4(4)", "outbound communications monitoring coverage"),
    ("sp800_53r5", "IR-4", "incident handling"),
    ("sp800_53r5", "IR-4(6)", "insider-threat aspects of incident handling"),
    ("sp800_53r5", "IR-4(13)", "behaviour analysis in incident handling"),
    ("sp800_53r5", "PM-12", "insider threat program governance"),
    ("sp800_53r5", "CA-7", "continuous monitoring, including monitoring effectiveness"),
    ("csf2", "PR.PS-04", "log generation for monitoring"),
    ("csf2", "DE.CM-03", "monitoring of personnel activity and technology usage"),
    ("csf2", "DE.CM-09", "monitoring of computing hardware and data"),
    ("csf2", "DE.AE-02", "analysis of potentially adverse events"),
    ("csf2", "DE.AE-03", "correlation of information from multiple sources"),
    ("csf2", "RS.MA-02", "triage and validation"),
    ("csf2", "RS.AN-03", "establishing what took place"),
    ("csf2", "RS.AN-06", "recording investigation actions"),
    ("csf2", "RS.AN-07", "collecting incident data with integrity and provenance"),
    ("csf2", "ID.IM-01", "improvements from evaluations"),
    ("sp800_61r3", "RS.MA-02", "incident response profile: triage and validation"),
    ("sp800_61r3", "RS.AN-07", "incident response profile: evidence integrity and provenance"),
    ("sp800_61r3", "RS.AN-06", "incident response profile: recording investigation actions"),
    ("sp800_61r3", "DE.AE-02", "incident response profile: analysing adverse events"),
    ("sp800_61r3", "PR.PS-04", "incident response profile: log records for monitoring"),
]


class NistSourceError(RuntimeError):
    pass


def _sha(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def _verified(src: str) -> Path:
    p = NIST_DIR / SOURCES[src]["file"]
    if not p.exists():
        raise NistSourceError(f"official source missing: {p}")
    if _sha(p) != SOURCES[src]["sha256"]:
        raise NistSourceError(f"{p.name} hash differs from the pinned file")
    return p


def _sp80053_index() -> tuple[dict, str]:
    cat = json.loads(_verified("sp800_53r5").read_text(encoding="utf-8"))["catalog"]
    idx = {}

    def walk(ctrls):
        for x in ctrls:
            lab = next((p["value"] for p in x.get("props", []) if p["name"] == "label" and p.get("class") != "zero-padded"),
                       x["id"])
            status = next((p["value"] for p in x.get("props", []) if p["name"] == "status"), "")
            idx[lab] = {"title": x["title"], "status": status}
            walk(x.get("controls", []))
    for g in cat["groups"]:
        walk(g.get("controls", []))
    return idx, cat["metadata"].get("version", "")


def _csf_index() -> tuple[dict, str]:
    cat = json.loads(_verified("csf2").read_text(encoding="utf-8"))["catalog"]
    idx = {}

    def walk(ctrls):
        for x in ctrls:
            lab = next((p["value"] for p in x.get("props", []) if p["name"] == "label"), x["id"])
            stmt = " ".join(pp.get("prose", "") for pp in x.get("parts", []) if pp.get("name") == "statement").strip()
            idx[lab] = {"title": stmt or x.get("title", ""), "status": next(
                (p["value"] for p in x.get("props", []) if p["name"] == "status"), "")}
            walk(x.get("controls", []))

    def walk_groups(gs):
        for g in gs:
            walk(g.get("controls", []))
            walk_groups(g.get("groups", []))
    walk_groups(cat.get("groups", []))
    return idx, "2.0"


def _sp80061_ids() -> set:
    raw = _verified("sp800_61r3").read_bytes()
    text = []
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.S):
        try:
            s = zlib.decompress(m.group(1))
        except zlib.error:
            continue
        text.append(b"".join(re.findall(rb"\((.*?)(?<!\\)\)", s)).decode("latin-1"))
    return set(re.findall(r"\b(?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}\b", " ".join(text)))


def build_kb() -> dict:
    s53, v53 = _sp80053_index()
    csf, vcsf = _csf_index()
    cited61 = _sp80061_ids()
    entries = []
    for src, cid, purpose in CURATED:
        if src == "sp800_53r5":
            hit = s53.get(cid)
            if hit is None or hit["status"] == "withdrawn":
                raise NistSourceError(f"SP 800-53 {cid} missing or withdrawn")
            title, version = hit["title"], f"Rev. 5 (OSCAL catalog {v53})"
        elif src == "csf2":
            hit = csf.get(cid)
            if hit is None or hit["status"] == "withdrawn":
                raise NistSourceError(f"CSF {cid} missing or withdrawn")
            title, version = hit["title"], vcsf
        else:
            if cid not in cited61 or cid not in csf:
                raise NistSourceError(f"SP 800-61r3 does not cite {cid}")
            title, version = csf[cid]["title"], "Rev. 3 (April 2025)"
        entries.append({"entry_id": f"{src}:{cid}", "source": src, "framework": FRAMEWORK_NAMES[src],
                        "framework_version": version, "identifier": cid, "official_text": title,
                        "official_text_kind": "control title" if src == "sp800_53r5" else "outcome statement",
                        "source_url": SOURCES[src]["publication_url"], "aura_purpose_note": purpose})
    return {"kb_version": KB_VERSION,
            "sources": {k: {**v, "framework": FRAMEWORK_NAMES[k]} for k, v in SOURCES.items()},
            "sp800_53_catalog_version": v53, "sp800_61r3_cited_outcomes": len(cited61),
            "entries": entries}


class NistKnowledgeBase:
    def __init__(self, kb: dict):
        self.version = kb["kb_version"]
        self.meta = {k: v for k, v in kb.items() if k != "entries"}
        self.entries = {e["entry_id"]: e for e in kb["entries"]}

    def get(self, entry_id: str) -> dict:
        if entry_id not in self.entries:
            raise NistSourceError(f"{entry_id} is not in {self.version}")
        return self.entries[entry_id]


@lru_cache(maxsize=1)
def load_nist_kb(rebuild: bool = False) -> NistKnowledgeBase:
    """Rebuilt from the verified official files whenever they are present, so the
    KB cannot drift from them; the saved JSON is only a fallback copy."""
    if all((NIST_DIR / s["file"]).exists() for s in SOURCES.values()):
        kb = build_kb()
        KB_FILE.write_text(json.dumps(kb, indent=1, ensure_ascii=False), encoding="utf-8")
        return NistKnowledgeBase(kb)
    if KB_FILE.exists():
        return NistKnowledgeBase(json.loads(KB_FILE.read_text(encoding="utf-8")))
    raise NistSourceError("no NIST sources or saved KB available")
