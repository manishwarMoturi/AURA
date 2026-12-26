"""
Pinned MITRE ATT&CK Enterprise knowledge base (STIX 2.1, release v20.1).

Source  https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v20.1/enterprise-attack/enterprise-attack-20.1.json
        (tag v20.1 of github.com/mitre-attack/attack-stix-data; never the moving "latest" file)
SHA-256 539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5
Licence MITRE ATT&CK terms of use (data/frameworks/attack/LICENSE.txt): reproduce MITRE's
        copyright designation and licence in any copy. "(c) 2026 The MITRE Corporation. This work is
        reproduced and distributed with the permission of The MITRE Corporation."

The bundle is parsed locally; the SHA-256 is verified on every load, so a
changed file is refused rather than silently used. Revoked techniques
resolve to their replacement through `revoked-by` relationships; deprecated
techniques are kept but flagged and are never valid mapping targets.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from backend.services.timeline.configuration import FRAMEWORKS_DIR

ATTACK_VERSION = "20.1"
ATTACK_FILE = FRAMEWORKS_DIR / "attack" / "enterprise-attack-20.1.json"
ATTACK_SHA256 = "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5"
ATTACK_SOURCE_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v20.1/"
                     "enterprise-attack/enterprise-attack-20.1.json")
ATTACK_ATTRIBUTION = ("(c) 2026 The MITRE Corporation. This work is reproduced and distributed with the permission "
                      "of The MITRE Corporation. ATT&CK(R) is a registered trademark of The MITRE Corporation.")
CACHE_FILE = FRAMEWORKS_DIR / "attack" / "attack_v20.1_index.json"


class FrameworkSourceError(RuntimeError):
    pass


@dataclass(frozen=True)
class Technique:
    technique_id: str
    name: str
    stix_id: str
    url: str
    tactics: tuple
    is_subtechnique: bool
    revoked: bool
    deprecated: bool
    revoked_by: str | None          # replacement technique id, if revoked
    description: str                # first paragraph, official text

    @property
    def usable(self) -> bool:
        return not self.revoked and not self.deprecated


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _ext_id(o: dict) -> tuple[str | None, str | None]:
    for r in o.get("external_references", []):
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id"), r.get("url")
    return None, None


def build_index(path: Path = ATTACK_FILE) -> dict:
    digest = sha256_file(path)
    if digest != ATTACK_SHA256:
        raise FrameworkSourceError(f"ATT&CK bundle hash mismatch: {digest} != pinned {ATTACK_SHA256}")
    bundle = json.loads(path.read_text(encoding="utf-8"))
    objs = bundle["objects"]
    coll = [o for o in objs if o.get("type") == "x-mitre-collection"]
    version = coll[0].get("x_mitre_version") if coll else None
    if version != ATTACK_VERSION:
        raise FrameworkSourceError(f"bundle reports ATT&CK {version}, pinned {ATTACK_VERSION}")
    by_stix = {o["id"]: o for o in objs if o.get("type") == "attack-pattern"}
    revoked_by = {}
    for r in objs:
        if r.get("type") == "relationship" and r.get("relationship_type") == "revoked-by":
            if r["source_ref"] in by_stix and r["target_ref"] in by_stix:
                revoked_by[r["source_ref"]] = _ext_id(by_stix[r["target_ref"]])[0]
    techniques = {}
    for sid, o in by_stix.items():
        tid, url = _ext_id(o)
        if not tid:
            continue
        desc = (o.get("description") or "").split("\n\n")[0].strip()
        techniques[tid] = {
            "technique_id": tid, "name": o["name"], "stix_id": sid, "url": url or "",
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"],
            "is_subtechnique": bool(o.get("x_mitre_is_subtechnique")), "revoked": bool(o.get("revoked")),
            "deprecated": bool(o.get("x_mitre_deprecated")), "revoked_by": revoked_by.get(sid),
            "description": desc[:1200]}
    active = [t for t in techniques.values() if not t["revoked"] and not t["deprecated"]]
    return {
        "attack_version": version, "source_url": ATTACK_SOURCE_URL, "sha256": digest,
        "file_bytes": path.stat().st_size, "spec_version": coll[0].get("spec_version") if coll else None,
        "collection_modified": coll[0].get("modified") if coll else None, "attribution": ATTACK_ATTRIBUTION,
        "counts": {"attack_patterns_total": len(techniques), "active": len(active),
                   "active_techniques": sum(1 for t in active if not t["is_subtechnique"]),
                   "active_subtechniques": sum(1 for t in active if t["is_subtechnique"]),
                   "revoked": sum(1 for t in techniques.values() if t["revoked"]),
                   "deprecated": sum(1 for t in techniques.values() if t["deprecated"]),
                   "revoked_with_replacement": sum(1 for t in techniques.values() if t["revoked_by"])},
        "techniques": techniques,
        "techniques_sha256": _techniques_digest(techniques),
    }


def _techniques_digest(techniques: dict) -> str:
    return hashlib.sha256(json.dumps(techniques, sort_keys=True).encode("utf-8")).hexdigest()


class AttackKnowledgeBase:
    def __init__(self, index: dict):
        self.meta = {k: v for k, v in index.items() if k != "techniques"}
        self.version = index["attack_version"]
        self._t = {k: Technique(**{**v, "tactics": tuple(v["tactics"])}) for k, v in index["techniques"].items()}

    def get(self, tid: str) -> Technique | None:
        return self._t.get(tid)

    def resolve(self, tid: str) -> Technique | None:
        """Follow revoked-by to the current technique; deprecated stays deprecated."""
        seen = set()
        t = self._t.get(tid)
        while t is not None and t.revoked and t.revoked_by and t.technique_id not in seen:
            seen.add(t.technique_id)
            t = self._t.get(t.revoked_by)
        return t

    def require_usable(self, tid: str, expected_name: str) -> Technique:
        t = self._t.get(tid)
        if t is None:
            raise FrameworkSourceError(f"{tid} not in ATT&CK {self.version}")
        if not t.usable:
            raise FrameworkSourceError(f"{tid} is {'revoked' if t.revoked else 'deprecated'} in ATT&CK {self.version}")
        if t.name != expected_name:
            raise FrameworkSourceError(f"{tid} name '{t.name}' != mapping table '{expected_name}'")
        return t

    def __len__(self):
        return len(self._t)


@lru_cache(maxsize=1)
def load_attack_kb() -> AttackKnowledgeBase:
    """Uses a local JSON index (rebuilt when missing or when the pinned hash differs)."""
    if CACHE_FILE.exists():
        idx = json.loads(CACHE_FILE.read_text(encoding="utf-8"))
        if (idx.get("sha256") == ATTACK_SHA256 and idx.get("attack_version") == ATTACK_VERSION
                and idx.get("techniques_sha256") == _techniques_digest(idx.get("techniques", {}))):
            return AttackKnowledgeBase(idx)
    if not ATTACK_FILE.exists():
        raise FrameworkSourceError(f"pinned ATT&CK bundle missing: {ATTACK_FILE}")
    idx = build_index(ATTACK_FILE)
    CACHE_FILE.write_text(json.dumps(idx, indent=1), encoding="utf-8")
    return AttackKnowledgeBase(idx)
