"""
Local response cache for validated narratives.

Identity = sha256 over (provider, model, schema version, prompt version,
sanitizer version, policy scope, canonical payload hash). A cached entry is
re-validated (schema + grounding against the *current* payload) before use
and expires after `ttl_days`. Entries hold only the validated structured
output (evidence handles, numbers from the sanitized payload, narrative
text) — never a prompt, a key or raw evidence. The directory lives under
the git-ignored data/processed tree; files are written owner-only where
the OS supports it.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from backend.services.llm.contracts import canonical_json, sha256_hex

CACHE_FORMAT = "llm_cache_v1"


def cache_identity(provider: str, model: str | None, schema_version: str, prompt_version: str,
                   sanitizer_version: str, policy_scope: str, payload_sha256: str) -> str:
    return sha256_hex(canonical_json({
        "format": CACHE_FORMAT, "provider": provider, "model": model, "schema_version": schema_version,
        "prompt_version": prompt_version, "sanitizer_version": sanitizer_version, "policy_scope": policy_scope,
        "payload_sha256": payload_sha256}))


class LLMCache:
    def __init__(self, directory: Path, ttl_days: int = 30, clock=time.time):
        self.dir = Path(directory)
        self.ttl = ttl_days * 86400
        self.clock = clock
        self._lock = threading.Lock()

    def _path(self, key: str) -> Path:
        return self.dir / key[:2] / f"{key}.json"

    def get(self, key: str) -> dict | None:
        p = self._path(key)
        if not p.exists():
            return None
        try:
            entry = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if entry.get("format") != CACHE_FORMAT or self.clock() - entry.get("created", 0) > self.ttl:
            self.delete(key)
            return None
        return entry

    def put(self, key: str, output: dict, meta: dict) -> None:
        with self._lock:
            p = self._path(key)
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_suffix(".tmp")
            tmp.write_text(json.dumps({"format": CACHE_FORMAT, "created": self.clock(), "output": output,
                                       "meta": meta}), encoding="utf-8")
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, p)

    def delete(self, key: str) -> None:
        try:
            self._path(key).unlink()
        except OSError:
            pass

    def purge_expired(self) -> int:
        n = 0
        if not self.dir.exists():
            return 0
        for p in self.dir.glob("*/*.json"):
            try:
                if self.clock() - json.loads(p.read_text(encoding="utf-8")).get("created", 0) > self.ttl:
                    p.unlink()
                    n += 1
            except (OSError, ValueError):
                p.unlink(missing_ok=True)
                n += 1
        return n
