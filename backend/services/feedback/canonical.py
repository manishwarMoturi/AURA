"""
Independent Python implementation of PostgreSQL's jsonb text canonicalisation, so the offline pipeline can
compute a candidate configuration's SHA-256 itself and migration 009 can require it to equal the hash the
database computes (risk_config_candidates.python_config_sha256 = config_sha256).

jsonb output rules reproduced here:
  * object keys de-duplicated (last wins) and ordered by key length, then bytewise (UTF-8)
  * separators ", " and ": "; arrays keep order
  * strings JSON-escaped with non-ASCII characters emitted as UTF-8 (not \\uXXXX)
  * numbers in plain decimal notation as numeric prints them (no exponent); Python floats use repr digits
  * half_life_days is canonicalised to a double precision value first (aura_config_canonical)
"""

from __future__ import annotations

import hashlib
import json
from decimal import Decimal


def _num(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    d = Decimal(repr(float(v)))
    txt = format(d, "f")
    return txt


def _str(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)


def jsonb_text(v) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return _num(v)
    if isinstance(v, str):
        return _str(v)
    if isinstance(v, (list, tuple)):
        return "[" + ", ".join(jsonb_text(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: (len(k.encode("utf-8")), k.encode("utf-8")))
        return "{" + ", ".join(f"{_str(k)}: {jsonb_text(v[k])}" for k in keys) + "}"
    raise TypeError(f"unsupported type {type(v).__name__}")


def canonical_config(config: dict) -> dict:
    """Mirror of aura_config_canonical(): half_life_days as a double precision number."""
    out = dict(config)
    if "half_life_days" in out and out["half_life_days"] is not None:
        f = float(out["half_life_days"])
        out["half_life_days"] = int(f) if f.is_integer() else f
    return out


def config_sha256(config: dict) -> str:
    return hashlib.sha256(jsonb_text(canonical_config(config)).encode("utf-8")).hexdigest()


def candidate_config_from_row(row: dict) -> dict:
    """The 12 behaviour-defining columns of a risk_scoring_config row (aura_config_row_content)."""
    keys = ("aggregation_method", "source_weights", "required_sources", "optional_sources", "normalization",
            "ueba_metric_weights", "corroboration", "coverage", "band_thresholds", "band_basis", "temporal",
            "half_life_days")
    return {k: row[k] for k in keys}
