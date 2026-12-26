"""Deterministic keyset pagination with tamper-evident cursors.

Order is always (sort column, id) so ties are broken by the primary key. A cursor is
base64url(json{sort, desc, v, id}) + HMAC-SHA256 (per-process key): a modified or foreign cursor is
rejected with 422, and a cursor issued for a different sort is rejected too. Cursors do not survive a
server restart (documented)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass

from backend.api.errors import ApiError

_KEY = secrets.token_bytes(32)
MAX_LIMIT = 200
DEFAULT_LIMIT = 50


@dataclass(frozen=True)
class Page:
    sort: str
    desc: bool
    limit: int
    after: tuple | None          # (value, id)


def parse_sort(sort: str | None, allowed: dict, default: str) -> tuple[str, bool]:
    s = sort or default
    desc = s.startswith("-")
    col = s[1:] if desc else s
    if col not in allowed:
        raise ApiError(422, "invalid_sort", f"sort must be one of: {', '.join(sorted(allowed))} (prefix - for desc)")
    return allowed[col], desc


def encode_cursor(sort: str, desc: bool, value, rid) -> str:
    body = json.dumps({"s": sort, "d": desc, "v": value, "id": str(rid)}, separators=(",", ":"), default=str).encode()
    mac = hmac.new(_KEY, body, hashlib.sha256).digest()[:16]
    return base64.urlsafe_b64encode(body + mac).decode().rstrip("=")


def decode_cursor(cursor: str, sort: str, desc: bool) -> tuple:
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        body, mac = raw[:-16], raw[-16:]
        if len(cursor) > 512 or not hmac.compare_digest(mac, hmac.new(_KEY, body, hashlib.sha256).digest()[:16]):
            raise ValueError
        d = json.loads(body)
    except Exception:  # noqa: BLE001
        raise ApiError(422, "invalid_cursor", "The cursor is invalid or expired.") from None
    if d.get("s") != sort or d.get("d") != desc:
        raise ApiError(422, "cursor_sort_mismatch", "The cursor was issued for a different sort order.")
    return d["v"], d["id"]


def make_page(sort: str, desc: bool, limit: int | None, cursor: str | None) -> Page:
    lim = DEFAULT_LIMIT if limit is None else limit
    if not 1 <= lim <= MAX_LIMIT:
        raise ApiError(422, "invalid_limit", f"limit must be between 1 and {MAX_LIMIT}")
    return Page(sort, desc, lim, decode_cursor(cursor, sort, desc) if cursor else None)


def paged(rows: list, page: Page) -> dict:
    """`rows` were fetched with limit+1."""
    more = len(rows) > page.limit
    rows = rows[:page.limit]
    nxt = encode_cursor(page.sort, page.desc, rows[-1].get(page.sort), rows[-1]["id"]) if more and rows else None
    return {"items": rows, "next_cursor": nxt, "limit": page.limit}
