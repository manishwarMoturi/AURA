"""Minimal data-access primitives used by the API gateway.

Two implementations share one interface:

* `PostgrestBackend`: a NEW PostgREST client per request. For user requests it carries the caller's own
  access token (role `authenticated`), so Supabase RLS applies; for explicitly privileged operations it
  carries the server secret plus an `x-aura-actor` header naming the human actor. Clients are never
  shared between requests and their headers are never mutated after creation.
  Only the TCP/TLS connection pool is shared (`shared_http_pool`): it carries NO default headers, keeps NO
  cookies (reject-all policy), and postgrest attaches each client's own headers to every request it sends,
  so a pooled connection never carries one caller's credentials into another caller's request. Reuse cuts
  a Supabase round trip from ~1.1 s (new TLS session) to ~0.2 s on the development network.
* `MemoryBackend`: an in-memory store for synthetic tests. In `user` mode it SIMULATES the 003-006 RLS
  policies (it is not evidence that the live policies behave the same; live identity tests do that).
"""

from __future__ import annotations

import copy
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

OPS = ("eq", "neq", "in", "gte", "gt", "lte", "lt", "is_null", "not_null", "contains_key")


class BackendError(Exception):
    """A database failure. `sqlstate` drives HTTP mapping; the message is never returned to the client."""

    def __init__(self, sqlstate: str | None, message: str = ""):
        super().__init__(message)
        self.sqlstate = sqlstate


@dataclass
class Query:
    table: str
    columns: tuple
    filters: list = field(default_factory=list)       # (column, op, value)
    order: list = field(default_factory=list)         # (column, descending)
    limit: int | None = None
    keyset: tuple | None = None                       # (sort_col, descending, last_sort_value, last_id)


def _fmt(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def _q(v) -> str:
    s = _fmt(v)
    if any(c in s for c in ',.:()"\\ +'):
        s = '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return s


class _RejectAllCookies:
    """http.cookiejar policy that stores nothing: the shared pool must never carry per-user state."""

    netscape = True
    rfc2965 = False
    hide_cookie2 = False

    def set_ok(self, cookie, request):
        return False

    def return_ok(self, cookie, request):
        return False

    def domain_return_ok(self, domain, request):
        return False

    def path_return_ok(self, path, request):
        return False


_POOLS: dict = {}
_POOL_LOCK = __import__("threading").Lock()


def shared_http_pool(timeout: float):
    """One process-wide httpx connection pool per timeout (thread-safe; httpx.Client is thread-safe)."""
    import http.cookiejar

    import httpx
    with _POOL_LOCK:
        pool = _POOLS.get(timeout)
        if pool is None:
            # HTTP/1.1 on purpose: with HTTP/2, concurrent streams on a fresh shared connection were
            # intermittently dropped by the server ("Server disconnected"); separate pooled HTTP/1.1
            # connections behave like the former per-request clients.
            pool = httpx.Client(http2=False, timeout=timeout, follow_redirects=False, trust_env=False,
                                cookies=http.cookiejar.CookieJar(policy=_RejectAllCookies()),
                                limits=httpx.Limits(max_connections=20, max_keepalive_connections=10,
                                                    keepalive_expiry=60))
            _POOLS[timeout] = pool
        return pool


def close_shared_pools():
    with _POOL_LOCK:
        for pool in _POOLS.values():
            pool.close()
        _POOLS.clear()


class PostgrestBackend:
    def __init__(self, base_url: str, api_key: str, bearer: str, actor_header: str | None = None,
                 timeout: float = 8.0):
        from postgrest import SyncPostgrestClient
        headers = {"apikey": api_key, "Authorization": f"Bearer {bearer}", "Accept": "application/json",
                   "Content-Type": "application/json"}
        if actor_header:
            headers["x-aura-actor"] = actor_header[:120]
        self._client = SyncPostgrestClient(f"{base_url}/rest/v1", headers=headers, timeout=timeout,
                                           retry_enabled=False, http_client=shared_http_pool(timeout))
        self._client._owns_session = False       # closing this client must not close the shared pool
        self.round_trips = 0

    def close(self):
        """Nothing to release per request: the client object is discarded; the pool stays open."""

    def _apply(self, b, q: Query):
        for col, op, val in q.filters:
            if op == "in":
                b = b.in_(col, list(val))
            elif op == "is_null":
                b = b.is_(col, "null")
            elif op == "not_null":
                b = b.not_.is_(col, "null")
            else:
                b = getattr(b, op)(col, _fmt(val))
        if q.keyset:
            col, desc, last_v, last_id = q.keyset
            op = "lt" if desc else "gt"
            b = b.or_(f"{col}.{op}.{_q(last_v)},and({col}.eq.{_q(last_v)},id.{op}.{_q(last_id)})")
        return b

    def _run(self, fn, idempotent: bool = False):
        """Run one PostgREST call. Reads (`idempotent=True`) are retried ONCE on a connection-level failure
        (stale pooled connection, server disconnect); writes are never retried, because a dropped connection
        may already have applied them. Timeouts are not retried (the request deadline bounds the work)."""
        import httpx
        from postgrest.exceptions import APIError
        attempts = 2 if idempotent else 1
        for attempt in range(attempts):
            self.round_trips += 1
            try:
                return fn()
            except APIError as e:
                raise BackendError(getattr(e, "code", None), "database error") from None
            except (httpx.RemoteProtocolError, httpx.ConnectError, httpx.ReadError, httpx.WriteError) as e:
                if attempt + 1 < attempts:
                    self.retries = getattr(self, "retries", 0) + 1
                    continue
                raise BackendError("network", type(e).__name__) from None
            except Exception as e:  # noqa: BLE001 - other network failures (timeouts etc.)
                raise BackendError("network", type(e).__name__) from None

    def select(self, q: Query) -> list[dict]:
        def go():
            b = self._apply(self._client.from_(q.table).select(",".join(q.columns)), q)
            for col, desc in q.order:
                b = b.order(col, desc=desc)
            if q.limit is not None:
                b = b.limit(q.limit)
            return b.execute().data or []
        return self._run(go, idempotent=True)

    def count(self, table: str, filters: list) -> int:
        def go():
            b = self._apply(self._client.from_(table).select("id", count="exact"), Query(table, ("id",), filters))
            return b.limit(1).execute().count or 0
        return self._run(go, idempotent=True)

    def insert(self, table: str, row: dict) -> dict | None:
        def go():
            res = self._client.from_(table).insert(row, returning="representation").execute()
            return (res.data or [None])[0]
        return self._run(go)

    def update_where(self, table: str, values: dict, filters: list) -> list[dict]:
        """Single UPDATE ... WHERE <filters> RETURNING *: the filters are evaluated atomically by PostgreSQL."""
        def go():
            b = self._apply(self._client.from_(table).update(values, returning="representation"),
                            Query(table, ("*",), filters))
            return b.execute().data or []
        return self._run(go)

    def upsert_ignore(self, table: str, rows: list, on_conflict: str) -> int:
        def go():
            res = self._client.from_(table).upsert(rows, on_conflict=on_conflict, ignore_duplicates=True,
                                                   returning="representation").execute()
            return len(res.data or [])
        return self._run(go)

    def rpc(self, fn: str, params: dict, read_only: bool = False):
        """POST /rpc/<fn> with the caller's own token. Writes are never retried (the call may already have
        committed); `read_only` functions are retried once on a connection-level failure, like reads."""
        def go():
            return self._client.rpc(fn, params).execute().data
        return self._run(go, idempotent=read_only)

    def delete_where(self, table: str, filters: list) -> int:
        def go():
            b = self._apply(self._client.from_(table).delete(returning="representation"),
                            Query(table, ("*",), filters))
            return len(b.execute().data or [])
        return self._run(go)


# ---------------------------------------------------------------------------
# in-memory backend (synthetic tests only)
# ---------------------------------------------------------------------------
def _match(row, col, op, val):
    v = row.get(col)
    if op == "eq":
        return v is not None and str(v) == str(val) if not isinstance(val, bool) else v is val
    if op == "neq":
        return str(v) != str(val)
    if op == "in":
        return v is not None and str(v) in {str(x) for x in val}
    if op == "is_null":
        return v is None
    if op == "not_null":
        return v is not None
    if v is None:
        return False
    return {"gte": v >= val, "gt": v > val, "lte": v <= val, "lt": v < val}[op] if type(v) is type(val) else \
        {"gte": str(v) >= str(val), "gt": str(v) > str(val), "lte": str(v) <= str(val), "lt": str(v) < str(val)}[op]


WORKFLOW_STATUS_UPDATABLE = ("status",)          # 003: grant update (status) on alerts to authenticated
DATA_ROLES = ("analyst", "senior_analyst", "admin")


class MemoryBackend:
    """`tables` is shared between MemoryBackend instances (one per request), like a database."""

    def __init__(self, tables: dict, mode: str, principal=None, actor: str | None = None):
        assert mode in ("user", "service")
        self.tables, self.mode, self.p, self.actor = tables, mode, principal, actor
        self.round_trips = 0

    def close(self):
        pass

    # ---- simulated RLS (mirrors 003-006 policies) -------------------------------------------------
    def _emp_ok(self, emp_id) -> bool:
        e = next((x for x in self.tables.get("employees", []) if x["id"] == emp_id), None)
        return e is not None and self.p.role in DATA_ROLES and e["source_dataset"] in self.p.datasets

    def _visible(self, table, row) -> bool:
        if self.mode == "service":
            return True
        if self.p is None or self.p.role is None:
            return False
        if table in ("aura_user_access", "behavioral_memory"):
            return False
        if table == "employees":
            return self.p.role in DATA_ROLES and row["source_dataset"] in self.p.datasets
        if table == "audit_logs":
            return self.p.role in ("auditor", "admin")
        if table == "risk_scoring_config":
            return True
        if table in ("security_action_templates", "risk_config_candidates", "candidate_reviews"):
            return True                       # 009: using (aura_current_role() is not null)
        if table == "analyst_feedback":
            a = next((x for x in self.tables.get("alerts", []) if x["id"] == row["alert_id"]), None)
            return a is not None and self._emp_ok(a["employee_id"])
        if "employee_id" in row:
            return self._emp_ok(row["employee_id"])
        return False

    def _rows(self, table, filters, keyset=None):
        out = []
        for r in self.tables.get(table, []):
            if not self._visible(table, r):
                continue
            if all(_match(r, c, o, v) for c, o, v in filters):
                out.append(r)
        if keyset:
            col, desc, last_v, last_id = keyset
            def after(r):
                v = str(r.get(col))
                if desc:
                    return v < str(last_v) or (v == str(last_v) and str(r["id"]) < str(last_id))
                return v > str(last_v) or (v == str(last_v) and str(r["id"]) > str(last_id))
            out = [r for r in out if after(r)]
        return out

    def select(self, q: Query) -> list[dict]:
        self.round_trips += 1
        rows = self._rows(q.table, q.filters, q.keyset)
        for col, desc in reversed(q.order):
            rows.sort(key=lambda r: (r.get(col) is None, str(r.get(col))), reverse=desc)
        if q.limit is not None:
            rows = rows[:q.limit]
        cols = None if q.columns == ("*",) else q.columns
        return [copy.deepcopy({k: r.get(k) for k in cols} if cols else r) for r in rows]

    def count(self, table, filters) -> int:
        self.round_trips += 1
        return len(self._rows(table, filters))

    def _now(self):
        return datetime.now(timezone.utc).isoformat()

    def insert(self, table, row):
        self.round_trips += 1
        row = dict(row)
        if self.mode == "user":
            if table != "analyst_feedback":
                raise BackendError("42501", "permission denied")
            a = next((x for x in self.tables.get("alerts", []) if x["id"] == row.get("alert_id")), None)
            if not (row.get("analyst_id") == self.p.user_id and self.p.role in DATA_ROLES and a
                    and self._emp_ok(a["employee_id"])):
                raise BackendError("42501", "new row violates row-level security policy")
        if table == "audit_logs" and self.mode == "user":
            raise BackendError("42501", "permission denied")
        if table != "aura_user_access":
            row.setdefault("id", str(uuid.uuid4()))
        self.tables.setdefault(table, [])
        row.setdefault("created_at", self._now())
        if table == "analyst_feedback":
            row.setdefault("reviewed_at", self._now())
        self.tables.setdefault(table, []).append(row)
        self._audit("insert", table, row.get("id", row.get("user_id")))
        return copy.deepcopy(row)

    def update_where(self, table, values, filters):
        self.round_trips += 1
        if self.mode == "user":
            if table != "alerts" or set(values) - set(WORKFLOW_STATUS_UPDATABLE):
                raise BackendError("42501", "permission denied")
            if self.p.role not in DATA_ROLES:
                return []
        if table in ("audit_logs", "risk_assessments", "agent_results", "investigation_timelines",
                     "attack_mappings", "security_recommendations") and self.mode == "user":
            raise BackendError("42501", "permission denied")
        hit = self._rows(table, filters)
        for r in hit:
            r.update(values)
            if "updated_at" in r:
                r["updated_at"] = self._now()
            self._audit("update", table, r.get("id", r.get("user_id")))
        return [copy.deepcopy(r) for r in hit]

    def upsert_ignore(self, table, rows, on_conflict):
        self.round_trips += 1
        if self.mode == "user":
            raise BackendError("42501", "permission denied")
        keys = on_conflict.split(",")
        made = 0
        for row in rows:
            k = tuple(str(row.get(c)) for c in keys)
            if any(tuple(str(x.get(c)) for c in keys) == k for x in self.tables.setdefault(table, [])):
                continue
            row = dict(row)
            row.setdefault("id", str(uuid.uuid4()))
            row.setdefault("created_at", self._now())
            self.tables[table].append(row)
            made += 1
        return made

    def rpc(self, fn, params, read_only=False):
        """The in-memory store has no migration 009 functions: behaves like a database without them
        (PostgREST PGRST202 'function not found'). 009 behaviour is tested against real SQL instead."""
        self.round_trips += 1
        raise BackendError("PGRST202", "function not found")

    def delete_where(self, table, filters):
        self.round_trips += 1
        if self.mode == "user" or table != "aura_user_access":
            raise BackendError("42501", "permission denied")
        hit = self._rows(table, filters)
        self.tables[table] = [r for r in self.tables[table] if r not in hit]
        for r in hit:
            self._audit("delete", table, r.get("user_id"))
        return len(hit)

    def _audit(self, action, table, rid):
        if table == "audit_logs":
            return
        actor = (f"service_role:{self.actor or 'backend'}" if self.mode == "service"
                 else f"authenticated:{self.p.user_id}")
        self.tables.setdefault("audit_logs", []).append(
            {"id": len(self.tables.get("audit_logs", [])) + 1, "actor": actor, "action": action,
             "resource_type": table, "resource_id": str(rid), "details": {}, "created_at": self._now()})


def dumps(v) -> str:
    return json.dumps(v, sort_keys=True, default=str)
