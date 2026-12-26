"""Local SQL harness for Phase 9b API tests (no Supabase, no new dependencies).

* `LocalPg`: a THROWAWAY PostgreSQL 17 cluster (initdb in a temp dir, stopped and removed afterwards) with the
  Supabase role/auth shims of scripts/validate_migrations_local.py, migrations 001-008 (002/003 with the documented
  local real[] stand-in for pgvector), representative seed data, then the EXACT proposed 009 file (byte-identical,
  SHA-256 checked against the approved hash before it is applied).
* `PsqlBackend`: the API's backend interface (select/count/insert/update_where/delete_where/upsert_ignore/rpc)
  executed through psql the way PostgREST executes a request: one transaction, `set local role` to
  `authenticated` (user token) or `service_role` (secret key), and the request.jwt.claim(s) settings that
  auth.uid() and 009's aura_jwt_role() read. RLS, grants, triggers and the 009 RPCs therefore run for real.
  Database errors surface as BackendError(sqlstate) exactly like the PostgREST backend.

What this is NOT: real PostgREST, real Supabase Auth (tokens are minted locally and verified by the API with a
local key), or pgvector (vector distance runs on the real[] stand-in).
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from backend.api.data.backend import BackendError, Query  # noqa: E402
from validate_migrations_local import MIGRATIONS, PG_BIN, SHIM_SQL, Cluster, shim_vector  # noqa: E402

SQL_009 = MIGRATIONS / "proposed" / "009_human_centered_feedback.sql"
# Revision 3 (cefe66b7...) was approved as the local baseline; Revision 4 adds only the service-role
# maintenance guard (trg_alerts_status_maintenance) and is pending review.
APPROVED_009_SHA256 = "995b0f44d09a2764378a1a1adfd6f2e8e02726e7ef236dd257df389416e22161"
SET_RETURNING = {"match_reviewed_incidents", "aura_employee_day_label_at", "aura_decision_label_at",
                 "match_behavioral_memory", "aura_storage_usage"}
ERR_RX = re.compile(r"ERROR:\s+([0-9A-Z]{5}):")
MARK = "@@AURA_JSON@@"


def lit(v) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, (dict, list)):
        return "'" + json.dumps(v).replace("'", "''") + "'::jsonb"
    return "'" + str(v).replace("'", "''") + "'"


def ident(c: str) -> str:
    if not re.match(r"^[a-z_][a-z0-9_]*$", c):
        raise ValueError(f"bad identifier {c!r}")
    return f'"{c}"'


class LocalPg:
    def __init__(self, port: int = 55441):
        self.tmp = Path(tempfile.mkdtemp(prefix="aura_9b_api_"))
        self.cluster = Cluster(self.tmp, port)
        self.db = "aura"
        self.log: list[str] = []

    def psql(self, sql: str, setup: str = "") -> tuple[bool, str]:
        return self.cluster.psql(sql, setup=setup, db=self.db)

    def must(self, sql: str, what: str, setup: str = "") -> str:
        ok, out = self.psql(sql, setup)
        if not ok:
            raise RuntimeError(f"{what} failed: {out[-1500:]}")
        self.log.append(what)
        return out

    def start(self):
        self.cluster.init_and_start()
        ok, out = self.cluster.psql(f"create database {self.db};")
        if not ok:
            raise RuntimeError(out)
        self.must(SHIM_SQL, "shim objects")
        for f in sorted(MIGRATIONS.glob("*.sql")):
            sql = f.read_text(encoding="utf-8")
            self.must(sql if f.name == "001_initial_schema.sql" else shim_vector(sql), f"apply {f.name}")

    def apply_009(self) -> dict:
        raw = SQL_009.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        if sha != APPROVED_009_SHA256:
            raise RuntimeError(f"009 on disk ({sha}) is not the approved revision {APPROVED_009_SHA256}")
        self.must(raw.decode("utf-8"), "apply 009 (exact file)")
        return {"sha256": sha, "transformed": False}

    def stop(self):
        self.cluster.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)


def session_setup(mode: str, uid: str | None = None, actor: str | None = None, claim_role: str | None = None) -> str:
    """PostgREST-like transaction-local settings."""
    if mode == "user":
        role = "authenticated"
        claims = {"sub": uid, "role": claim_role or "authenticated", "aud": "authenticated"}
    elif mode == "service":
        role = "service_role"
        claims = {"role": "service_role"}
    elif mode == "anon":
        role = "anon"
        claims = {"role": "anon"}
    else:
        raise ValueError(mode)
    c = json.dumps(claims).replace("'", "''")
    s = ("\\set VERBOSITY verbose\nbegin;\n"
         f"select set_config('request.jwt.claims', '{c}', true) is not null as _ \\gset\n"
         f"select set_config('request.jwt.claim.role', '{claims['role']}', true) is not null as _ \\gset\n")
    if uid:
        s += f"select set_config('request.jwt.claim.sub', '{uid}', true) is not null as _ \\gset\n"
    if actor:
        h = json.dumps({"x-aura-actor": actor[:120]}).replace("'", "''")
        s += f"select set_config('request.headers', '{h}', true) is not null as _ \\gset\n"
    s += f"set local role {role};\n"
    return s


class PsqlBackend:
    """One instance per API request, like PostgrestBackend. Every call is one psql session = one transaction."""

    calls = 0
    _lock = threading.Lock()

    def __init__(self, pg: LocalPg, mode: str, uid: str | None = None, actor: str | None = None,
                 claim_role: str | None = None):
        self.pg, self.mode, self.uid, self.actor, self.claim_role = pg, mode, uid, actor, claim_role
        self.round_trips = 0

    def close(self):
        pass

    def _exec(self, stmt: str, cte: str | None = None):
        """`stmt` returns one value. With `cte` (a data-modifying statement), it runs at top level:
        WITH x AS (<cte>) <stmt over x>."""
        self.round_trips += 1
        with PsqlBackend._lock:
            PsqlBackend.calls += 1
        setup = session_setup(self.mode, self.uid, self.actor, self.claim_role)
        body = (f"with x as ({cte}) select '{MARK}' || coalesce(({stmt})::text, 'null') from (select 1) _one;"
                if cte else f"select '{MARK}' || coalesce(({stmt})::text, 'null');")
        ok, out = self.pg.cluster.psql(body + "\ncommit;",
                                       setup=setup, db=self.pg.db)
        if not ok:
            m = ERR_RX.search(out)
            raise BackendError(m.group(1) if m else "XX000", "database error")
        txt = out[out.rindex(MARK) + len(MARK):].strip()
        return json.loads(txt)

    # ---- translation of the backend Query to SQL (PostgREST semantics) -----------------------------
    def _where(self, filters, keyset=None) -> str:
        parts = []
        for col, op, val in filters:
            c = ident(col)
            if op == "in":
                vals = list(val)
                parts.append(f"{c} in ({', '.join(lit(v) for v in vals)})" if vals else "false")
            elif op == "is_null":
                parts.append(f"{c} is null")
            elif op == "not_null":
                parts.append(f"{c} is not null")
            else:
                sym = {"eq": "=", "neq": "<>", "gte": ">=", "gt": ">", "lte": "<=", "lt": "<"}[op]
                parts.append(f"{c} {sym} {lit(val)}")
        if keyset:
            col, desc, last_v, last_id = keyset
            o = "<" if desc else ">"
            parts.append(f"({ident(col)} {o} {lit(last_v)} or ({ident(col)} = {lit(last_v)} and id {o} {lit(last_id)}))")
        return (" where " + " and ".join(parts)) if parts else ""

    def select(self, q: Query) -> list[dict]:
        cols = "*" if q.columns == ("*",) else ", ".join(ident(c) for c in q.columns)
        order = (" order by " + ", ".join(f"{ident(c)} {'desc' if d else 'asc'}" for c, d in q.order)) if q.order else ""
        limit = f" limit {int(q.limit)}" if q.limit is not None else ""
        inner = f"select {cols} from public.{ident(q.table)}{self._where(q.filters, q.keyset)}{order}{limit}"
        return self._exec(f"select coalesce(json_agg(t), '[]'::json) from ({inner}) t")

    def count(self, table: str, filters: list) -> int:
        return self._exec(f"select count(*) from public.{ident(table)}{self._where(filters)}")

    def insert(self, table: str, row: dict) -> dict | None:
        cols = ", ".join(ident(c) for c in row)
        vals = ", ".join(lit(v) for v in row.values())
        out = self._exec("select coalesce(json_agg(x), '[]'::json) from x",
                         cte=f"insert into public.{ident(table)} ({cols}) values ({vals}) returning *")
        return (out or [None])[0]

    def update_where(self, table: str, values: dict, filters: list) -> list[dict]:
        sets = ", ".join(f"{ident(c)} = {lit(v)}" for c, v in values.items())
        return self._exec("select coalesce(json_agg(x), '[]'::json) from x",
                          cte=f"update public.{ident(table)} set {sets}{self._where(filters)} returning *")

    def delete_where(self, table: str, filters: list) -> int:
        out = self._exec("select count(*) from x",
                         cte=f"delete from public.{ident(table)}{self._where(filters)} returning *")
        return int(out)

    def upsert_ignore(self, table: str, rows: list, on_conflict: str) -> int:
        n = 0
        for row in rows:
            cols = ", ".join(ident(c) for c in row)
            vals = ", ".join(lit(v) for v in row.values())
            keys = ", ".join(ident(c) for c in on_conflict.split(","))
            n += int(self._exec("select count(*) from x",
                                cte=f"insert into public.{ident(table)} ({cols}) values ({vals}) on conflict "
                                    f"({keys}) do nothing returning 1"))
        return n

    def rpc(self, fn: str, params: dict, read_only: bool = False):
        if not re.match(r"^[a-z_][a-z0-9_]*$", fn):
            raise BackendError("PGRST202", "function not found")
        args = ", ".join(f"{ident(k)} => {lit(v)}" for k, v in params.items())
        if fn in SET_RETURNING:
            return self._exec(f"select coalesce(json_agg(t), '[]'::json) from public.{fn}({args}) t")
        return self._exec(f"select to_json(public.{fn}({args}))")


class LocalSqlFactories:
    """Backend factories for the API runtime: user requests -> authenticated + JWT sub; privileged -> service_role
    with the human actor header (as SupabaseFactories does with the secret key)."""

    schema_environment = "local_harness"     # functions here take the real[] stand-in (schema_check)

    def __init__(self, pg: LocalPg):
        self.pg = pg

    def user(self, p):
        return PsqlBackend(self.pg, "user", uid=p.user_id)

    def service(self, actor: str):
        return PsqlBackend(self.pg, "service", actor=actor)


def new_id() -> str:
    return str(uuid.uuid4())
