"""Phase 9 API performance: startup, idle memory, local processing latency (in-memory data, no network),
investigation latency under concurrency on CERT (local index), and a real uvicorn start (1 worker).
Live Supabase latencies come from scripts/test_api_live.py (reports/phase9_live_latency.json)."""

from __future__ import annotations

import json
import statistics
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parent))
from api_test_common import DS_A, ROOT, _id, alert_id, auth, emp_id, make_client, ra_id, tables  # noqa: E402

PROC = psutil.Process()
OUT = {}


def rss():
    return round(PROC.memory_info().rss / 2**20, 1)


def lat(vals):
    v = sorted(vals)
    return {"n": len(v), "median_ms": round(statistics.median(v), 2), "p95_ms": round(v[int(0.95 * (len(v) - 1))], 2),
            "max_ms": round(v[-1], 2)}


OUT["rss_before_app_mb"] = rss()
t = time.perf_counter()
tbl = tables()
for code in ("BDV0168", "CCL0068", "BTL0226"):
    tbl["employees"].append({"id": _id("emp", code), "source_dataset": DS_A, "source_user_id": code, "department": "X",
                             "role": "R", "business_unit": "1", "functional_unit": "F", "team": "T", "is_active": True,
                             "created_at": "2026-12-01T00:00:00+00:00"})
C, _, RT, _ = make_client(tbl=tbl)
OUT["app_create_sec"] = round(time.perf_counter() - t, 3)
C.get("/api/v1/health/live")
OUT["rss_idle_after_startup_mb"] = rss()

H = auth("analyst_a")
EP = {"GET /me": "/api/v1/me", "GET /employees": "/api/v1/employees?limit=50",
      "GET /employees/{id}": f"/api/v1/employees/{emp_id('SYN0001')}",
      "GET /risk-history": f"/api/v1/employees/{emp_id('SYN0001')}/risk-history",
      "GET /risk-assessments/{id}": f"/api/v1/risk-assessments/{ra_id('SYN0001', '2010-01-03')}",
      "GET /alerts": "/api/v1/alerts", "GET /alerts/{id}": f"/api/v1/alerts/{alert_id('SYN0001')}",
      "GET /dashboard/summary (uncached)": "/api/v1/dashboard/summary"}
local = {}
for name, path in EP.items():
    ts = []
    for _ in range(40):
        if "uncached" in name:
            RT.dashboard_cache.clear()
        t = time.perf_counter()
        r = C.get(path, headers=H)
        ts.append((time.perf_counter() - t) * 1000)
        assert r.status_code == 200, (name, r.status_code)
    local[name] = lat(ts)
OUT["local_processing_latency"] = local
OUT["local_processing_note"] = ("in-memory data and synthetic ES256 tokens: API-side cost only (auth, validation, "
                                "serialisation); add Supabase round trips for live latency")

# ---------------- investigations (CERT local index) ----------------------------------------------------------
cases = [("BDV0168", "2010-07-30"), ("CCL0068", "2010-11-29"), ("BTL0226", "2010-10-08")]
t = time.perf_counter()
r = C.post("/api/v1/investigations", headers=H, json={"employee_code": "BDV0168", "activity_date": "2010-07-30"})
OUT["investigation_first_call_ms"] = round((time.perf_counter() - t) * 1000, 1)
OUT["investigation_service_load_sec"] = RT.load_times.get("investigation_service_sec")
seq = []
for code, d in cases * 3:
    for mode in ("detection_time", "retrospective"):
        RT._investigations.cache.clear()
        t = time.perf_counter()
        r = C.post("/api/v1/investigations", headers=H, json={"employee_code": code, "activity_date": d, "mode": mode})
        seq.append((time.perf_counter() - t) * 1000)
        assert r.status_code == 200, r.text[:200]
OUT["investigation_sequential_cold_cache"] = lat(seq)
warm = []
for _ in range(10):
    t = time.perf_counter()
    C.post("/api/v1/investigations", headers=H, json={"employee_code": "BDV0168", "activity_date": "2010-07-30"})
    warm.append((time.perf_counter() - t) * 1000)
OUT["investigation_warm_cache"] = lat(warm)

peak = {"rss": rss()}
stop = threading.Event()


def sampler():
    while not stop.is_set():
        peak["rss"] = max(peak["rss"], rss())
        time.sleep(0.05)


th = threading.Thread(target=sampler, daemon=True)
th.start()
users = ["analyst_a", "senior_a", "admin", "analyst_a", "senior_a", "admin"]
conc = {"codes": [], "ms": []}


def one(i):
    who = users[i % len(users)]
    code, d = cases[i % 3]
    t = time.perf_counter()
    r = C.post("/api/v1/investigations", headers=auth(who),
               json={"employee_code": code, "activity_date": d, "mode": "retrospective"})
    return r.status_code, (time.perf_counter() - t) * 1000


for rnd in range(4):
    RT._investigations.cache.clear()
    with ThreadPoolExecutor(max_workers=3) as ex:
        for code_, ms in ex.map(one, range(3)):
            conc["codes"].append(code_)
            if code_ == 200:
                conc["ms"].append(ms)
stop.set()
th.join()
OUT["investigation_concurrent_3_users"] = {"status_codes": {str(k): conc["codes"].count(k) for k in set(conc["codes"])},
                                           "latency_200": lat(conc["ms"]) if conc["ms"] else None,
                                           "slots": dict(RT.slots.stats)}
OUT["peak_rss_mb"] = peak["rss"]

# ---------------- real uvicorn (1 worker) --------------------------------------------------------------------
port = 8765
t = time.perf_counter()
srv = subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.api.main:app", "--workers", "1", "--port", str(port),
                        "--log-level", "warning"], cwd=str(ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       env={**__import__("os").environ, "AURA_API_AUTOLOAD": "1"})
import httpx  # noqa: E402

ready = None
for _ in range(120):
    try:
        if httpx.get(f"http://127.0.0.1:{port}/api/v1/health/live", timeout=1).status_code == 200:
            ready = time.perf_counter() - t
            break
    except Exception:  # noqa: BLE001
        time.sleep(0.25)
uv = {"startup_to_ready_sec": round(ready, 2) if ready else None}
if ready:
    p = psutil.Process(srv.pid)
    procs = [p] + p.children(recursive=True)          # the venv python.exe launcher spawns the real interpreter
    uv["idle_rss_mb"] = round(sum(x.memory_info().rss for x in procs) / 2**20, 1)
    uv["processes"] = len(procs)
    hc = httpx.Client(trust_env=False, timeout=5)     # no per-call proxy discovery
    r = hc.get(f"http://127.0.0.1:{port}/api/v1/me")
    uv["unauthenticated_me"] = r.status_code
    uv["problem_json"] = r.headers.get("content-type")
    ts = []
    for _ in range(30):
        t = time.perf_counter()
        hc.get(f"http://127.0.0.1:{port}/api/v1/health/live")
        ts.append((time.perf_counter() - t) * 1000)
    uv["health_latency"] = lat(ts)
    uv["docs_status"] = hc.get(f"http://127.0.0.1:{port}/docs").status_code
    hc.close()
srv.terminate()
try:
    srv.wait(timeout=10)
except subprocess.TimeoutExpired:
    srv.kill()
OUT["uvicorn_one_worker"] = uv

live = ROOT / "reports" / "phase9_live_latency.json"
OUT["live_supabase_latency"] = json.loads(live.read_text(encoding="utf-8")) if live.exists() else None
(ROOT / "reports" / "phase9_performance.json").write_text(json.dumps(OUT, indent=1), encoding="utf-8")
print(json.dumps({k: v for k, v in OUT.items() if k != "live_supabase_latency"}, indent=1))
