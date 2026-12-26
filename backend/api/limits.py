"""Rate limits and bounded concurrency (in-process; one uvicorn worker).

* per-principal token buckets (reusing backend.services.llm.rate_limiter.TokenBucket);
* investigation pool: at most `workers` builds run at once and each user at most `per_user`. Slots are
  taken WITHOUT waiting: if none is free the request gets 429 immediately (backpressure), so requests
  never queue without bound. A build that overruns its deadline keeps its slot until its thread really
  finishes, so timed-out work can never accumulate as unbounded background tasks.
"""

from __future__ import annotations

import threading
from collections import OrderedDict

from backend.api.errors import ApiError
from backend.services.llm.rate_limiter import TokenBucket


class RateLimits:
    def __init__(self, per_minute: int, max_keys: int = 10000):
        self.per_minute, self.max_keys = per_minute, max_keys
        self._b: OrderedDict = OrderedDict()
        self._lock = threading.Lock()

    def check(self, key: str, cost: float = 1.0, per_minute: int | None = None, bucket: str = "default"):
        k = (bucket, key)
        with self._lock:
            b = self._b.get(k)
            if b is None:
                b = TokenBucket(per_minute or self.per_minute)
                self._b[k] = b
                while len(self._b) > self.max_keys:
                    self._b.popitem(last=False)
            self._b.move_to_end(k)
        if not b.take(cost):
            wait = b.wait_time(cost)
            raise ApiError(429, "rate_limited", "Too many requests.",
                           headers={"Retry-After": str(max(1, int(wait + 0.999)))})


class InvestigationSlots:
    def __init__(self, workers: int = 2, per_user: int = 1):
        self.workers, self.per_user = workers, per_user
        self._global = threading.BoundedSemaphore(workers)
        self._users: dict[str, int] = {}
        self._lock = threading.Lock()
        self.stats = {"granted": 0, "rejected_global": 0, "rejected_user": 0, "running": 0, "peak_running": 0}

    def acquire(self, user: str) -> None:
        with self._lock:
            if self._users.get(user, 0) >= self.per_user:
                self.stats["rejected_user"] += 1
                raise ApiError(429, "investigation_in_progress",
                               "You already have an investigation running.", headers={"Retry-After": "2"})
            if not self._global.acquire(blocking=False):
                self.stats["rejected_global"] += 1
                raise ApiError(429, "investigation_capacity", "Investigation capacity is busy.",
                               headers={"Retry-After": "2"})
            self._users[user] = self._users.get(user, 0) + 1
            self.stats["granted"] += 1
            self.stats["running"] += 1
            self.stats["peak_running"] = max(self.stats["peak_running"], self.stats["running"])

    def release(self, user: str) -> None:
        with self._lock:
            n = self._users.get(user, 0) - 1
            if n <= 0:
                self._users.pop(user, None)
            else:
                self._users[user] = n
            self.stats["running"] -= 1
            self._global.release()
