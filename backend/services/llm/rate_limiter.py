"""
Client-side flow control for external providers: token buckets for
requests/minute and tokens/minute, a daily request budget (persisted per
UTC day, counts EVERY external attempt including retries), a circuit
breaker per provider and a bounded-concurrency semaphore. Clock and sleep
are injectable so tests run instantly and deterministically.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path


class TokenBucket:
    def __init__(self, rate_per_min: float, capacity: float | None = None, clock=time.monotonic):
        self.rate = max(rate_per_min, 1e-9) / 60.0
        self.capacity = capacity if capacity is not None else max(rate_per_min, 1.0)
        self.tokens = self.capacity
        self.clock = clock
        self.t = clock()
        self._lock = threading.Lock()

    def _refill(self):
        now = self.clock()
        self.tokens = min(self.capacity, self.tokens + (now - self.t) * self.rate)
        self.t = now

    def wait_time(self, n: float = 1.0) -> float:
        with self._lock:
            self._refill()
            if n > self.capacity:
                return float("inf")
            return 0.0 if self.tokens >= n else (n - self.tokens) / self.rate

    def take(self, n: float = 1.0) -> bool:
        with self._lock:
            self._refill()
            if self.tokens >= n:
                self.tokens -= n
                return True
            return False


class RateLimiter:
    """Requests/min + tokens/min for one provider."""

    def __init__(self, rpm: float, tpm: float, clock=time.monotonic, sleep=time.sleep):
        self.req = TokenBucket(rpm, clock=clock)
        self.tok = TokenBucket(tpm, clock=clock)
        self.sleep = sleep

    def acquire(self, est_tokens: int, max_wait: float) -> bool:
        """Wait (up to max_wait seconds) for capacity; False if it would exceed the deadline."""
        while True:
            w = max(self.req.wait_time(1), self.tok.wait_time(est_tokens))
            if w == 0 and self.req.take(1):
                if self.tok.take(est_tokens):
                    return True
                self.req.tokens += 1          # give the request token back
                continue
            if w > max_wait:
                return False
            self.sleep(w)
            max_wait -= w


class DailyBudget:
    """Counts external attempts per UTC day; persisted so restarts cannot reset it."""

    def __init__(self, limit: int, path: Path | None = None, today=lambda: datetime.now(timezone.utc).date().isoformat()):
        self.limit = limit
        self.path = Path(path) if path else None
        self.today = today
        self._lock = threading.Lock()
        self._state = {"day": today(), "used": 0, "by_provider": {}}
        if self.path and self.path.exists():
            try:
                s = json.loads(self.path.read_text(encoding="utf-8"))
                if s.get("day") == today():
                    self._state = s
            except (OSError, ValueError):
                pass

    def _roll(self):
        if self._state["day"] != self.today():
            self._state = {"day": self.today(), "used": 0, "by_provider": {}}

    def try_consume(self, provider: str) -> bool:
        with self._lock:
            self._roll()
            if self._state["used"] >= self.limit:
                return False
            self._state["used"] += 1
            self._state["by_provider"][provider] = self._state["by_provider"].get(provider, 0) + 1
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self.path.write_text(json.dumps(self._state), encoding="utf-8")
            return True

    @property
    def used(self) -> int:
        self._roll()
        return self._state["used"]

    def snapshot(self) -> dict:
        self._roll()
        return dict(self._state)


class CircuitBreaker:
    """closed -> open after N consecutive failures -> half-open after cooldown (one trial)."""

    def __init__(self, failures: int = 3, cooldown_sec: float = 120.0, clock=time.monotonic):
        self.threshold = failures
        self.cooldown = cooldown_sec
        self.clock = clock
        self.fail = 0
        self.opened_at: float | None = None
        self._lock = threading.Lock()

    @property
    def state(self) -> str:
        if self.opened_at is None:
            return "closed"
        return "half_open" if self.clock() - self.opened_at >= self.cooldown else "open"

    def allow(self) -> bool:
        return self.state != "open"

    def record_success(self):
        with self._lock:
            self.fail, self.opened_at = 0, None

    def record_failure(self):
        with self._lock:
            self.fail += 1
            if self.fail >= self.threshold or self.opened_at is not None:
                self.opened_at = self.clock()
