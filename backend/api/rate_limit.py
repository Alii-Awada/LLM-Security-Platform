"""In-memory sliding-window rate limiter, scoped per API-key fingerprint.

Single-process only - sufficient for the "local testing by default" deployment
model this platform mandates. Swap for a Redis-backed limiter before running
more than one API process behind a load balancer.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class RateLimiter:
    def __init__(self, max_calls: int, window_seconds: float):
        self.max_calls = max_calls
        self.window = window_seconds
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str) -> bool:
        """Record a call; return True if allowed, False if the caller is over budget."""
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.max_calls:
                return False
            q.append(now)
            return True
