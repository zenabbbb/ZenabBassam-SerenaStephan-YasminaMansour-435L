"""Sliding-window rate limiting for sensitive endpoints.

Author: Zenab Bassam
"""
import math
import threading
import time
from collections import defaultdict, deque


class SlidingWindowLimiter:
    """Allow at most `limit` requests per `window` seconds for each key."""

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key, limit, window):
        """Return (allowed, remaining, retry_after_seconds)."""
        now = self._clock()
        with self._lock:
            hits = self._hits[key]
            while hits and hits[0] <= now - window:
                hits.popleft()
            if len(hits) >= limit:
                return False, 0, max(1, math.ceil(hits[0] + window - now))
            hits.append(now)
            return True, limit - len(hits), 0

    def reset(self):
        """Forget all recorded requests."""
        with self._lock:
            self._hits.clear()
