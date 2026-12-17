"""Token-bucket rate limiter (stdlib) for network probes."""
from __future__ import annotations

import threading
import time


class RateLimiter:
    def __init__(self, rate, burst=None):
        self.rate = max(float(rate), 0.001)
        self.capacity = float(burst or max(1, int(rate)))
        self.tokens = self.capacity
        self.ts = time.monotonic()
        self.lock = threading.Lock()

    def acquire(self):
        with self.lock:
            now = time.monotonic()
            self.tokens = min(self.capacity, self.tokens + (now - self.ts) * self.rate)
            self.ts = now
            if self.tokens < 1:
                time.sleep((1 - self.tokens) / self.rate)
                self.tokens = 0.0
            else:
                self.tokens -= 1.0
