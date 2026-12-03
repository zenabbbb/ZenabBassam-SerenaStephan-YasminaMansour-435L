"""Professional enhancement: circuit breaker around calls to the Users service.

Author: Yasmina Mansour

closed    -> calls pass; consecutive failures are counted
open      -> after N failures, calls are refused at once for a cool-down
half-open -> after the cool-down one trial call is let through; success
             closes the circuit, failure opens it again
"""
import logging
import threading
import time

import requests

LOG = logging.getLogger("incidents.sprint2")
CLOSED, OPEN, HALF_OPEN = "closed", "open", "half-open"


class CircuitOpenError(requests.ConnectionError):
    """Raised instead of calling a dependency that is known to be down."""


class CircuitBreaker:
    """Thread-safe three-state circuit breaker."""

    def __init__(self, max_failures=3, reset_seconds=10.0,
                 clock=time.monotonic):
        self._lock = threading.Lock()
        self._clock = clock
        self.configure(max_failures, reset_seconds)

    def configure(self, max_failures, reset_seconds):
        """Set the limits and start again from closed."""
        with self._lock:
            self.max_failures = max_failures
            self.reset_seconds = reset_seconds
            self.state, self.failures, self.rejected = CLOSED, 0, 0
            self._opened_at, self._trial_running = 0.0, False

    def _move(self, state):
        if state != self.state:
            LOG.warning("Circuit %s -> %s", self.state, state)
            self.state = state

    def _before_call(self):
        with self._lock:
            if self.state == OPEN:
                if self._clock() - self._opened_at < self.reset_seconds:
                    self.rejected += 1
                    raise CircuitOpenError("circuit is open")
                self._move(HALF_OPEN)
            if self.state == HALF_OPEN:
                if self._trial_running:
                    self.rejected += 1
                    raise CircuitOpenError("trial call already running")
                self._trial_running = True

    def _after_call(self, succeeded):
        with self._lock:
            self._trial_running = False
            if succeeded:
                self.failures = 0
                self._move(CLOSED)
                return
            self.failures += 1
            if self.state == HALF_OPEN or self.failures >= self.max_failures:
                self._opened_at = self._clock()
                self._move(OPEN)

    def call(self, function, *args, **kwargs):
        """Run an HTTP call through the breaker.

        Network errors, timeouts and 5xx answers count as failures.
        """
        self._before_call()
        succeeded = False
        try:
            response = function(*args, **kwargs)
            succeeded = response.status_code < 500
            return response
        finally:
            self._after_call(succeeded)

    def retry_after(self):
        """Seconds until a trial call is allowed (0 unless open)."""
        with self._lock:
            if self.state != OPEN:
                return 0
            left = self.reset_seconds - (self._clock() - self._opened_at)
            return max(0, int(left + 0.999))

    def snapshot(self):
        """Current state for operators."""
        retry = self.retry_after()
        return {"state": self.state, "consecutive_failures": self.failures,
                "failure_threshold": self.max_failures,
                "reset_seconds": self.reset_seconds,
                "rejected_calls": self.rejected, "retry_after_seconds": retry}


class GuardedRequests:
    """Stands in for the requests module inside the Sprint I application."""

    RequestException = requests.RequestException

    def __init__(self, breaker, timeout=2.0):
        self.breaker, self.timeout = breaker, timeout

    def get(self, url, **kwargs):
        """requests.get with the configured timeout and the breaker."""
        kwargs["timeout"] = self.timeout
        return self.breaker.call(requests.get, url, **kwargs)


breaker = CircuitBreaker()
guarded = GuardedRequests(breaker)
