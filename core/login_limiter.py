"""Failed-login rate limit.

Counts failed login attempts per IP + username in a sliding time window.
The login route records a failure on every 401 and clears the counter on
success. When the limit is hit the route returns 429 before it checks the
password, so a brute force cannot continue past it.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict


class LoginLimiter:
    def __init__(self, *, max_attempts: int = 5, window_seconds: int = 900) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._attempts: dict[str, list[float]] = defaultdict(list)

    def _key(self, client_ip: str, username: str) -> str:
        return f"{client_ip or 'unknown'}|{(username or '').lower()}"

    def _prune(self, key: str, now: float) -> None:
        cutoff = now - self.window_seconds
        kept = [t for t in self._attempts.get(key, []) if t > cutoff]
        if kept:
            self._attempts[key] = kept
        else:
            self._attempts.pop(key, None)

    def is_blocked(self, client_ip: str, username: str) -> bool:
        key = self._key(client_ip, username)
        now = time.monotonic()
        with self._lock:
            self._prune(key, now)
            return len(self._attempts.get(key, [])) >= self.max_attempts

    def record_failure(self, client_ip: str, username: str) -> None:
        key = self._key(client_ip, username)
        now = time.monotonic()
        with self._lock:
            self._prune(key, now)
            self._attempts[key].append(now)

    def record_success(self, client_ip: str, username: str) -> None:
        key = self._key(client_ip, username)
        with self._lock:
            self._attempts.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._attempts.clear()


login_limiter = LoginLimiter()
