"""A polite HTTP client: one request at a time, minimum spacing, retries with backoff."""

from __future__ import annotations

import logging
import random
import threading
import time
from typing import Any

import requests

from ct_monitor.config import HttpSettings

log = logging.getLogger(__name__)
RETRY_STATUS = {429, 500, 502, 503, 504}


class Stopped(Exception):
    """Raised when a shutdown is requested while waiting."""


class PoliteClient:
    def __init__(self, settings: HttpSettings, stop: threading.Event) -> None:
        self.s = settings
        self.stop = stop
        self.session = requests.Session()
        self.session.headers["User-Agent"] = settings.user_agent
        self._last = 0.0

    def _sleep(self, seconds: float) -> None:
        if self.stop.wait(max(0.0, seconds)):
            raise Stopped

    def get_json(self, url: str, params: dict[str, Any] | None = None) -> Any:
        for attempt in range(self.s.max_retries + 1):
            self._sleep(self._last + self.s.min_request_interval - time.monotonic())
            self._last = time.monotonic()
            try:
                resp = self.session.get(url, params=params, timeout=self.s.timeout)
            except requests.RequestException as exc:
                wait = self._backoff(attempt)
                log.warning("GET %s failed (%s); retrying in %.1fs", url, exc.__class__.__name__, wait)
                self._sleep(wait)
                continue
            if resp.status_code in RETRY_STATUS:
                wait = self._retry_after(resp) or self._backoff(attempt)
                log.warning("GET %s -> HTTP %s; retrying in %.1fs", url, resp.status_code, wait)
                self._sleep(wait)
                continue
            resp.raise_for_status()
            return resp.json()
        raise RuntimeError(f"giving up on {url} after {self.s.max_retries} retries")

    @staticmethod
    def _backoff(attempt: int, base: float = 2.0, cap: float = 300.0) -> float:
        # Full jitter keeps many clients from retrying in lockstep.
        return random.uniform(0, min(cap, base * 2 ** attempt)) + 1.0

    @staticmethod
    def _retry_after(resp: requests.Response) -> float | None:
        value = resp.headers.get("Retry-After", "")
        return min(float(value), 600.0) if value.isdigit() else None
