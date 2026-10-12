"""Resilient HTTP client with token support, retry, and polite rate-limiting.

Directly addresses the proposal's "Git API Rate-Limiting Bottleneck" risk:
exponential backoff on 403/429 and optional token injection.
"""
from __future__ import annotations

import time
from typing import Any, Optional

import requests

from ..config import settings


class HttpClient:
    def __init__(self, token: Optional[str] = None, base_headers: Optional[dict] = None):
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": settings.user_agent})
        if base_headers:
            self.session.headers.update(base_headers)
        self.token = token

    def get_json(self, url: str, *, params: Optional[dict] = None,
                 headers: Optional[dict] = None, max_retries: int = 4) -> Optional[Any]:
        hdrs = dict(headers or {})
        if self.token and "Authorization" not in hdrs:
            hdrs["Authorization"] = f"Bearer {self.token}"
        delay = 2.0
        for attempt in range(max_retries):
            try:
                resp = self.session.get(url, params=params, headers=hdrs,
                                        timeout=settings.http_timeout)
            except requests.RequestException:
                time.sleep(delay)
                delay *= 2
                continue
            if resp.status_code == 200:
                try:
                    return resp.json()
                except ValueError:
                    return None
            if resp.status_code in (403, 429):
                # Respect rate-limit reset if provided, else back off.
                reset = resp.headers.get("X-RateLimit-Reset")
                wait = delay
                if reset and resp.headers.get("X-RateLimit-Remaining") == "0":
                    wait = max(delay, min(60.0, float(reset) - time.time()))
                time.sleep(max(1.0, wait))
                delay *= 2
                continue
            if 500 <= resp.status_code < 600:
                time.sleep(delay)
                delay *= 2
                continue
            return None  # 404 etc.
        return None

    def get_text(self, url: str, *, headers: Optional[dict] = None) -> Optional[str]:
        hdrs = dict(headers or {})
        if self.token and "Authorization" not in hdrs:
            hdrs["Authorization"] = f"Bearer {self.token}"
        try:
            resp = self.session.get(url, headers=hdrs, timeout=settings.http_timeout)
            return resp.text if resp.status_code == 200 else None
        except requests.RequestException:
            return None
