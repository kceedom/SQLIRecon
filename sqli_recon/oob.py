"""OOB confirmation backend — HTTP Workbench (https://httpworkbench.com).

API (verified by SSRF_Recon 2026-12-14):
  POST /api/instances {"raw": "<raw HTTP response>"} -> {"id": "...", ...}
  GET  /api/instances/{id}/logs?limit=... -> {"logs": [ ... ]}
Hostname for instance id: f"{id}.instances.httpworkbench.com"
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass

INSTANCES_HOST_SUFFIX = "instances.httpworkbench.com"
DEFAULT_BASE_URL = "https://httpworkbench.com"


class HttpWorkbenchError(RuntimeError):
    pass


@dataclass
class OobInstance:
    id: str
    hostname: str


class HttpWorkbenchClient:
    def __init__(self, api_key: str | None = None, base_url: str = DEFAULT_BASE_URL,
                 timeout: float = 15.0):
        self.api_key = api_key or os.environ.get("HTTPWORKBENCH_API_KEY")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _client(self):
        import httpx
        if not self.api_key:
            raise HttpWorkbenchError("HTTPWORKBENCH_API_KEY is not set")
        return httpx.Client(
            base_url=self.base_url,
            headers={"Authorization": f"Bearer {self.api_key}"},
            timeout=self.timeout,
        )

    def _request(self, client, method: str, url: str, **kwargs):
        delay = 1.0
        for attempt in range(5):
            resp = client.request(method, url, **kwargs)
            if resp.status_code != 429:
                resp.raise_for_status()
                return resp
            if attempt == 4:
                resp.raise_for_status()
            retry_after = resp.headers.get("retry-after")
            time.sleep(float(retry_after) if retry_after else delay)
            delay *= 2
        raise RuntimeError("unreachable")

    def create_instance(self, raw_response: str | None = None) -> OobInstance:
        raw = raw_response or "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok"
        with self._client() as client:
            resp = self._request(client, "POST", "/api/instances", json={"raw": raw})
            data = resp.json()
        iid = data.get("id")
        if not iid:
            raise HttpWorkbenchError(f"unexpected create_instance response: {data!r}")
        return OobInstance(id=iid, hostname=f"{iid}.{INSTANCES_HOST_SUFFIX}")

    def poll_logs(self, instance_id: str, limit: int = 50) -> list[dict]:
        with self._client() as client:
            resp = self._request(client, "GET", f"/api/instances/{instance_id}/logs",
                                 params={"limit": limit})
            return resp.json().get("logs", [])

    def wait_for_hit(self, instance_id: str, timeout: float = 20.0,
                     interval: float = 2.0) -> list[dict]:
        deadline = time.monotonic() + timeout
        while True:
            logs = self.poll_logs(instance_id)
            if logs:
                return logs
            if time.monotonic() >= deadline:
                return []
            time.sleep(interval)
