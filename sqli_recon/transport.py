"""HTTP transport for Phase 2 (httpx wrapper, optional Burp proxy, pacing)."""
from __future__ import annotations

import time
from dataclasses import dataclass, field


@dataclass
class HttpRequest:
    method: str
    url: str
    headers: list[list[str]] = field(default_factory=list)
    body: str | None = None


@dataclass
class HttpResponse:
    status: int | None
    headers: list[list[str]]
    body: str
    elapsed: float
    error: str | None = None


class HttpClient:
    def __init__(self, proxy: str | None = None, timeout: float = 25.0,
                 delay: float = 0.0, rps: float | None = None,
                 verify: bool = True):
        import httpx  # deferred so tests can swap a fake client without httpx

        self._httpx = httpx
        kwargs: dict = {"timeout": timeout, "follow_redirects": False,
                        "verify": verify}
        if proxy:
            try:
                self._client = httpx.Client(proxy=proxy, **kwargs)
            except TypeError:  # older httpx uses proxies=
                self._client = httpx.Client(proxies=proxy, **kwargs)
        else:
            self._client = httpx.Client(**kwargs)

        interval = 0.0
        if delay and delay > 0:
            interval = max(interval, delay)
        if rps and rps > 0:
            interval = max(interval, 1.0 / rps)
        self._min_interval = interval
        self._last = 0.0

    def _pace(self) -> None:
        if self._min_interval <= 0:
            return
        now = time.monotonic()
        wait = self._last + self._min_interval - now
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()

    def send(self, req: HttpRequest) -> HttpResponse:
        self._pace()
        t0 = time.perf_counter()
        try:
            resp = self._client.request(
                req.method,
                req.url,
                headers=[(k, v) for k, v in req.headers],
                content=(req.body.encode("utf-8", errors="replace")
                         if req.body is not None else None),
            )
            elapsed = time.perf_counter() - t0
            return HttpResponse(
                status=resp.status_code,
                headers=[[k, v] for k, v in resp.headers.items()],
                body=resp.text,
                elapsed=elapsed,
            )
        except Exception as exc:  # network error — recorded, not raised
            elapsed = time.perf_counter() - t0
            return HttpResponse(status=None, headers=[], body="", elapsed=elapsed, error=str(exc))

    def close(self) -> None:
        try:
            self._client.close()
        except Exception:
            pass
