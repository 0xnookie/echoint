"""Async HTTP client with retries, per-host rate limiting and friendly errors."""

from __future__ import annotations

import asyncio
import json as _json
import random
import ssl
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

from echoint import __version__

DEFAULT_UA = f"ECHOINT/{__version__} (+OSINT footprint scanner)"
BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class SourceError(Exception):
    """A data source failed in a way worth reporting (HTTP error, bad payload, quota)."""


class AuthError(SourceError):
    """The source rejected our credentials or requires an API key."""


def _ssl_context(verify: bool) -> ssl.SSLContext | bool:
    if not verify:
        return False
    try:  # Use the OS trust store (works behind corporate proxies / AV TLS inspection).
        import truststore

        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except Exception:  # pragma: no cover - fallback to certifi bundle
        return True


class HttpClient:
    def __init__(
        self,
        *,
        timeout: float = 20.0,
        proxy: str | None = None,
        verify: bool = True,
        user_agent: str = DEFAULT_UA,
        max_retries: int = 2,
        concurrency: int = 25,
        transport: httpx.AsyncBaseTransport | None = None,
        max_retry_wait: float = 30.0,
    ) -> None:
        self.max_retries = max_retries
        self.max_retry_wait = max_retry_wait
        self.timeout = timeout
        kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(timeout, connect=min(timeout, 10.0)),
            "headers": {"User-Agent": user_agent, "Accept": "*/*"},
            "follow_redirects": True,
            "limits": httpx.Limits(max_connections=concurrency * 2, max_keepalive_connections=concurrency),
        }
        if transport is not None:
            kwargs["transport"] = transport
        else:
            kwargs["verify"] = _ssl_context(verify)
            if proxy:
                kwargs["proxy"] = proxy
        self._client = httpx.AsyncClient(**kwargs)
        self._sem = asyncio.Semaphore(concurrency)
        self._intervals: dict[str, float] = {}
        self._next_slot: dict[str, float] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self.request_count = 0

    # -- rate limiting -------------------------------------------------------------------
    def set_rate(self, host: str, min_interval: float) -> None:
        """Ensure at least *min_interval* seconds between requests to *host*."""
        current = self._intervals.get(host, 0.0)
        self._intervals[host] = max(current, min_interval)

    def force_rate(self, host: str, min_interval: float) -> None:
        self._intervals[host] = min_interval

    async def _wait_slot(self, host: str) -> None:
        interval = self._intervals.get(host)
        if not interval:
            return
        lock = self._locks.setdefault(host, asyncio.Lock())
        async with lock:
            now = time.monotonic()
            wait = self._next_slot.get(host, 0.0) - now
            if wait > 0:
                await asyncio.sleep(wait)
            self._next_slot[host] = time.monotonic() + interval

    # -- requests ------------------------------------------------------------------------
    async def request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        data: Any = None,
        json: Any = None,
        timeout: float | None = None,
        retries: int | None = None,
        follow_redirects: bool = True,
        retry_statuses: tuple[int, ...] = (429, 500, 502, 503, 504, 520, 522, 524),
    ) -> httpx.Response:
        host = urlsplit(url).hostname or ""
        attempts = (self.max_retries if retries is None else retries) + 1
        last_exc: Exception | None = None
        for attempt in range(attempts):
            await self._wait_slot(host)
            try:
                async with self._sem:
                    self.request_count += 1
                    resp = await self._client.request(
                        method,
                        url,
                        params=params,
                        headers=headers,
                        data=data,
                        json=json,
                        timeout=timeout if timeout is not None else httpx.USE_CLIENT_DEFAULT,
                        follow_redirects=follow_redirects,
                    )
            except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError) as exc:
                last_exc = exc
                if attempt + 1 < attempts:
                    await asyncio.sleep(self._backoff(attempt))
                    continue
                kind = "timed out" if isinstance(exc, httpx.TimeoutException) else "connection failed"
                detail = str(exc).strip()
                raise SourceError(f"{host}: {kind}" + (f" ({detail[:120]})" if detail else "")) from exc
            if resp.status_code in retry_statuses and attempt + 1 < attempts:
                await asyncio.sleep(self._retry_after(resp, attempt))
                continue
            return resp
        raise SourceError(f"{host}: request failed ({last_exc})")  # pragma: no cover

    def _backoff(self, attempt: int) -> float:
        return min(self.max_retry_wait, (2 ** attempt) * 1.5 + random.random())

    def _retry_after(self, resp: httpx.Response, attempt: int) -> float:
        value = resp.headers.get("Retry-After")
        if value:
            try:
                return min(self.max_retry_wait, float(value) + 0.5)
            except ValueError:
                pass
        return self._backoff(attempt)

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("POST", url, **kwargs)

    @staticmethod
    def check(resp: httpx.Response, ok: tuple[int, ...] = (200,)) -> httpx.Response:
        if resp.status_code in ok:
            return resp
        host = resp.url.host
        snippet = ""
        try:
            body = resp.json()
            if isinstance(body, dict):
                snippet = str(body.get("message") or body.get("error") or body.get("detail") or "")[:160]
        except Exception:
            snippet = ""
        msg = f"{host} returned HTTP {resp.status_code}" + (f": {snippet}" if snippet else "")
        if resp.status_code in (401, 403):
            raise AuthError(msg)
        raise SourceError(msg)

    async def get_json(
        self, url: str, *, ok: tuple[int, ...] = (200,), none_on: tuple[int, ...] = (404,), **kwargs: Any
    ) -> Any:
        """GET and parse JSON. Returns None for statuses in *none_on* (e.g. 404 = not found)."""
        resp = await self.get(url, **kwargs)
        if resp.status_code in none_on:
            return None
        self.check(resp, ok)
        text = resp.text.strip()
        if not text:
            return None
        try:
            return _json.loads(text)
        except ValueError as exc:
            raise SourceError(f"{resp.url.host} returned invalid JSON") from exc

    async def get_text(
        self, url: str, *, ok: tuple[int, ...] = (200,), none_on: tuple[int, ...] = (404,), **kwargs: Any
    ) -> str | None:
        resp = await self.get(url, **kwargs)
        if resp.status_code in none_on:
            return None
        self.check(resp, ok)
        return resp.text

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "HttpClient":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()
