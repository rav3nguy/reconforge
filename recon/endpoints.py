"""Polite discovery of common web paths from a small built-in wordlist.

This module GETs a short, curated list of paths that commonly exist on web
servers (``robots.txt``, ``/admin``, ``/.git/config``, ``/api``, ...) and reports
which ones the server responded to and with what status. It is intentionally
gentle:

* **A small, hand-picked wordlist** — a few dozen high-signal paths, not the
  tens of thousands a brute-forcer would throw. We are mapping the obvious doors,
  not battering every possible one.
* **Rate limiting** — a token-bucket limiter caps requests to ``rate_limit`` per
  second (default 5). Even with async concurrency available, we choose to trickle
  requests so we don't stress the target.
* **A clear User-Agent** — every request identifies the tool, so operators can
  see exactly what is happening in their logs.

We only send GETs and only read status/size/type; nothing is submitted, altered,
or exploited.
"""

from __future__ import annotations

import asyncio
import time
from urllib.parse import urlsplit, urlunsplit

from .config import Config
from .models import Endpoint

# A compact, high-signal wordlist. Each entry is a path (no leading host). The
# goal is coverage of the *usual suspects*, not exhaustive fuzzing.
DEFAULT_WORDLIST: list[str] = [
    "robots.txt",
    "sitemap.xml",
    "security.txt",
    ".well-known/security.txt",
    "humans.txt",
    "favicon.ico",
    "admin",
    "administrator",
    "login",
    "wp-login.php",
    "wp-admin",
    "dashboard",
    "api",
    "api/v1",
    "api/v2",
    "graphql",
    "status",
    "health",
    "healthz",
    "metrics",
    "server-status",
    "phpinfo.php",
    "info.php",
    "config",
    "config.php",
    "backup",
    "backups",
    ".git/config",
    ".git/HEAD",
    ".env",
    ".svn/entries",
    ".DS_Store",
    "debug",
    "test",
    "docs",
    "swagger",
    "swagger-ui.html",
    "openapi.json",
    "readme.md",
    "CHANGELOG.md",
    "uploads",
    "static",
    "assets",
    "console",
]


def build_url(base: str, path: str) -> str:
    """Join a base URL and a path safely, without doubled or missing slashes.

    Args:
        base: A base URL. A bare host (``example.com``) is assumed to be HTTP.
        path: A path to append (leading slash optional).

    Returns:
        A normalized absolute URL. The base's existing path is preserved and the
        new path is appended beneath it. This is a pure function (no network), so
        it is unit-tested directly.

    Examples:
        >>> build_url("https://example.com", "admin")
        'https://example.com/admin'
        >>> build_url("https://example.com/app/", "/api/v1")
        'https://example.com/app/api/v1'
        >>> build_url("example.com", "robots.txt")
        'http://example.com/robots.txt'
    """
    base = base.strip()
    if "://" not in base:
        base = "http://" + base

    parts = urlsplit(base)
    base_path = parts.path or "/"
    # Collapse the seam between the two pieces into exactly one slash.
    joined_path = base_path.rstrip("/") + "/" + path.lstrip("/")

    return urlunsplit((parts.scheme, parts.netloc, joined_path, "", ""))


class RateLimiter:
    """A simple async token-bucket rate limiter.

    The bucket refills at ``rate`` tokens per second up to a small burst
    capacity. Each request must :meth:`acquire` a token; when the bucket is empty
    the caller waits just long enough for the next token to accrue. An
    ``asyncio.Lock`` serializes the bookkeeping so concurrent tasks share one
    honest rate rather than each running at the full rate independently.
    """

    def __init__(self, rate: float, burst: int | None = None) -> None:
        """Create a limiter.

        Args:
            rate: Sustained requests per second (values <= 0 are floored to a
                tiny positive rate to avoid division by zero).
            burst: Maximum tokens that can accumulate. Defaults to ``max(1, rate)``.
        """
        self.rate = max(0.01, float(rate))
        self.capacity = float(burst if burst is not None else max(1.0, self.rate))
        self._tokens = self.capacity
        self._updated = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        """Block until a token is available, then consume it."""
        async with self._lock:
            while True:
                now = time.monotonic()
                elapsed = now - self._updated
                self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)
                self._updated = now
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                # Sleep exactly long enough for one more token to appear.
                await asyncio.sleep((1.0 - self._tokens) / self.rate)


async def _probe_path(
    client,
    base_url: str,
    path: str,
    limiter: RateLimiter,
    config: Config,
) -> Endpoint | None:
    """GET one path (respecting the rate limit) and return an Endpoint if it exists."""
    await limiter.acquire()
    url = build_url(base_url, path)
    try:
        response = await client.get(url)
    except Exception:
        return None

    # 404/410 mean "not here". Everything else (200, 301, 401, 403, 500, ...) is
    # a meaningful signal worth reporting.
    if response.status_code in (404, 410):
        return None

    length_header = response.headers.get("content-length")
    try:
        content_length = int(length_header) if length_header is not None else None
    except ValueError:
        content_length = None

    return Endpoint(
        url=url,
        path=path,
        status_code=response.status_code,
        content_length=content_length,
        content_type=response.headers.get("content-type"),
    )


async def discover_endpoints(
    base_url: str,
    config: Config,
    wordlist: list[str] | None = None,
) -> list[Endpoint]:
    """Probe a host for common paths, politely.

    Args:
        base_url: Base URL or bare host to probe (e.g. ``https://example.com``).
        config: Rate limit, timeout, TLS, and User-Agent settings.
        wordlist: Optional list of paths. Defaults to :data:`DEFAULT_WORDLIST`.

    Returns:
        Discovered :class:`Endpoint` objects, sorted by path. Returns an empty
        list (never raises) if the host is unreachable or httpx is unavailable.
    """
    wordlist = wordlist or DEFAULT_WORDLIST
    try:
        import httpx  # lazy import keeps build_url usable without httpx
    except ImportError:
        return []

    limiter = RateLimiter(config.rate_limit)
    headers = {"User-Agent": config.user_agent}
    found: list[Endpoint] = []

    try:
        async with httpx.AsyncClient(
            timeout=config.http_timeout,
            headers=headers,
            follow_redirects=False,  # a redirect is itself informative; don't chase it
            verify=config.verify_tls,
        ) as client:
            tasks = [
                _probe_path(client, base_url, path, limiter, config)
                for path in wordlist
            ]
            for result in await asyncio.gather(*tasks, return_exceptions=True):
                if isinstance(result, Endpoint):
                    found.append(result)
    except Exception:
        return found

    found.sort(key=lambda e: e.path)
    return found
