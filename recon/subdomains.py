"""Passive subdomain discovery.

Two *passive* sources are combined:

1. **Certificate Transparency (crt.sh).** Every time a public CA issues a TLS
   certificate, it must log it to append-only Certificate Transparency logs.
   Those logs are world-readable, so querying them for ``%.example.com`` reveals
   hostnames that ever had a certificate — often internal-sounding names like
   ``staging.`` or ``vpn.`` — **without ever touching the target**. We are
   reading a third-party public log, not probing the target's own servers.

2. **DNS resolution.** Each candidate name from crt.sh is resolved with an
   ordinary DNS lookup to see which ones currently point somewhere. This is the
   same lookup your browser does before loading a page; it is not brute force.

What this module deliberately does *not* do is guess thousands of names against
the target's DNS (aggressive brute-forcing). Discovery stays passive: we only
resolve names we already found evidence for.
"""

from __future__ import annotations

import asyncio
import socket

from .config import Config
from .models import Subdomain


def parse_crtsh_names(records: list[dict], domain: str) -> set[str]:
    """Extract in-scope hostnames from a crt.sh JSON response.

    crt.sh returns one object per certificate; the ``name_value`` field holds one
    or more names separated by newlines, and may include wildcards (``*.x``).
    This function normalizes them and keeps only names within ``domain``.

    Args:
        records: The parsed JSON list returned by crt.sh.
        domain: The apex domain we are scoped to (e.g. ``example.com``).

    Returns:
        A set of lowercased hostnames that are the domain itself or subdomains of
        it. Wildcards and duplicates are stripped. Kept pure (no I/O) so it can
        be unit-tested directly.
    """
    domain = domain.strip().lower().rstrip(".")
    suffix = "." + domain
    names: set[str] = set()

    for record in records:
        raw = record.get("name_value", "") if isinstance(record, dict) else ""
        for line in raw.split("\n"):
            name = line.strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]  # drop the wildcard label
            if not name:
                continue
            if name == domain or name.endswith(suffix):
                names.add(name)
    return names


async def _fetch_crtsh(domain: str, config: Config) -> set[str]:
    """Query crt.sh for names related to ``domain``; return an empty set on error."""
    try:
        import httpx  # lazy import keeps pure helpers dependency-free
    except ImportError:
        return set()

    url = "https://crt.sh/"
    params = {"q": f"%.{domain}", "output": "json"}
    headers = {"User-Agent": config.user_agent}

    try:
        async with httpx.AsyncClient(
            timeout=config.crtsh_timeout, headers=headers, follow_redirects=True
        ) as client:
            response = await client.get(url, params=params)
            response.raise_for_status()
            records = response.json()
    except Exception:
        # Network hiccup, rate-limit, or malformed JSON: degrade gracefully to
        # "no certificate-transparency data" rather than aborting the scan.
        return set()

    if not isinstance(records, list):
        return set()
    return parse_crtsh_names(records, domain)


async def _resolve(name: str, config: Config, semaphore: asyncio.Semaphore) -> list[str]:
    """Resolve a hostname to a sorted list of unique IPs (empty if it doesn't resolve)."""
    async with semaphore:
        loop = asyncio.get_running_loop()
        try:
            # getaddrinfo goes through the system resolver and covers both IPv4
            # and IPv6. Running it in the default executor keeps the event loop
            # free while the (blocking) lookup happens.
            infos = await asyncio.wait_for(
                loop.getaddrinfo(name, None, proto=socket.IPPROTO_TCP),
                timeout=config.dns_timeout,
            )
        except (socket.gaierror, asyncio.TimeoutError, OSError):
            return []
        ips = {info[4][0] for info in infos}
        return sorted(ips)


async def discover_subdomains(domain: str, config: Config) -> list[Subdomain]:
    """Discover and resolve subdomains of ``domain``.

    Args:
        domain: The apex domain to enumerate (e.g. ``example.com``).
        config: Timeouts and concurrency limits.

    Returns:
        A list of :class:`Subdomain`, sorted by name, that resolved to at least
        one IP. The apex domain itself is always included as a candidate so a bare
        ``reconforge scan example.com`` still has something to work with.
    """
    domain = domain.strip().lower().rstrip(".")
    candidates = await _fetch_crtsh(domain, config)
    candidates.add(domain)  # always consider the apex itself

    semaphore = asyncio.Semaphore(max(1, config.dns_concurrency))
    resolutions = await asyncio.gather(
        *(_resolve(name, config, semaphore) for name in candidates)
    )

    discovered: list[Subdomain] = []
    for name, ips in zip(candidates, resolutions):
        if ips:
            discovered.append(Subdomain(name=name, ips=ips, sources=["crt.sh/dns"]))

    discovered.sort(key=lambda s: s.name)
    return discovered
