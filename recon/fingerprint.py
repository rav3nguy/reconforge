"""HTTP/HTTPS server fingerprinting from response headers and obvious signatures.

When a web server answers a request it usually volunteers a surprising amount
about itself in the response headers — the ``Server`` header (``nginx``,
``Apache/2.4.41``), ``X-Powered-By`` (``PHP/8.1``, ``Express``), framework-specific
headers like ``X-Drupal-Cache`` or ``X-Generator``, and cookie names that betray
a platform (``PHPSESSID`` -> PHP, ``JSESSIONID`` -> Java, ``wordpress_`` -> WordPress).
None of this requires poking at the application: we send one ordinary GET and read
what comes back.

The header-parsing logic lives in :func:`parse_headers`, a pure function with no
network access, so it can be unit-tested with hand-written header dictionaries.
"""

from __future__ import annotations

import re

from .config import Config
from .models import Fingerprint

# Map a header name to the technology it implies when present. Value is the label
# we report; ``None`` means "report the header's own value" (e.g. the Server string).
_HEADER_TECH: dict[str, str | None] = {
    "server": None,
    "x-powered-by": None,
    "x-aspnet-version": "ASP.NET",
    "x-aspnetmvc-version": "ASP.NET MVC",
    "x-drupal-cache": "Drupal",
    "x-drupal-dynamic-cache": "Drupal",
    "x-generator": None,
    "x-shopify-stage": "Shopify",
    "x-jenkins": "Jenkins",
    "via": None,
}

# Substrings found in Set-Cookie names that reveal the underlying platform.
_COOKIE_TECH: dict[str, str] = {
    "phpsessid": "PHP",
    "jsessionid": "Java",
    "asp.net_sessionid": "ASP.NET",
    "aspsessionid": "Classic ASP",
    "wordpress_": "WordPress",
    "wp-settings": "WordPress",
    "laravel_session": "Laravel",
    "csrftoken": "Django",
    "django": "Django",
    "_rails": "Ruby on Rails",
    "connect.sid": "Express/Node.js",
}

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _lower_keys(headers: dict[str, str]) -> dict[str, str]:
    """Return a copy of ``headers`` with lowercased keys for case-insensitive lookup."""
    return {str(k).lower(): v for k, v in headers.items()}


def parse_headers(headers: dict[str, str]) -> dict[str, object]:
    """Derive server/technology information from HTTP response headers.

    Args:
        headers: Response headers as a mapping. HTTP header names are
            case-insensitive, so any casing is accepted.

    Returns:
        A dict with keys:
            ``server`` (str | None): the raw ``Server`` header, if any.
            ``powered_by`` (str | None): the raw ``X-Powered-By`` header, if any.
            ``technologies`` (list[str]): de-duplicated, sorted technology labels
            inferred from headers and cookie names.

    This function performs no I/O and is safe to unit-test in isolation.
    """
    lowered = _lower_keys(headers)
    technologies: set[str] = set()

    for header, label in _HEADER_TECH.items():
        if header in lowered and lowered[header].strip():
            value = lowered[header].strip()
            technologies.add(value if label is None else label)

    # Cookies can appear as a single joined "Set-Cookie" value.
    cookie_blob = lowered.get("set-cookie", "").lower()
    for needle, label in _COOKIE_TECH.items():
        if needle in cookie_blob:
            technologies.add(label)

    return {
        "server": lowered.get("server"),
        "powered_by": lowered.get("x-powered-by"),
        "technologies": sorted(technologies),
    }


def extract_title(body: str) -> str | None:
    """Return the trimmed contents of the first ``<title>`` tag, or None.

    Only the first ~2000 characters matter for a title, but we accept the whole
    body and let the regex find it. Whitespace is collapsed so multi-line titles
    render cleanly in the report.
    """
    match = _TITLE_RE.search(body or "")
    if not match:
        return None
    title = re.sub(r"\s+", " ", match.group(1)).strip()
    return title or None


async def fingerprint_url(url: str, config: Config) -> Fingerprint:
    """Fetch a single URL and fingerprint whatever answers.

    Args:
        url: Full URL including scheme (``http://host`` or ``https://host``).
        config: Timeout, redirect, TLS-verification, and User-Agent settings.

    Returns:
        A :class:`Fingerprint`. Any network failure is captured in the
        ``error`` field with ``reachable=False`` rather than raised, so one dead
        host never stops the scan.
    """
    fp = Fingerprint(url=url)
    try:
        import httpx  # lazy import: keeps parse_headers importable without httpx
    except ImportError:
        fp.error = "httpx is not installed"
        return fp

    headers = {"User-Agent": config.user_agent}
    try:
        async with httpx.AsyncClient(
            timeout=config.http_timeout,
            headers=headers,
            follow_redirects=True,
            max_redirects=config.max_redirects,
            verify=config.verify_tls,
        ) as client:
            response = await client.get(url)
    except Exception as exc:  # noqa: BLE001 — recon must survive any client error
        fp.error = f"{type(exc).__name__}: {exc}"
        return fp

    fp.reachable = True
    fp.status_code = response.status_code

    parsed = parse_headers(dict(response.headers))
    fp.server = parsed["server"]  # type: ignore[assignment]
    fp.powered_by = parsed["powered_by"]  # type: ignore[assignment]
    fp.technologies = parsed["technologies"]  # type: ignore[assignment]

    content_type = response.headers.get("content-type", "")
    if "html" in content_type.lower():
        # Only bother parsing a title for HTML responses.
        fp.title = extract_title(response.text[:20000])

    return fp


async def fingerprint_host(host: str, config: Config) -> list[Fingerprint]:
    """Fingerprint a host over both HTTP and HTTPS.

    Args:
        host: Bare hostname or IP (no scheme).
        config: Passed through to :func:`fingerprint_url`.

    Returns:
        A list with the HTTP and HTTPS fingerprints (in that order). Unreachable
        schemes are still included, flagged with ``reachable=False``, so the
        report can show what was tried.
    """
    results: list[Fingerprint] = []
    for scheme in ("https", "http"):
        results.append(await fingerprint_url(f"{scheme}://{host}", config))
    return results
