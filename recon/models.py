"""Typed result containers shared across ReconForge modules.

Keeping every module's output in a small set of dataclasses means the CLI can
assemble a single ``ScanResult`` and hand it straight to the reporter without any
module needing to know how the others store their data. ``dataclasses.asdict``
then turns the whole tree into JSON-friendly dictionaries for the report writer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone


def _utcnow_iso() -> str:
    """Return the current UTC time as an ISO-8601 string (timezone-aware)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Subdomain:
    """A hostname discovered for the target, plus any IPs it resolves to."""

    name: str
    ips: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)

    @property
    def resolved(self) -> bool:
        """True when the hostname resolved to at least one IP address."""
        return bool(self.ips)


@dataclass
class PortResult:
    """A single open TCP port and the service commonly associated with it."""

    port: int
    service: str = ""


@dataclass
class Fingerprint:
    """What a single URL (scheme://host) told us about the server behind it."""

    url: str
    reachable: bool = False
    status_code: int | None = None
    server: str | None = None
    powered_by: str | None = None
    title: str | None = None
    technologies: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass
class Endpoint:
    """A path from the wordlist that the server responded to."""

    url: str
    path: str
    status_code: int
    content_length: int | None = None
    content_type: str | None = None


@dataclass
class HostResult:
    """Everything ReconForge learned about one host during a scan."""

    host: str
    ips: list[str] = field(default_factory=list)
    open_ports: list[PortResult] = field(default_factory=list)
    fingerprints: list[Fingerprint] = field(default_factory=list)
    endpoints: list[Endpoint] = field(default_factory=list)
    error: str | None = None


@dataclass
class ScanResult:
    """The top-level result object for one ``reconforge scan`` invocation."""

    target: str
    started_at: str = field(default_factory=_utcnow_iso)
    finished_at: str | None = None
    modules_run: list[str] = field(default_factory=list)
    subdomains: list[Subdomain] = field(default_factory=list)
    hosts: list[HostResult] = field(default_factory=list)
    config_summary: dict = field(default_factory=dict)
