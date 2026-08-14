"""Configuration handling for ReconForge.

All tunable knobs — timeouts, concurrency limits, the request rate, the
User-Agent, and safety caps — live in one :class:`Config` object. Defaults are
defined in code so the tool always runs even with no config file present; a YAML
file (see ``config.yaml``) can override any subset of them, and CLI flags
override the file. That precedence (defaults < file < flags) is applied in the
CLI, not here, so this module stays easy to unit-test.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

# A conservative, clearly-identifiable User-Agent. Announcing who we are is part
# of scanning politely: a target's operators can see exactly what hit them.
DEFAULT_USER_AGENT = (
    "ReconForge/0.1 (+https://github.com/rav3nguy/reconforge; authorized-recon)"
)


@dataclass
class Config:
    """Runtime configuration for a scan.

    Attributes:
        connect_timeout: Seconds to wait for a TCP connection during port scans.
        port_concurrency: Max simultaneous in-flight port connections.
        http_timeout: Seconds to wait for an HTTP response.
        http_concurrency: Max simultaneous in-flight HTTP requests.
        rate_limit: Max HTTP requests per second for endpoint discovery.
        user_agent: The User-Agent header sent on every HTTP request.
        verify_tls: Whether to verify TLS certificates (off by default because
            recon frequently hits hosts with self-signed or mismatched certs).
        dns_timeout: Seconds to wait for a DNS resolution.
        dns_concurrency: Max simultaneous DNS lookups when resolving subdomains.
        max_hosts: Safety cap on how many discovered hosts get deep-scanned.
        max_redirects: How many redirects to follow when fingerprinting.
        crtsh_timeout: Seconds to wait for the crt.sh certificate-transparency API.
    """

    connect_timeout: float = 2.0
    port_concurrency: int = 200
    http_timeout: float = 6.0
    http_concurrency: int = 20
    rate_limit: float = 5.0
    user_agent: str = DEFAULT_USER_AGENT
    verify_tls: bool = False
    dns_timeout: float = 3.0
    dns_concurrency: int = 50
    max_hosts: int = 25
    max_redirects: int = 5
    crtsh_timeout: float = 20.0

    def summary(self) -> dict[str, Any]:
        """Return a plain dict of the settings, for embedding in reports."""
        return {f.name: getattr(self, f.name) for f in fields(self)}

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "Config":
        """Build a Config from a dict, ignoring unknown keys.

        Unknown keys are ignored rather than raising so that a config file
        written for a newer version of ReconForge won't crash an older one.
        """
        if not data:
            return cls()
        known = {f.name for f in fields(cls)}
        filtered = {k: v for k, v in data.items() if k in known}
        return cls(**filtered)


def load_config(path: str | Path | None) -> Config:
    """Load configuration from a YAML file, falling back to defaults.

    Args:
        path: Path to a YAML config file, or None to use built-in defaults.

    Returns:
        A fully-populated :class:`Config`. If the file is missing, empty, or
        PyYAML is not installed, defaults are used and no exception is raised —
        configuration should never be the thing that stops a scan.
    """
    if path is None:
        return Config()

    config_path = Path(path)
    if not config_path.is_file():
        return Config()

    try:
        import yaml  # imported lazily so the tool runs even without PyYAML
    except ImportError:
        return Config()

    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return Config()

    if not isinstance(raw, dict):
        return Config()
    return Config.from_dict(raw)
