"""Command-line interface and scan orchestration for ReconForge.

This module wires the individual recon modules into one pipeline and puts a hard
**authorization gate** in front of everything: before a single packet leaves the
machine, the user must confirm — via the ``--authorized`` flag or an interactive
``y/N`` prompt — that they have permission to test the target. With no confirmation
and no TTY to ask, the tool refuses to run. Reconnaissance is still an active
touch on someone's infrastructure; consent comes first.

Argparse (standard library) is used rather than a third-party CLI framework so the
tool has zero CLI dependencies and behaves identically everywhere.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__
from .config import Config, load_config
from .endpoints import discover_endpoints
from .fingerprint import fingerprint_host
from .models import HostResult, ScanResult, Subdomain
from .ports import scan_ports
from .report import write_reports
from .subdomains import discover_subdomains

# TCP ports that indicate a web service worth fingerprinting / crawling.
WEB_PORTS = {80, 443, 8000, 8008, 8080, 8081, 8443, 8888}

AUTHORIZATION_NOTICE = """\
============================================================================
 ReconForge — authorized reconnaissance only
============================================================================
 This tool actively contacts the target (DNS, TCP connections, HTTP requests).
 Run it ONLY against systems you own or have explicit WRITTEN permission to test.
 Unauthorized scanning may be illegal and is never condoned by this project.
============================================================================
"""


def normalize_target(raw: str) -> str:
    """Reduce user input (URL or bare domain) to a bare hostname.

    Args:
        raw: Something like ``example.com``, ``https://example.com/path``, or
            ``example.com:8443``.

    Returns:
        The lowercased hostname with any scheme, path, or port removed.
    """
    raw = raw.strip()
    if "://" in raw:
        raw = urlsplit(raw).netloc or urlsplit(raw).path
    raw = raw.split("/")[0]        # drop any path
    raw = raw.split(":")[0]        # drop any port
    return raw.strip().lower().rstrip(".")


def confirm_authorization(target: str, authorized_flag: bool) -> bool:
    """Enforce the authorization gate before any scanning happens.

    Args:
        target: The hostname about to be scanned (shown to the user).
        authorized_flag: Whether ``--authorized`` was passed.

    Returns:
        True if the scan may proceed, False if it must be refused.
    """
    print(AUTHORIZATION_NOTICE)

    if authorized_flag:
        print(f"[auth] --authorized supplied; proceeding against '{target}'.\n")
        return True

    if not sys.stdin.isatty():
        # No flag and no terminal to ask: refuse rather than assume consent.
        print(
            "[auth] Refusing to scan: no --authorized flag and no interactive "
            "terminal to confirm.\n"
            "       Re-run with --authorized only if you have written permission "
            f"to test '{target}'.",
            file=sys.stderr,
        )
        return False

    answer = input(
        f"Do you have written authorization to scan '{target}'? [y/N] "
    ).strip().lower()
    print()
    if answer in ("y", "yes"):
        return True

    print("[auth] Authorization not confirmed; aborting.", file=sys.stderr)
    return False


async def _scan_one_host(host: str, ips: list[str], config: Config, do_endpoints: bool) -> HostResult:
    """Run the per-host modules (ports, fingerprint, endpoints) with error isolation."""
    result = HostResult(host=host, ips=ips)

    # --- Ports ---
    try:
        result.open_ports = await scan_ports(host, config)
    except Exception as exc:  # noqa: BLE001 — never let one host abort the run
        result.error = f"port scan failed: {type(exc).__name__}: {exc}"

    # --- Fingerprint ---
    try:
        result.fingerprints = await fingerprint_host(host, config)
    except Exception as exc:  # noqa: BLE001
        result.error = (result.error or "") + f" | fingerprint failed: {exc}"

    # --- Endpoints (only where a web port/scheme actually answered) ---
    if do_endpoints:
        open_port_numbers = {p.port for p in result.open_ports}
        has_web_port = bool(open_port_numbers & WEB_PORTS) or not open_port_numbers
        if has_web_port:
            # Prefer HTTPS if it responded, else HTTP.
            scheme = "http"
            for fp in result.fingerprints:
                if fp.reachable and fp.url.startswith("https"):
                    scheme = "https"
                    break
            try:
                result.endpoints = await discover_endpoints(f"{scheme}://{host}", config)
            except Exception as exc:  # noqa: BLE001
                result.error = (result.error or "") + f" | endpoint scan failed: {exc}"

    return result


async def run_scan(target: str, config: Config, *, subs_only: bool, ports_only: bool) -> ScanResult:
    """Execute the scan pipeline and return an assembled :class:`ScanResult`.

    The pipeline is: discover subdomains -> pick which hosts to examine (capped by
    ``config.max_hosts``) -> for each host run ports, fingerprint, and endpoint
    discovery. ``subs_only``/``ports_only`` prune this to a single stage.
    """
    result = ScanResult(target=target, config_summary=config.summary())

    # --- Stage 1: subdomains (skipped in ports-only mode) ---
    hosts: list[tuple[str, list[str]]] = []
    if ports_only:
        result.modules_run.append("ports")
        hosts.append((target, []))
    else:
        result.modules_run.append("subdomains")
        print(f"[*] Discovering subdomains for {target} (crt.sh + DNS)...")
        try:
            subs = await discover_subdomains(target, config)
        except Exception as exc:  # noqa: BLE001
            print(f"[!] Subdomain discovery error ({exc}); continuing with target only.")
            subs = [Subdomain(name=target, ips=[], sources=["fallback"])]
        result.subdomains = subs
        print(f"[+] {len(subs)} resolving hostname(s) found.")

        if subs_only:
            return _finalize(result)

        result.modules_run.extend(["ports", "fingerprint", "endpoints"])
        # Ensure the apex target is always examined even if crt.sh missed it.
        seen = {s.name for s in subs}
        ordered = list(subs)
        if target not in seen:
            ordered.insert(0, Subdomain(name=target, ips=[]))
        for sub in ordered[: config.max_hosts]:
            hosts.append((sub.name, sub.ips))
        if len(ordered) > config.max_hosts:
            print(f"[i] Limiting deep scan to {config.max_hosts} hosts (max_hosts).")

    # --- Stage 2: per-host modules (sequential across hosts = predictable load) ---
    do_endpoints = not ports_only
    for host, ips in hosts:
        print(f"[*] Scanning host {host} ...")
        host_result = await _scan_one_host(host, ips, config, do_endpoints)
        _print_host_summary(host_result)
        result.hosts.append(host_result)

    return _finalize(result)


def _print_host_summary(host: HostResult) -> None:
    """Print a compact one-glance summary of what a host yielded."""
    ports = ", ".join(str(p.port) for p in host.open_ports) or "none"
    print(f"    ports: {ports}")
    for fp in host.fingerprints:
        if fp.reachable:
            techs = f" [{', '.join(fp.technologies)}]" if fp.technologies else ""
            print(f"    {fp.url} -> {fp.status_code} {fp.server or ''}{techs}".rstrip())
    if host.endpoints:
        print(f"    endpoints: {len(host.endpoints)} found")


def _finalize(result: ScanResult) -> ScanResult:
    """Stamp the finish time and return the result."""
    from .models import _utcnow_iso

    result.finished_at = _utcnow_iso()
    return result


def build_parser() -> argparse.ArgumentParser:
    """Construct the argparse parser for the ``reconforge`` command."""
    parser = argparse.ArgumentParser(
        prog="reconforge",
        description="Passive-first reconnaissance toolkit for AUTHORIZED assessments.",
        epilog="Only scan systems you own or have written permission to test.",
    )
    parser.add_argument("--version", action="version", version=f"reconforge {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Run reconnaissance against a target domain.")
    scan.add_argument("target", help="Target domain or URL (e.g. example.com).")
    scan.add_argument("--authorized", action="store_true",
                      help="Assert you have written permission to test the target.")
    scan.add_argument("--subs-only", action="store_true",
                      help="Only run passive subdomain discovery.")
    scan.add_argument("--ports-only", action="store_true",
                      help="Only run the TCP port scan against the target.")
    scan.add_argument("--rate", type=float, metavar="REQ_PER_SEC",
                      help="HTTP requests per second for endpoint discovery (default 5).")
    scan.add_argument("--threads", type=int, metavar="N",
                      help="Concurrency for port/HTTP scanning (maps to async limits).")
    scan.add_argument("--timeout", type=float, metavar="SECONDS",
                      help="Override connect and HTTP timeouts.")
    scan.add_argument("--max-hosts", type=int, metavar="N",
                      help="Cap how many discovered hosts get deep-scanned.")
    scan.add_argument("--verify-tls", action="store_true",
                      help="Verify TLS certificates (off by default for recon).")
    scan.add_argument("--output-dir", default="reconforge-reports", metavar="DIR",
                      help="Directory for JSON/Markdown reports (default: ./reconforge-reports).")
    scan.add_argument("--config", metavar="PATH",
                      help="Path to a YAML config file (defaults override built-ins).")
    return parser


def _apply_overrides(config: Config, args: argparse.Namespace) -> Config:
    """Layer CLI flags on top of the loaded config (flags win)."""
    if args.rate is not None:
        config.rate_limit = args.rate
    if args.threads is not None:
        config.port_concurrency = args.threads
        config.http_concurrency = args.threads
    if args.timeout is not None:
        config.connect_timeout = args.timeout
        config.http_timeout = args.timeout
    if args.max_hosts is not None:
        config.max_hosts = args.max_hosts
    if args.verify_tls:
        config.verify_tls = True
    return config


def main(argv: list[str] | None = None) -> int:
    """Entry point for the ``reconforge`` console script.

    Returns:
        Process exit code: 0 on success, 1 on refusal, 2 on invalid arguments.
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.subs_only and args.ports_only:
        parser.error("--subs-only and --ports-only are mutually exclusive.")

    target = normalize_target(args.target)
    if not target:
        parser.error("Could not parse a hostname from the target.")

    if not confirm_authorization(target, args.authorized):
        return 1

    config = load_config(args.config)
    config = _apply_overrides(config, args)

    try:
        result = asyncio.run(
            run_scan(target, config, subs_only=args.subs_only, ports_only=args.ports_only)
        )
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.", file=sys.stderr)
        return 1

    json_path, md_path = write_reports(result, args.output_dir)
    print("\n[✓] Scan complete.")
    print(f"    JSON report:     {json_path}")
    print(f"    Markdown report: {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
