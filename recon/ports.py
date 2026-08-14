"""Asynchronous TCP *connect* scan of the most common ports.

How it works
------------
For each port we ask the OS to complete a normal TCP three-way handshake using
``asyncio.open_connection``. If the handshake succeeds within the timeout, the
port is open; if the connection is refused, times out, or errors, it is treated
as closed/filtered. As soon as we know the outcome we close the socket — we send
**no payload**, so this is pure "is anyone listening here?" reconnaissance, not
an attack.

Why a connect scan (and not a SYN scan)?
    A SYN "half-open" scan crafts raw packets and never finishes the handshake.
    That needs root/raw-socket privileges and is stealthier — which is exactly
    the sort of thing this tool deliberately avoids. A full connect scan uses the
    ordinary sockets any program can open, so it runs unprivileged and behaves
    like a normal client. It shows up in the target's logs, which for an
    *authorized* assessment is a feature, not a bug.

Concurrency
    Opening 100 sockets one after another would be slow. Instead we launch them
    as asyncio tasks bounded by a semaphore (``port_concurrency``), so hundreds
    can be in flight at once while still capping the load we place on the target.
"""

from __future__ import annotations

import asyncio

from .config import Config
from .models import PortResult

# The classic "top 100" TCP ports (as used by nmap's default fast scan), mapped
# to the service usually found there. This is a fixed list, not a brute-force
# range — the point of recon is a quick, low-noise picture of the obvious doors.
TOP_100_PORTS: dict[int, str] = {
    7: "echo", 20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet",
    25: "smtp", 26: "rsftp", 37: "time", 53: "domain", 79: "finger",
    80: "http", 81: "hosts2-ns", 88: "kerberos", 106: "pop3pw", 110: "pop3",
    111: "rpcbind", 113: "ident", 119: "nntp", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 144: "news", 179: "bgp", 199: "smux", 389: "ldap",
    427: "svrloc", 443: "https", 444: "snpp", 445: "microsoft-ds", 465: "smtps",
    513: "login", 514: "shell", 515: "printer", 543: "klogin", 544: "kshell",
    548: "afp", 554: "rtsp", 587: "submission", 631: "ipp", 646: "ldp",
    873: "rsync", 990: "ftps", 993: "imaps", 995: "pop3s", 1025: "NFS-or-IIS",
    1026: "LSA-or-nterm", 1027: "IIS", 1028: "unknown", 1029: "ms-lsa",
    1110: "nfsd-status", 1433: "ms-sql-s", 1720: "h323q931", 1723: "pptp",
    1755: "ms-streaming", 1900: "upnp", 2000: "cisco-sccp", 2001: "dc",
    2049: "nfs", 2121: "ccproxy-ftp", 2717: "pn-requester", 3000: "ppp",
    3128: "squid-http", 3306: "mysql", 3389: "ms-wbt-server", 3986: "mapper-ws_ethd",
    4899: "radmin", 5000: "upnp", 5009: "airport-admin", 5051: "ida-agent",
    5060: "sip", 5101: "admdog", 5190: "aol", 5357: "wsdapi", 5432: "postgresql",
    5631: "pcanywheredata", 5666: "nrpe", 5800: "vnc-http", 5900: "vnc",
    6000: "x11", 6001: "x11-1", 6646: "unknown", 7070: "realserver",
    8000: "http-alt", 8008: "http", 8009: "ajp13", 8080: "http-proxy",
    8081: "blackice-icecap", 8443: "https-alt", 8888: "sun-answerbook",
    9100: "jetdirect", 9999: "abyss", 10000: "snet-sensor-mgmt",
    32768: "filenet-tms", 49152: "unknown", 49153: "unknown", 49154: "unknown",
    49155: "unknown", 49156: "unknown", 49157: "unknown",
}


async def _probe_port(
    host: str,
    port: int,
    timeout: float,
    semaphore: asyncio.Semaphore,
) -> PortResult | None:
    """Attempt one TCP connection and return a PortResult if the port is open.

    Args:
        host: Hostname or IP to connect to.
        port: TCP port number.
        timeout: Seconds to wait for the handshake before giving up.
        semaphore: Bounds how many probes run concurrently.

    Returns:
        A :class:`PortResult` if the port accepted the connection, else None.
    """
    async with semaphore:
        writer = None
        try:
            # open_connection completes the full TCP handshake. We wrap it in
            # wait_for so a silently-dropped SYN can't hang the scan forever.
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
            return PortResult(port=port, service=TOP_100_PORTS.get(port, ""))
        except (OSError, asyncio.TimeoutError):
            # Refused, unreachable, filtered, or timed out -> treat as closed.
            return None
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except (OSError, asyncio.TimeoutError):
                    pass


async def scan_ports(
    host: str,
    config: Config,
    ports: dict[int, str] | None = None,
) -> list[PortResult]:
    """Scan ``host`` for open TCP ports.

    Args:
        host: Hostname or IP address to scan.
        config: Provides ``connect_timeout`` and ``port_concurrency``.
        ports: Optional mapping of ``{port: service}`` to scan. Defaults to the
            built-in top-100 list.

    Returns:
        Open ports as :class:`PortResult` objects, sorted by port number. A host
        that resolves to nothing, or refuses every port, simply yields an empty
        list — never an exception that would abort the wider scan.
    """
    ports = ports or TOP_100_PORTS
    semaphore = asyncio.Semaphore(max(1, config.port_concurrency))

    tasks = [
        _probe_port(host, port, config.connect_timeout, semaphore)
        for port in ports
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    open_ports = [r for r in results if isinstance(r, PortResult)]
    open_ports.sort(key=lambda p: p.port)
    return open_ports
