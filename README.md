<div align="center">

# 🔱 ReconForge

**A passive-first reconnaissance toolkit for _authorized_ security assessments.**

[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e?style=flat-square)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](pyproject.toml)
[![Tests](https://img.shields.io/badge/tests-30%20passing-brightgreen?style=flat-square)](tests/test_recon.py)
[![asyncio](https://img.shields.io/badge/asyncio-native-8b5cf6?style=flat-square)](recon/ports.py)
[![Status](https://img.shields.io/badge/status-alpha-f59e0b?style=flat-square)](#)
[![Authorized use only](https://img.shields.io/badge/use-authorized%20only-ef4444?style=flat-square)](#️-authorization-disclaimer--read-this-first)

</div>

ReconForge automates the *information-gathering* phase of a security engagement.
It discovers subdomains, checks which TCP ports are open, fingerprints the web
technologies behind a host, and enumerates common paths — then writes a clean
JSON + Markdown report. It is deliberately **non-destructive**: it maps the
attack surface but never exploits it.

---

> ## ⚠️ Authorization disclaimer — read this first
>
> **Only scan systems you own or have explicit, written permission to test.**
> ReconForge actively contacts its target (DNS lookups, TCP connections, HTTP
> requests). Running it against infrastructure you are not authorized to assess
> may be **illegal** and is never condoned by this project. The tool enforces an
> authorization gate on every run for exactly this reason — but the tool cannot
> know your legal standing. That responsibility is yours.

---

## 🧭 What it does

| Module | File | What it does | How it stays safe |
| --- | --- | --- | --- |
| **Subdomains** | `recon/subdomains.py` | Pulls hostnames from crt.sh Certificate Transparency logs, then resolves them via DNS. | Reads a *public third-party log*; only resolves names it already found. No brute-forcing. |
| **Ports** | `recon/ports.py` | Async TCP **connect** scan of the top 100 ports. | Completes a normal handshake and sends **no payload**. Unprivileged; shows up in logs. |
| **Fingerprint** | `recon/fingerprint.py` | Reads `Server` / `X-Powered-By` / framework headers + cookie signatures over HTTP & HTTPS. | One ordinary `GET`; only reads what the server volunteers. |
| **Endpoints** | `recon/endpoints.py` | Probes a small built-in wordlist of common paths, rate-limited and clearly identified. | Default **5 req/s**, honest `User-Agent`, `GET`-only, small curated list. |
| **Report** | `recon/report.py` | Writes structured JSON and a readable Markdown report. | — |

> ReconForge intentionally **does not exploit, fuzz aggressively, or attack**.
> Correlating findings with public CVEs (read-only) is a possible future feature;
> weaponization is explicitly out of scope.

## 🔭 How a scan flows

```mermaid
flowchart LR
    T([target<br/>example.com]):::target --> G{authorized?}
    G -->|no| X([refuse and exit]):::stop
    G -->|yes| S[subdomains<br/>crt.sh + DNS]:::mod
    S --> P[ports<br/>async TCP connect]:::mod
    P --> F[fingerprint<br/>HTTP + HTTPS headers]:::mod
    F --> E[endpoints<br/>rate-limited paths]:::mod
    E --> R[(report<br/>JSON + Markdown)]:::out

    classDef target fill:#dbeafe,stroke:#2563eb,color:#1e3a8a;
    classDef mod fill:#ede9fe,stroke:#7c3aed,color:#4c1d95;
    classDef out fill:#dcfce7,stroke:#16a34a,color:#14532d;
    classDef stop fill:#fee2e2,stroke:#dc2626,color:#7f1d1d;
```

The **authorization gate** runs before any packet leaves your machine. Every
downstream stage isolates its own errors, so one dead host or DNS failure never
aborts the run.

## 📦 Install

```bash
# 1. Clone
git clone https://github.com/rav3nguy/reconforge.git
cd reconforge

# 2. Create a virtual environment
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# 3. Install (editable, gives you the `reconforge` command)
pip install -e .
# ...or just the runtime deps without installing the command:
pip install -r requirements.txt
```

Requires **Python 3.10+**. Runtime dependencies: `httpx` and `PyYAML`
(everything else is standard library).

## 🚀 Usage

```bash
# Full recon (subdomains + ports + fingerprint + endpoints)
reconforge scan example.com --authorized

# You can also run it without installing:
python -m recon scan example.com --authorized
```

If you omit `--authorized`, ReconForge prints its scope notice and asks for a
`y/N` confirmation before doing anything. With no terminal to ask (e.g. in CI),
it refuses to run unless `--authorized` is given.

### Common flags

| Flag | Purpose |
| --- | --- |
| `--authorized` | Assert you have written permission (skips the interactive prompt). |
| `--subs-only` | Only passive subdomain discovery. |
| `--ports-only` | Only the TCP port scan of the target. |
| `--rate REQ_PER_SEC` | Endpoint-discovery requests per second (default `5`). |
| `--threads N` | Concurrency for port/HTTP scanning. |
| `--timeout SECONDS` | Override connect and HTTP timeouts. |
| `--max-hosts N` | Cap how many discovered hosts get deep-scanned (default `25`). |
| `--verify-tls` | Verify TLS certificates (off by default). |
| `--output-dir DIR` | Where reports are written (default `./reconforge-reports`). |
| `--config PATH` | Load a YAML config file (see `config.yaml`). |

### Examples

```bash
# Just enumerate subdomains
reconforge scan example.com --subs-only --authorized

# Fast, gentle scan writing to a custom folder
reconforge scan example.com --authorized --rate 3 --threads 100 --output-dir out/

# Only check which ports are open on the apex host
reconforge scan example.com --ports-only --authorized

# Use a tuned config file
reconforge scan example.com --authorized --config config.yaml
```

## 🖼️ Example output

<!-- SCREENSHOT PLACEHOLDER
Replace this comment with a screenshot of a real (authorized!) run, e.g.:
![ReconForge scanning a target](docs/screenshot.png)
Tip: `scanme.nmap.org` and `example.com` are commonly used, permission-friendly
demo targets for a screenshot.
-->

```text
[*] Discovering subdomains for example.com (crt.sh + DNS)...
[+] 3 resolving hostname(s) found.
[*] Scanning host example.com ...
    ports: 80, 443
    https://example.com -> 200 nginx
    endpoints: 2 found

[✓] Scan complete.
    JSON report:     reconforge-reports/reconforge_example.com_20260814T120000Z.json
    Markdown report: reconforge-reports/reconforge_example.com_20260814T120000Z.md
```

The Markdown report contains tables of subdomains, open ports, web fingerprints,
and discovered endpoints; the JSON report holds the same data for tooling.

## ⚙️ Configuration

All timeouts, concurrency limits, the request rate, and the User-Agent live in
`config.yaml`. Every value is optional and falls back to a built-in default.
Precedence is: **built-in defaults → config file → CLI flags**. See the comments
in [`config.yaml`](config.yaml).

## 🗂️ Project layout

```
reconforge/
├── recon/
│   ├── cli.py           # argparse CLI + orchestration + authorization gate
│   ├── config.py        # Config dataclass + YAML loader
│   ├── models.py        # typed result containers (dataclasses)
│   ├── subdomains.py    # crt.sh + DNS passive discovery
│   ├── ports.py         # async TCP connect scan (top 100 ports)
│   ├── fingerprint.py   # HTTP header / signature fingerprinting
│   ├── endpoints.py     # polite, rate-limited path discovery
│   └── report.py        # JSON + Markdown reporting
├── tests/
│   └── test_recon.py    # offline unit tests for the pure helpers
├── config.yaml          # tunable timeouts / rate limits
├── requirements.txt
├── pyproject.toml       # packaging + `reconforge` entry point
├── LICENSE              # MIT
└── README.md
```

## ✅ Testing

The test suite covers the pure, non-networked logic (header parsing, URL
building, crt.sh name extraction, config merging, and the rate limiter) and runs
fully offline:

```bash
pip install -e ".[dev]"
pytest
# or, with zero extra dependencies:
python -m unittest discover -s tests -v
```

## 🧠 Design notes (a.k.a. the networking behind it)

- **Certificate Transparency** — every publicly-trusted TLS certificate is logged
  to append-only CT logs. Querying crt.sh for `%.example.com` reveals hostnames
  that ever had a cert, *without touching the target's servers*.
- **TCP connect vs. SYN scan** — a SYN "half-open" scan forges raw packets and
  needs root; a connect scan uses ordinary sockets, runs unprivileged, and is
  honest about its presence. ReconForge uses the connect scan on purpose.
- **Rate limiting** — a token-bucket limiter trickles endpoint requests at a
  configurable rate so the tool never hammers a target, even with async
  concurrency available.

## 📄 License

Released under the [MIT License](LICENSE).

---

<div align="center">

_ReconForge is an educational / portfolio project for **authorized** security work. Use it responsibly._

</div>
