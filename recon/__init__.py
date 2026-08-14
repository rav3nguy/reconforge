"""ReconForge — a passive-first reconnaissance toolkit for authorized security assessments.

ReconForge automates the *information-gathering* phase of an engagement only. It
discovers subdomains, checks which TCP ports are open, fingerprints web servers,
and enumerates common paths — then writes a clean report. It never exploits,
brute-forces aggressively, or otherwise attacks a target.

Only run ReconForge against systems you own or have written permission to test.
"""

__version__ = "0.1.0"
__all__ = ["__version__"]
