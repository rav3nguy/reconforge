"""Allow running the package with ``python -m recon``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
