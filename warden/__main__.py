"""Module entry point for `py -m warden`."""
from __future__ import annotations

from warden.cli import main


if __name__ == "__main__":
    raise SystemExit(main())
