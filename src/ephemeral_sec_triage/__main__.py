"""Allow `python -m ephemeral_sec_triage` execution."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
