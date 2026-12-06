"""Thin wrapper around `fuin ask-setup` (kept for backward compatibility with older docs/scripts).

Prefer running the CLI subcommand directly (works from pip installs too, no repo clone required):
    uv run --env-file .env fuin ask-setup --owner YOU.testnet [--project ask2.fuin.testnet/asker] [--dry-run]
"""
import argparse
import sys

from fuin import asker


def ecies_v1(plain: bytes, pub_hex: str) -> bytes:
    return asker.ecies_v1(plain, pub_hex)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="store_asker_secret.py")
    ap.add_argument("--owner", default="fuin.testnet")
    ap.add_argument("--project", default=None)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    return asker.setup_secret(a.owner, a.project, dry_run=a.dry_run)


if __name__ == "__main__":
    sys.exit(main())
