"""Command-line interface for llama_hardening.

Usage:
    python -m llama_hardening scan-trust <path>
    python -m llama_hardening check-weight-map <dir_model> <part...>
    python -m llama_hardening sha256 <file>
    python -m llama_hardening fetch <url> <dest> <expected-sha256>
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .convert_safe import assert_no_trust_remote_code, find_trust_remote_code, validate_weight_map_part
from .download_safe import (
    DEFAULT_TIMEOUT_S,
    MAX_MANIFEST_SIZE,
    download_bytes_bounded,
    download_file_verified,
    sha256_file,
)


def _cmd_scan_trust(args: argparse.Namespace) -> int:
    hits = find_trust_remote_code(args.path)
    if not hits:
        print(f"OK: no trust_remote_code=True in {args.path}")
        return 0
    for path, lineno, line in hits:
        print(f"{path}:{lineno}: {line}")
    print(f"FAIL: {len(hits)} occurrence(s) of trust_remote_code=True", file=sys.stderr)
    return 1


def _cmd_check_weight_map(args: argparse.Namespace) -> int:
    for part in args.parts:
        try:
            resolved = validate_weight_map_part(part, args.dir_model)
        except (ValueError, FileNotFoundError) as e:
            print(f"REJECT {part!r}: {e}", file=sys.stderr)
            return 1
        print(f"OK {part!r} -> {resolved}")
    return 0


def _cmd_sha256(args: argparse.Namespace) -> int:
    print(sha256_file(args.file))
    return 0


def _cmd_fetch(args: argparse.Namespace) -> int:
    dest = download_file_verified(
        args.url, args.dest, args.expected_sha256, timeout=args.timeout
    )
    print(f"downloaded and verified: {dest}")
    return 0


def _cmd_fetch_bounded(args: argparse.Namespace) -> int:
    body = download_bytes_bounded(args.url, max_size=args.max_size, timeout=args.timeout)
    print(f"fetched {len(body)} bytes (cap {args.max_size})")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="llama_hardening", description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan-trust", help="fail if trust_remote_code=True is found")
    s.add_argument("path", help="file or directory tree to scan")
    s.set_defaults(func=_cmd_scan_trust)

    s = sub.add_parser("check-weight-map", help="validate weight_map part paths")
    s.add_argument("dir_model", help="model directory the parts must stay inside")
    s.add_argument("parts", nargs="+", help="weight_map values to validate")
    s.set_defaults(func=_cmd_check_weight_map)

    s = sub.add_parser("sha256", help="streaming SHA-256 of a file")
    s.add_argument("file")
    s.set_defaults(func=_cmd_sha256)

    s = sub.add_parser("fetch", help="download a file with SHA-256 verification")
    s.add_argument("url")
    s.add_argument("dest")
    s.add_argument("expected_sha256", help="sha256:<64 hex> or bare hex")
    s.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S)
    s.set_defaults(func=_cmd_fetch)

    s = sub.add_parser("fetch-bounded", help="GET a small response with a size cap")
    s.add_argument("url")
    s.add_argument("--max-size", type=int, default=MAX_MANIFEST_SIZE)
    s.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S)
    s.set_defaults(func=_cmd_fetch_bounded)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, FileNotFoundError, TimeoutError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
