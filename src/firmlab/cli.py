"""Command line interface."""

import argparse
import json
from pathlib import Path
import sqlite3
import sys

from firmlab import __version__
from firmlab.inspection import inspect_binary, sha256_file
from firmlab.scanner import load_scan, scan_firmware
from firmlab.scoring import score_binary
from firmlab.store import Store


def print_scan(scan: dict, limit: int) -> None:
    levels = scan["summary"]["levels"]
    print(f"{scan['name']}: {scan['summary']['total']} binaries in {scan['elapsed_seconds']:.2f}s "
          f"({scan['inspected']} inspected, {scan['reused']} from cache)")
    print(f"High: {levels['high']}  Medium: {levels['medium']}  Low: {levels['low']}")
    if scan["errors"]:
        print(f"Could not read: {len(scan['errors'])}")
    print("\nSCORE  LEVEL   FILE")
    for item in scan["files"][:limit]:
        print(f"{item['score']:>5}  {item['level']:<6}  {item['path']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="firmlab", description="Find the riskiest programs inside router firmware")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--db", type=Path, default=Path("firmlab.db"), help="database file")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="Scan a firmware image")
    scan.add_argument("firmware", type=Path)
    scan.add_argument("--top", type=int, default=10, help="how many files to show")
    scan.add_argument("--workers", type=int, help="number of processes (default: all cores)")
    scan.add_argument("--json", action="store_true", help="print the full result as JSON")
    inspect = commands.add_parser("inspect", help="Check a single ELF file")
    inspect.add_argument("binary", type=Path)
    serve = commands.add_parser("serve", help="Start the web page on this computer")
    serve.add_argument("--port", type=int, default=5000)

    args = parser.parse_args(argv)
    try:
        if args.command == "inspect":
            info = inspect_binary(args.binary)
            result = {"sha256": sha256_file(args.binary), **info, **score_binary(info)}
            print(json.dumps(result, indent=2))
        elif args.command == "scan":
            store = Store(args.db)
            result = load_scan(store, scan_firmware(args.firmware, store, workers=args.workers))
            print(json.dumps(result, indent=2)) if args.json else print_scan(result, args.top)
        else:
            from firmlab.web import create_app
            create_app(args.db).run(host="127.0.0.1", port=args.port)
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"firmlab: {error}", file=sys.stderr)
        return 2
    return 0
