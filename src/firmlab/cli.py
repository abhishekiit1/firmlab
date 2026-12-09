"""Inspect ELF files and summarize saved experiment reports."""

import argparse
import json
from pathlib import Path
import sys

from firmlab import __version__
from firmlab.inspection import inspect_binary


def summarize_report(path: Path) -> dict:
    report = json.loads(path.read_text(encoding="utf-8"))
    run = report["run"]
    target = run["target"]
    return {
        "status": run["status"],
        "elapsed_seconds": run.get("elapsed_seconds"),
        "architecture": target["architecture"],
        "target_sha256": target["sha256"],
        "instances": {
            name: {
                key: stats[key]
                for key in ("execs_done", "execs_per_sec", "saved_crashes", "edges_found")
                if key in stats
            }
            for name, stats in report["afl_instances"].items()
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="firmlab", description="Inspect ELF files and read saved reports")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser("inspect", help="Read ELF metadata")
    inspect.add_argument("binary", type=Path)
    report = commands.add_parser("report", help="Summarize a saved FirmLab JSON report")
    report.add_argument("file", type=Path)

    args = parser.parse_args(argv)
    try:
        if args.command == "inspect":
            result = inspect_binary(args.binary)
        else:
            result = summarize_report(args.file)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"firmlab: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0
