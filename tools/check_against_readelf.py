"""Check FirmLab's answers against GNU readelf on real firmware.

Usage: python tools/check_against_readelf.py firmware1.bin firmware2.bin
"""

from pathlib import Path
import re
import subprocess
import sys
import tempfile

from firmlab.inspection import inspect_binary
from firmlab.scanner import find_binaries
from firmlab.unpack import unpack_firmware

# Written out again here on purpose, so a mistake in FirmLab's lists is caught.
CANARY_SYMBOLS = {"__stack_chk_fail", "__stack_chk_fail_local"}
RISKY_FUNCTIONS = {"gets", "strcpy", "strcat", "sprintf", "vsprintf", "system", "popen"}


def readelf(path: Path, *options: str) -> str:
    command = ["readelf", "-W", *options, str(path)]
    return subprocess.run(command, capture_output=True, text=True, errors="replace").stdout


def expected(path: Path) -> dict:
    headers = readelf(path, "-h", "-l", "-d")
    names, imports = set(), set()
    for line in readelf(path, "-s", "-D").splitlines():
        # Columns: Num Value Size Type Bind Visibility ... Section Name
        fields = line.split()
        if len(fields) >= 8 and fields[0].endswith(":"):
            names.add(fields[-1].split("@")[0])
            if "UND" in fields:
                imports.add(fields[-1].split("@")[0])

    stack = next((line for line in headers.splitlines() if "GNU_STACK" in line), None)
    bind_now = re.search(r"\(BIND_NOW\)|\(FLAGS\).*BIND_NOW|\(FLAGS_1\).*NOW", headers)
    relro = "none" if "GNU_RELRO" not in headers else "full" if bind_now else "partial"
    if "DYN (" not in headers:
        pie = False
    elif "(SONAME)" in headers or "program interpreter" not in headers:
        pie = None
    else:
        pie = True
    return {
        "nx": stack is not None and "E" not in "".join(stack.split()[6:-1]),
        "canary": bool(names & CANARY_SYMBOLS),
        "pie": pie,
        "relro": relro,
        "risky_functions": sorted(imports & RISKY_FUNCTIONS),
        "accepts_connections": bool(imports & {"accept", "accept4"}),
    }


def main() -> int:
    checked = mismatches = 0
    for firmware in map(Path, sys.argv[1:]):
        with tempfile.TemporaryDirectory() as folder:
            for path in find_binaries(unpack_firmware(firmware, Path(folder))):
                info = inspect_binary(path)
                actual = {
                    **info["protections"],
                    # readelf cannot tell "unknown" from "no" either.
                    "canary": bool(info["protections"]["canary"]),
                    "risky_functions": info["risky_functions"],
                    "accepts_connections": info["accepts_connections"],
                }
                wanted = expected(path)
                checked += 1
                if actual != wanted:
                    mismatches += 1
                    print(f"{firmware.name} {path.name}: FirmLab {actual}, readelf {wanted}")
    print(f"Checked {checked} binaries, {mismatches} mismatches")
    return 1 if mismatches or not checked else 0


if __name__ == "__main__":
    raise SystemExit(main())
