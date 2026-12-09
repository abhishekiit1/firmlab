# FirmLab

FirmLab inspects Linux ELF executables and summarizes saved experiment reports.
It reads architecture, byte order, dynamic loader, declared libraries, and a
SHA-256 fingerprint. Both commands work on macOS and Linux.

## Try it

Requires Python 3.11 or newer.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/firmlab report examples/demo-report.json
```

Use `firmlab inspect path/to/file.elf` to examine a local ELF file. The
inspector reads its headers and hashes its contents without executing it.
The example report contains aggregate results from a ten-second run on an
in-house ARM64 practice program. It records 124,413 executions and one
intentional abort.
