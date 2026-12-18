# FirmLab

FirmLab takes a router firmware file and shows which programs inside are the
riskiest, and why. It only reads the files and never runs them.

![A scan of Netgear R7000 firmware](docs/scan.png)

## What it found

I scanned five OpenWrt releases for the same router (TP-Link Archer C7 v2) and
two Netgear images, 1,207 binaries in total.

| Firmware | Binaries | High risk | Stack canary | PIE | Full RELRO |
|---|---:|---:|---:|---:|---:|
| OpenWrt 15.05.1 | 69 | 4 | 0% | 0% | 1% |
| OpenWrt 18.06.9 | 71 | 0 | 80% | 0% | 97% |
| OpenWrt 19.07.10 | 76 | 0 | 79% | 0% | 100% |
| OpenWrt 21.02.7 | 80 | 0 | 78% | 33% | 100% |
| OpenWrt 23.05.5 | 87 | 0 | 74% | 36% | 100% |
| Netgear R6400 1.0.1.46 | 433 | 42 | 13% | 0% | 22% |
| Netgear R7000 1.0.9.88 | 391 | 46 | 14% | 0% | 25% |

The PIE column counts programs only, since it does not apply to libraries.

## How it works

1. **Unpack:** find the SquashFS filesystem in the image and extract it with `unsquashfs`.
2. **Inspect:** read each ELF file for NX, stack canary, PIE, RELRO, risky
   functions such as `strcpy` and `system`, and whether it accepts connections.
3. **Score:** add points for each problem, up to 100. Every point has a reason.
4. **Save:** store results in SQLite, keyed by SHA-256, so the same file is never
   inspected twice.

## Run it

You need Linux, Python 3.11 or newer, and `squashfs-tools`.

```sh
python3 -m venv .venv
.venv/bin/pip install .
.venv/bin/firmlab scan firmware.bin      # results in the terminal
.venv/bin/firmlab serve                  # web page at http://127.0.0.1:5000
.venv/bin/firmlab inspect /bin/ls        # check a single program
```

## Speed

Median of five runs on an 8-core ARM64 virtual machine, including unpacking.

| Firmware | 1 process | 8 processes | Rescan from cache |
|---|---:|---:|---:|
| OpenWrt 23.05.5 (87 binaries) | 0.68s | 0.29s | 0.08s |
| Netgear R7000 (391 binaries) | 5.46s | 1.48s | 0.24s |

## Accuracy

FirmLab's answers matched GNU `readelf` on all 1,207 binaries. To repeat the check:

```sh
.venv/bin/python tools/check_against_readelf.py firmware.bin
```

Run the tests with `.venv/bin/pip install -e '.[dev]'` and `.venv/bin/python -m pytest`.
They also need `gcc`, and some expect a 64-bit computer.

## Limits

- A high score means "look here first". It does not prove there is a vulnerability.
- The point values are my judgment, not an industry standard.
- It supports standard SquashFS 4.0 only, not encrypted firmware or other filesystems.
- It sees that a program uses `strcpy`, not whether that use is unsafe.
- The web page has no login, so it only listens on your own computer.
