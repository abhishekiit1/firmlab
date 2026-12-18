# FirmLab

FirmLab takes a router firmware file and shows which programs inside are the
riskiest, and why. It only reads the files and never runs them.

![A scan of Netgear R7000 firmware](docs/scan.png)

## What it found

I scanned five OpenWrt releases for the same router (TP-Link Archer C7 v2) and
two Netgear images: 1,207 binaries in total, 945 of them unique.

| Firmware | Binaries | High risk | Stack canary | PIE | Full RELRO |
|---|---:|---:|---:|---:|---:|
| OpenWrt 15.05.1 | 69 | 4 | 0% | 0% | 1% |
| OpenWrt 18.06.9 | 71 | 0 | 80% | 0% | 97% |
| OpenWrt 19.07.10 | 76 | 0 | 79% | 0% | 100% |
| OpenWrt 21.02.7 | 80 | 0 | 78% | 33% | 100% |
| OpenWrt 23.05.5 | 87 | 0 | 74% | 36% | 100% |
| Netgear R6400 1.0.1.46 | 433 | 42 | 12% | 0% | 22% |
| Netgear R7000 1.0.9.88 | 391 | 46 | 14% | 0% | 25% |

The PIE column counts programs only, since it does not apply to libraries. These are older
Netgear releases, so the table says nothing about current ones.

## How it works

1. **Unpack:** find the SquashFS filesystem in the image and extract it with `unsquashfs`.
2. **Inspect:** read each ELF file for NX, stack canary, PIE, RELRO, risky
   functions such as `strcpy` and `system`, and whether it can accept connections.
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
| OpenWrt 23.05.5 (87 binaries) | 0.63s | 0.29s | 0.09s |
| Netgear R7000 (391 binaries) | 4.95s | 1.46s | 0.25s |

## Accuracy

FirmLab's answers matched GNU `readelf` on all 1,207 binaries. To repeat the check:

```sh
.venv/bin/python tools/check_against_readelf.py firmware.bin
```

Run the tests with `.venv/bin/pip install -e '.[dev]'` and `.venv/bin/python -m pytest`.
They also need `gcc`, and some expect a 64-bit computer.

## Firmware used

All files came from the makers' own download servers. The SHA-256 is of the firmware file itself.

| File | From | SHA-256 |
|---|---|---|
| `openwrt-15.05.1-ar71xx-generic-archer-c7-v2-squashfs-sysupgrade.bin` | archive.openwrt.org | `5881a34bd92d543a74f55f8fa1ec2132ffba97bf10f42009cfc93dca7107117d` |
| `openwrt-18.06.9-ar71xx-generic-archer-c7-v2-squashfs-sysupgrade.bin` | downloads.openwrt.org | `b385e544326e47f9ffa044f2cd7184542c863a3446e6c0997e1e47d7b71ac5d1` |
| `openwrt-19.07.10-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin` | downloads.openwrt.org | `2631b76f02d610607f9f37b4d005640280234c9f9bfea510c214da8d82cb2460` |
| `openwrt-21.02.7-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin` | downloads.openwrt.org | `3560ae8a7a780b7d700a6ef71ff04773277bc67e7845f0cb429ad9731ee0b3f3` |
| `openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin` | downloads.openwrt.org | `4e22524a1a59090d8f316ad48b13a61ab46f748d9b6215ec0926f9747369fcd5` |
| `R6400-V1.0.1.46_1.0.32.chk` | downloads.netgear.com | `e7fcfa60b7477a2a45a4a0081df64b861d458403f25db22b6fd90cd9c3a76270` |
| `R7000-V1.0.9.88_10.2.88.chk` | downloads.netgear.com | `afb847c8772a8d59aabf026d01f0285ce14b03505d3a443e31afe6ba8ba8d379` |

## Limits

- A high score means "look here first". It does not prove there is a vulnerability.
- The point values are my judgment, not an industry standard.
- It supports standard SquashFS 4.0 only, not encrypted firmware or other filesystems.
- It sees that a program uses `strcpy`, not whether that use is unsafe.
- It checks programs and libraries. The kernel, kernel modules, scripts and settings are not checked.
- If an image has several filesystems, only the largest one is checked.
- If any file in the image is damaged, the scan stops instead of giving a partial report.
- There is no limit on the unpacked size, so only scan firmware you trust not to fill your disk.
- The web page has no login, so it only listens on your own computer.
