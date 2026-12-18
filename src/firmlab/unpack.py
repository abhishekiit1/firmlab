"""Find and extract the SquashFS root filesystem inside a firmware image."""

from pathlib import Path
import struct
import subprocess

SQUASHFS_MAGIC = b"hsqs"
SUPERBLOCK_SIZE = 96
EXTRACT_TIMEOUT_SECONDS = 120


class UnpackError(ValueError):
    """The firmware has no filesystem that we can extract."""


def find_squashfs(data: bytes) -> list[int]:
    """Return the offset of every valid SquashFS 4.0 filesystem, largest first.

    The four magic bytes can appear by chance, so the version and size stored
    in the superblock are checked as well.
    """
    found = []
    offset = data.find(SQUASHFS_MAGIC)
    while offset != -1:
        if offset + SUPERBLOCK_SIZE <= len(data):
            major, minor = struct.unpack_from("<HH", data, offset + 28)
            size = struct.unpack_from("<Q", data, offset + 40)[0]
            fits = SUPERBLOCK_SIZE <= size <= len(data) - offset
            if (major, minor) == (4, 0) and fits:
                found.append((size, offset))
        offset = data.find(SQUASHFS_MAGIC, offset + 1)
    return [offset for _, offset in sorted(found, reverse=True)]


def unpack_firmware(firmware: Path, destination: Path) -> Path:
    """Extract the largest SquashFS filesystem and return its root folder."""
    offsets = find_squashfs(firmware.read_bytes())
    if not offsets:
        raise UnpackError(
            "No SquashFS 4.0 filesystem found. The file may be incomplete, encrypted "
            "or in a format FirmLab does not support."
        )
    destination.mkdir(parents=True, exist_ok=True)
    root = destination / "rootfs"
    command = [
        "unsquashfs", "-no-progress", "-no-xattrs",
        "-offset", str(offsets[0]), "-dest", str(root), str(firmware.resolve()),
    ]
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, errors="replace",
            timeout=EXTRACT_TIMEOUT_SECONDS,
        )
    except FileNotFoundError as error:
        raise UnpackError("unsquashfs is missing. Install squashfs-tools.") from error
    except subprocess.TimeoutExpired as error:
        raise UnpackError("Extraction took too long and was stopped.") from error
    # Exit code 2 is fine: only root can create device files, so those are
    # skipped. Exit code 1 means a file is damaged. Stop then, because a report
    # with files missing would look complete.
    if "No space left on device" in result.stderr:
        raise UnpackError("This computer ran out of temporary disk space while unpacking.")
    if result.returncode not in (0, 2) or not root.is_dir():
        raise UnpackError("The filesystem is damaged or incomplete, so it was not scanned.")
    # Some firmware files are not readable by normal users. Allow reading our
    # copy, so that none are skipped. chmod -R does not follow symlinks.
    subprocess.run(["chmod", "-R", "u+rwX", str(root)], check=True)
    return root
