"""Run a full scan: unpack, find programs, inspect the new ones, save."""

from concurrent.futures import ProcessPoolExecutor
import multiprocessing
import os
from pathlib import Path
import tempfile
import time

from firmlab.inspection import inspect_binary, sha256_file
from firmlab.scoring import score_binary, summarize
from firmlab.store import Store
from firmlab.unpack import unpack_firmware

ELF_MAGIC = b"\x7fELF"
ET_REL = 1


def is_program_or_library(path: Path) -> bool:
    """True for ELF files other than object files such as kernel modules."""
    with path.open("rb") as stream:
        header = stream.read(18)
    if len(header) < 18 or header[:4] != ELF_MAGIC:
        return False
    byte_order = "big" if header[5] == 2 else "little"
    return int.from_bytes(header[16:18], byte_order) != ET_REL


def find_binaries(root: Path) -> list[Path]:
    """List binaries under root, never following links that could lead outside it."""
    found = []
    for folder, _, names in os.walk(root, followlinks=False):
        for name in names:
            path = Path(folder, name)
            if path.is_symlink() or not path.is_file():
                continue
            if is_program_or_library(path):
                found.append(path)
    return sorted(found)


def inspect_or_error(path: Path) -> dict:
    """Inspect one file in a worker process. A damaged file becomes an error entry."""
    try:
        return inspect_binary(path)
    except ValueError as error:
        return {"error": str(error)}


def inspect_all(paths: list[Path], workers: int | None = None) -> list[dict]:
    workers = min(workers or os.cpu_count() or 1, len(paths))
    if workers <= 1:
        return [inspect_or_error(path) for path in paths]
    # Parsing is CPU work, so threads would wait on Python's global lock.
    # "spawn" starts clean processes, which is safe from the threaded web server.
    context = multiprocessing.get_context("spawn")
    with ProcessPoolExecutor(workers, mp_context=context) as pool:
        return list(pool.map(inspect_or_error, paths, chunksize=4))


def scan_firmware(firmware: Path, store: Store, name: str | None = None,
                  workers: int | None = None) -> int:
    """Scan one firmware image and return the ID of the saved scan."""
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="firmlab-") as folder:
        root = unpack_firmware(firmware, Path(folder))
        files = {}
        path_by_hash = {}
        for path in find_binaries(root):
            digest = sha256_file(path)
            # Names come from the firmware and may not be valid text.
            shown = os.fsencode(path.relative_to(root)).decode("utf-8", "backslashreplace")
            files[shown] = digest
            path_by_hash.setdefault(digest, path)

        cached = store.cached_hashes()
        new = {digest: path for digest, path in path_by_hash.items() if digest not in cached}
        results = dict(zip(new, inspect_all(list(new.values()), workers)))
    elapsed = time.perf_counter() - started
    return store.save_scan(name or firmware.name, sha256_file(firmware), elapsed, files, results)


def load_scan(store: Store, scan_id: int) -> dict | None:
    """Load a saved scan with scores, riskiest files first."""
    scan = store.get_scan(scan_id)
    if scan is None:
        return None
    files, errors = [], []
    for info in store.get_files(scan_id):
        if "error" in info:
            errors.append(info)
        else:
            files.append({**info, **score_binary(info)})
    # Many files share a score, so more risky functions come first within a tie.
    files.sort(key=lambda item: (-item["score"], -len(item["risky_functions"]), item["path"]))
    return {**scan, "summary": summarize(files), "files": files, "errors": errors}
