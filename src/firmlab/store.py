"""Save scans and cached inspection results in SQLite."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3

# Raise this when inspect_binary changes, so old cached results are not reused.
INSPECTION_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS binaries (
    sha256  TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    info    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id              INTEGER PRIMARY KEY,
    name            TEXT NOT NULL,
    sha256          TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    elapsed_seconds REAL NOT NULL,
    inspected       INTEGER NOT NULL,
    reused          INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_files (
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    path    TEXT NOT NULL,
    sha256  TEXT NOT NULL REFERENCES binaries(sha256),
    PRIMARY KEY (scan_id, path)
);
"""


class Store:
    """Opens a short-lived connection per call, so web threads never share one."""

    def __init__(self, path: Path):
        self.path = Path(path)
        with closing(self._connect()) as db:
            db.executescript(SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        return db

    def cached_hashes(self) -> set[str]:
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT sha256 FROM binaries WHERE version = ?", (INSPECTION_VERSION,)
            )
            return {row["sha256"] for row in rows}

    def save_scan(self, name: str, sha256: str, elapsed: float,
                  files: dict[str, str], new_results: dict[str, dict]) -> int:
        """Save one scan. `files` maps path to hash, `new_results` maps hash to info."""
        # "with db" makes this a transaction: everything is saved, or nothing is.
        with closing(self._connect()) as db, db:
            db.executemany(
                "INSERT INTO binaries (sha256, version, info) VALUES (?, ?, ?) "
                "ON CONFLICT (sha256) DO UPDATE SET version = excluded.version, info = excluded.info",
                [(digest, INSPECTION_VERSION, json.dumps(info))
                 for digest, info in new_results.items()],
            )
            unique = len(set(files.values()))
            scan_id = db.execute(
                "INSERT INTO scans (name, sha256, elapsed_seconds, inspected, reused) "
                "VALUES (?, ?, ?, ?, ?)",
                (name, sha256, elapsed, len(new_results), unique - len(new_results)),
            ).lastrowid
            db.executemany(
                "INSERT INTO scan_files (scan_id, path, sha256) VALUES (?, ?, ?)",
                [(scan_id, path, digest) for path, digest in files.items()],
            )
        return scan_id

    def list_scans(self) -> list[dict]:
        with closing(self._connect()) as db:
            return [dict(row) for row in db.execute("SELECT * FROM scans ORDER BY id DESC")]

    def get_scan(self, scan_id: int) -> dict | None:
        with closing(self._connect()) as db:
            row = db.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            return dict(row) if row else None

    def get_files(self, scan_id: int) -> list[dict]:
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT f.path, f.sha256, b.info FROM scan_files f "
                "JOIN binaries b ON b.sha256 = f.sha256 WHERE f.scan_id = ?", (scan_id,)
            )
            return [{"path": row["path"], "sha256": row["sha256"], **json.loads(row["info"])}
                    for row in rows]
