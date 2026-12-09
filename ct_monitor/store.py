"""SQLite store: de-duplicates alerts per (domain, brand) and keeps source cursors."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from ct_monitor.models import CertRecord, Match

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    domain TEXT NOT NULL,
    brand TEXT NOT NULL,
    technique TEXT NOT NULL,
    score INTEGER NOT NULL,
    source TEXT,
    fingerprint TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    hits INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (domain, brand)
);
CREATE TABLE IF NOT EXISTS state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str | Path) -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path))
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)

    def record(self, match: Match, cert: CertRecord) -> bool:
        """Store a match; return True only the first time this (domain, brand) is seen."""
        now = _now()
        with self.conn:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO alerts (domain, brand, technique, score, source, fingerprint,"
                " first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (match.domain, match.brand, match.technique, match.score,
                 cert.source, cert.fingerprint, now, now),
            )
            if cur.rowcount == 1:
                return True
            self.conn.execute(
                "UPDATE alerts SET last_seen = ?, hits = hits + 1 WHERE domain = ? AND brand = ?",
                (now, match.domain, match.brand),
            )
        return False

    def get_state(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM state WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def set_state(self, key: str, value: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO state (key, value) VALUES (?, ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def close(self) -> None:
        self.conn.close()
