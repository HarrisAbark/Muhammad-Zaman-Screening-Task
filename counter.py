"""SQLite-backed atomic sequence counter.

Provides a monotonically incrementing per-day counter used to build the
``packet_id`` suffix (``NNN``).  SQLite's ``BEGIN IMMEDIATE`` transaction
acquires a write lock, serialising concurrent executions so that no two
invocations can ever receive the same ``NNN`` for a given date.

The counter is keyed by ``YYYYMMDD`` so that the sequence resets at the
start of each UTC day, matching the ``BAP-YYYYMMDD-NNN`` id format.
"""

from __future__ import annotations

import sqlite3
from threading import local

# Thread-local storage so each thread keeps its own connection.
_local = local()


class CounterError(Exception):
    """Raised when the sequence cannot be allocated."""


def _get_connection(db_path: str) -> sqlite3.Connection:
    """Return a thread-local SQLite connection, creating it if needed."""
    conn = getattr(_local, "conn", None)
    stored_path = getattr(_local, "db_path", None)
    if conn is not None and stored_path == db_path:
        return conn

    conn = sqlite3.connect(db_path, timeout=30.0, isolation_level=None)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS packet_sequence (
            date TEXT PRIMARY KEY,
            seq  INTEGER NOT NULL
        )
        """
    )
    _local.conn = conn
    _local.db_path = db_path
    return conn


def next_sequence(db_path: str, date_key: str) -> int:
    """Atomically allocate and return the next sequence number for *date_key*.

    Uses ``BEGIN IMMEDIATE`` so the write lock is acquired immediately,
    guaranteeing that overlapping processes/threads receive distinct,
    gap-free sequence numbers.

    Args:
        db_path: Path to the SQLite database file.
        date_key: The ``YYYYMMDD`` date key the sequence is scoped to.

    Returns:
        The next sequence number (starting at 1).
    """
    conn = _get_connection(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        # Upsert: insert with seq=1 if absent, otherwise increment.
        conn.execute(
            """
            INSERT INTO packet_sequence (date, seq)
            VALUES (?, 1)
            ON CONFLICT(date) DO UPDATE SET seq = seq + 1
            """,
            (date_key,),
        )
        row = conn.execute(
            "SELECT seq FROM packet_sequence WHERE date = ?", (date_key,)
        ).fetchone()
        conn.execute("COMMIT")
    except sqlite3.DatabaseError as exc:
        conn.execute("ROLLBACK")
        raise CounterError(
            f"Failed to allocate sequence for {date_key}: {exc}"
        ) from exc

    if row is None:  # pragma: no cover - defensive; row must exist after upsert
        raise CounterError("Sequence row missing after upsert.")
    return int(row[0])