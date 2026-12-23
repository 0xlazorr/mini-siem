"""Normalized Event dataclass and thread-safe SQLite event store."""

import sqlite3
import threading
import time
from dataclasses import dataclass

ALLOWED_GROUP_COLUMNS = frozenset({"src_ip", "user", "host", "source", "event_type"})


@dataclass
class Event:
    ts: float
    host: str
    source: str
    severity: str
    event_type: str
    user: str
    src_ip: str
    message: str
    raw: str


class EventStore:
    def __init__(self, db_path: str = ":memory:") -> None:
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    host TEXT NOT NULL,
                    source TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    user TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    message TEXT NOT NULL,
                    raw TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
                CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
                CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
                """
            )

    def insert(self, event: Event) -> None:
        self.insert_many([event])

    def insert_many(self, events: list[Event]) -> None:
        with self._lock:
            self.conn.executemany(
                """
                INSERT INTO events (ts, host, source, severity, event_type, user, src_ip, message, raw)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (e.ts, e.host, e.source, e.severity, e.event_type, e.user, e.src_ip, e.message, e.raw)
                    for e in events
                ],
            )
            self.conn.commit()

    def query(
        self,
        event_type: str | None = None,
        src_ip: str | None = None,
        user: str | None = None,
        host: str | None = None,
        since_ts: float | None = None,
        until_ts: float | None = None,
        search_text: str | None = None,
        limit: int = 100,
    ) -> list[dict]:
        clauses: list[str] = []
        params: list[object] = []
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if src_ip:
            clauses.append("src_ip = ?")
            params.append(src_ip)
        if user:
            clauses.append("user = ?")
            params.append(user)
        if host:
            clauses.append("host = ?")
            params.append(host)
        if since_ts is not None:
            clauses.append("ts >= ?")
            params.append(since_ts)
        if until_ts is not None:
            clauses.append("ts <= ?")
            params.append(until_ts)
        if search_text:
            clauses.append("raw LIKE ?")
            params.append(f"%{search_text}%")

        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT * FROM events {where} ORDER BY ts DESC LIMIT ?"
        params.append(max(1, min(int(limit), 10000)))
        with self._lock:
            return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def aggregate_window(
        self,
        event_type: str,
        group_col: str,
        since_ts: float,
        threshold: int,
    ) -> list[tuple[str, int]]:
        if group_col not in ALLOWED_GROUP_COLUMNS:
            raise ValueError(f"Disallowed group_by column: {group_col}")
        with self._lock:
            rows = self.conn.execute(
                f"""
                SELECT {group_col} AS key, COUNT(*) AS cnt
                FROM events
                WHERE event_type = ? AND ts >= ? AND {group_col} != ''
                GROUP BY {group_col}
                HAVING cnt >= ?
                """,
                (event_type, since_ts, threshold),
            ).fetchall()
            return [(str(r["key"]), int(r["cnt"])) for r in rows]

    def prune_older_than(self, retention_seconds: float, now: float | None = None) -> int:
        ts = time.time() if now is None else now
        cutoff = ts - retention_seconds
        with self._lock:
            cur = self.conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
            self.conn.commit()
            return cur.rowcount
