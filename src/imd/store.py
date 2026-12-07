"""SQLite persistence for the device baseline and the event/notification queue."""

import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from .models import Device, Event, EventKind, normalize_mac

_SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    ip TEXT,
    hostname TEXT,
    vendor TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    present INTEGER NOT NULL DEFAULT 1,
    learned INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    kind TEXT NOT NULL,
    mac TEXT NOT NULL,
    ip TEXT,
    hostname TEXT,
    vendor TEXT,
    notify TEXT NOT NULL DEFAULT 'none' CHECK (notify IN ('none', 'pending', 'sent'))
);
CREATE INDEX IF NOT EXISTS idx_events_notify ON events(notify);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def _fmt_ts(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat(timespec="seconds")


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value)


class Store:
    """SQLite-backed store. Timestamps are ISO-8601 UTC text at seconds precision."""

    def __init__(self, path: str):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        # isolation_level=None -> autocommit; transactions are explicit via transaction().
        self._conn = sqlite3.connect(self.path, isolation_level=None, timeout=10)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(_SCHEMA)
        version = self._conn.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            self._conn.execute("PRAGMA user_version = 1")

    @contextmanager
    def transaction(self):
        """Run a block inside BEGIN IMMEDIATE ... COMMIT (ROLLBACK on error)."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            yield self
        except BaseException:
            self._conn.execute("ROLLBACK")
            raise
        else:
            self._conn.execute("COMMIT")

    def get_device(self, mac: str) -> Device | None:
        row = self._conn.execute(
            "SELECT * FROM devices WHERE mac = ?", (normalize_mac(mac),)
        ).fetchone()
        return self._row_to_device(row) if row else None

    def list_devices(self) -> list[Device]:
        rows = self._conn.execute("SELECT * FROM devices ORDER BY first_seen, mac").fetchall()
        return [self._row_to_device(r) for r in rows]

    def upsert_device(self, device: Device) -> None:
        self._conn.execute(
            """
            INSERT INTO devices
                (mac, ip, hostname, vendor, first_seen, last_seen, present, learned)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(mac) DO UPDATE SET
                ip = excluded.ip,
                hostname = excluded.hostname,
                vendor = excluded.vendor,
                first_seen = excluded.first_seen,
                last_seen = excluded.last_seen,
                present = excluded.present,
                learned = excluded.learned
            """,
            (
                normalize_mac(device.mac),
                device.ip,
                device.hostname,
                device.vendor,
                _fmt_ts(device.first_seen),
                _fmt_ts(device.last_seen),
                int(device.present),
                int(device.learned),
            ),
        )

    def forget(self, mac: str) -> bool:
        """Delete a device row. Events are kept as an audit trail."""
        cur = self._conn.execute("DELETE FROM devices WHERE mac = ?", (normalize_mac(mac),))
        return cur.rowcount > 0

    def add_event(self, event: Event, *, notify: bool) -> int:
        """Record an event; returns its row id. notify=True queues it for sending."""
        cur = self._conn.execute(
            """
            INSERT INTO events (ts, kind, mac, ip, hostname, vendor, notify)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                _fmt_ts(event.ts),
                event.kind.value,
                normalize_mac(event.mac),
                event.ip,
                event.hostname,
                event.vendor,
                "pending" if notify else "none",
            ),
        )
        return int(cur.lastrowid)

    def pending_notifications(self, limit: int) -> list[tuple[int, Event]]:
        """Oldest first: (event row id, Event) pairs still waiting to be sent."""
        rows = self._conn.execute(
            "SELECT id, ts, kind, mac, ip, hostname, vendor FROM events "
            "WHERE notify = 'pending' ORDER BY id LIMIT ?",
            (limit,),
        ).fetchall()
        result = []
        for row in rows:
            event = Event(
                kind=EventKind(row["kind"]),
                mac=row["mac"],
                ip=row["ip"],
                hostname=row["hostname"],
                vendor=row["vendor"],
                ts=_parse_ts(row["ts"]),
            )
            result.append((int(row["id"]), event))
        return result

    def mark_notified(self, event_id: int) -> None:
        self._conn.execute("UPDATE events SET notify = 'sent' WHERE id = ?", (event_id,))

    def get_meta(self, key: str) -> str | None:
        row = self._conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def set_meta(self, key: str, value: str) -> None:
        self._conn.execute(
            "INSERT INTO meta (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    @staticmethod
    def _row_to_device(row: sqlite3.Row) -> Device:
        return Device(
            mac=row["mac"],
            ip=row["ip"],
            hostname=row["hostname"],
            vendor=row["vendor"],
            first_seen=_parse_ts(row["first_seen"]),
            last_seen=_parse_ts(row["last_seen"]),
            present=bool(row["present"]),
            learned=bool(row["learned"]),
        )

    def close(self) -> None:
        self._conn.close()
