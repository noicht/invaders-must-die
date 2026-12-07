"""Tests for the SQLite store."""

import sqlite3
from datetime import timedelta

from conftest import T0

from imd.models import Device, Event, EventKind
from imd.store import Store


def make_device(mac="3c:22:fb:00:00:01", **kwargs) -> Device:
    defaults = dict(
        mac=mac,
        ip="192.168.0.10",
        hostname=None,
        vendor="Test Vendor",
        first_seen=T0,
        last_seen=T0,
        present=True,
        learned=False,
    )
    defaults.update(kwargs)
    return Device(**defaults)


def make_event(mac="3c:22:fb:00:00:01", kind=EventKind.NEW_DEVICE, ts=T0) -> Event:
    return Event(kind=kind, mac=mac, ip="192.168.0.10", hostname=None, vendor="Test Vendor", ts=ts)


def test_device_roundtrip(store: Store):
    device = make_device()
    store.upsert_device(device)
    loaded = store.get_device(device.mac)
    assert loaded == device
    assert store.get_device("aa:bb:cc:dd:ee:ff") is None


def test_list_devices_order(store: Store):
    later = T0 + timedelta(seconds=60)
    store.upsert_device(make_device("3c:22:fb:00:00:02", first_seen=later, last_seen=later))
    store.upsert_device(make_device("3c:22:fb:00:00:01", first_seen=T0, last_seen=T0))
    devices = store.list_devices()
    assert [d.mac for d in devices] == ["3c:22:fb:00:00:01", "3c:22:fb:00:00:02"]


def test_upsert_updates(store: Store):
    store.upsert_device(make_device())
    store.upsert_device(
        make_device(present=False, learned=True, last_seen=T0 + timedelta(seconds=30))
    )
    loaded = store.get_device("3c:22:fb:00:00:01")
    assert loaded.present is False
    assert loaded.learned is True


def test_forget(store: Store):
    store.upsert_device(make_device())
    assert store.forget("3C-22-FB-00-00-01") is True  # normalized input accepted
    assert store.get_device("3c:22:fb:00:00:01") is None
    assert store.forget("3c:22:fb:00:00:01") is False


def test_meta(store: Store):
    assert store.get_meta("missing") is None
    store.set_meta("k", "v1")
    assert store.get_meta("k") == "v1"
    store.set_meta("k", "v2")
    assert store.get_meta("k") == "v2"


def test_events_pending_and_mark(store: Store):
    e1 = make_event(kind=EventKind.NEW_DEVICE)
    e2 = make_event(
        mac="3c:22:fb:00:00:02", kind=EventKind.DEVICE_ABSENT, ts=T0 + timedelta(seconds=5)
    )
    e3 = make_event(mac="3c:22:fb:00:00:03", kind=EventKind.DEVICE_LEARNED)
    id1 = store.add_event(e1, notify=True)
    id2 = store.add_event(e2, notify=True)
    store.add_event(e3, notify=False)

    pending = store.pending_notifications(10)
    assert [i for i, _ in pending] == [id1, id2]
    assert pending[0][1].kind == EventKind.NEW_DEVICE
    assert pending[0][1].ts == T0

    store.mark_notified(id1)
    pending = store.pending_notifications(10)
    assert [i for i, _ in pending] == [id2]

    # limit respected, oldest first
    store.mark_notified(id2)
    id4 = store.add_event(e1, notify=True)
    id5 = store.add_event(e2, notify=True)
    assert [i for i, _ in store.pending_notifications(1)] == [id4]
    assert [i for i, _ in store.pending_notifications(10)] == [id4, id5]


def test_data_survives_reopen(tmp_path):
    path = str(tmp_path / "persist.sqlite3")
    s1 = Store(path)
    s1.upsert_device(make_device())
    s1.set_meta("anchor", "2026-01-01T00:00:00+00:00")
    s1.add_event(make_event(), notify=True)
    s1.close()

    s2 = Store(path)
    try:
        assert s2.get_device("3c:22:fb:00:00:01") is not None
        assert s2.get_meta("anchor") == "2026-01-01T00:00:00+00:00"
        assert len(s2.pending_notifications(10)) == 1
    finally:
        s2.close()


def test_schema_user_version(store: Store):
    row = store._conn.execute("PRAGMA user_version").fetchone()
    assert row[0] == 1


def test_events_notify_column_values(store: Store):
    store.add_event(make_event(), notify=True)
    store.add_event(make_event(), notify=False)
    conn = sqlite3.connect(store.path)
    try:
        rows = conn.execute("SELECT notify FROM events ORDER BY id").fetchall()
    finally:
        conn.close()
    assert [r[0] for r in rows] == ["pending", "none"]
