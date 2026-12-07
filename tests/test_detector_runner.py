"""End-to-end detector+runner behavior tests (FakeSource/FakeNotifier/Clock)."""

import sqlite3
from datetime import timedelta

from conftest import (
    DEV1,
    DEV2,
    DEV3,
    OWN_MAC,
    T0,
    Clock,
    FakeNotifier,
    FakeSource,
    event_kinds,
    make_runner,
    obs,
)

from imd.discovery.base import DiscoveryError
from imd.models import EventKind


def test_new_device_alerts_once(store):
    source = FakeSource([obs(DEV1, "192.168.0.10")])
    notifier = FakeNotifier()
    runner = make_runner(
        store, [source], notifier, Clock(), vendor_lookup=lambda mac: "Test Vendor"
    )

    events = runner.run_once()
    assert event_kinds(events) == [EventKind.NEW_DEVICE]

    device = store.get_device(DEV1)
    assert device is not None
    assert device.ip == "192.168.0.10"
    assert device.vendor == "Test Vendor"
    assert device.present is True

    assert len(notifier.sent) == 1
    assert DEV1 in notifier.sent[0]
    assert "192.168.0.10" in notifier.sent[0]
    assert "[invaders-must-die] New device on wlan0" in notifier.sent[0]

    # The device is now known: repeated polls stay quiet.
    assert runner.run_once() == []
    assert runner.run_once() == []
    assert len(notifier.sent) == 1


def test_known_device_no_events(store):
    source = FakeSource([obs(DEV1)])
    notifier = FakeNotifier()
    runner = make_runner(store, [source], notifier, Clock())
    runner.run_once()
    for _ in range(3):
        assert runner.run_once() == []
    assert len(notifier.sent) == 1


def test_learning_window(store):
    clock = Clock()
    learning_until = clock() + timedelta(minutes=15)
    source = FakeSource()
    notifier = FakeNotifier()
    runner = make_runner(store, [source], notifier, clock, learning_until=learning_until)

    source.set_observations([obs(DEV1), obs(DEV2)])
    events = runner.run_once()
    assert event_kinds(events) == [EventKind.DEVICE_LEARNED, EventKind.DEVICE_LEARNED]
    assert store.get_device(DEV1).learned is True
    assert store.get_device(DEV2).learned is True
    assert notifier.sent == []  # learning never notifies

    # Same MACs after the window: already in baseline, still quiet.
    clock.advance(minutes=16)
    source.set_observations([obs(DEV1), obs(DEV2), obs(DEV3)])
    events = runner.run_once()
    assert event_kinds(events) == [EventKind.NEW_DEVICE]
    assert DEV3 in notifier.sent[0]

    # DEVICE_LEARNED rows exist but were never queued for notification.
    conn = sqlite3.connect(store.path)
    try:
        rows = conn.execute("SELECT kind, notify FROM events ORDER BY id").fetchall()
    finally:
        conn.close()
    learned = [r for r in rows if r[0] == "device_learned"]
    assert len(learned) == 2
    assert all(r[1] == "none" for r in learned)


def test_absent_then_returned(store):
    clock = Clock()
    source = FakeSource([obs(DEV1)])
    notifier = FakeNotifier()
    runner = make_runner(store, [source], notifier, clock, absent_after=timedelta(seconds=100))

    runner.run_once()  # T0: fresh
    source.set_observations([])

    clock.advance(seconds=50)
    assert runner.run_once() == []  # not yet absent

    clock.advance(seconds=60)  # T0+110 > absent_after
    events = runner.run_once()
    assert event_kinds(events) == [EventKind.DEVICE_ABSENT]
    assert store.get_device(DEV1).present is False

    # Absence is not repeated on later polls.
    assert runner.run_once() == []
    assert runner.run_once() == []

    # Fresh sighting again -> DEVICE_RETURNED.
    source.set_observations([obs(DEV1)])
    events = runner.run_once()
    assert event_kinds(events) == [EventKind.DEVICE_RETURNED]
    assert store.get_device(DEV1).present is True


def test_stale_observation_does_not_refresh(store):
    clock = Clock()
    source = FakeSource([obs(DEV1, fresh=True)])
    runner = make_runner(
        store, [source], FakeNotifier(), clock, absent_after=timedelta(seconds=100)
    )

    runner.run_once()  # T0
    clock.advance(seconds=60)
    source.set_observations([obs(DEV1, fresh=False)])
    runner.run_once()  # T0+60: stale -> last_seen must stay T0
    assert store.get_device(DEV1).last_seen == T0

    clock.advance(seconds=50)  # T0+110
    source.set_observations([obs(DEV1, fresh=False)])
    events = runner.run_once()
    # A stale sighting does not count as presence: still declared absent.
    assert event_kinds(events) == [EventKind.DEVICE_ABSENT]


def test_restart_grace_period(store):
    clock = Clock()
    source = FakeSource([obs(DEV1)])
    runner1 = make_runner(
        store, [source], FakeNotifier(), clock, absent_after=timedelta(seconds=100)
    )
    runner1.run_once()  # T0
    source.set_observations([])

    # Simulate a daemon restart at T0+150: a fresh detector gets a fresh
    # _started_at, so the device gets a full window before it can be absent.
    clock.advance(seconds=150)
    runner2 = make_runner(
        store, [FakeSource([])], FakeNotifier(), clock, absent_after=timedelta(seconds=100)
    )
    assert runner2.run_once() == []

    clock.advance(seconds=101)
    events = runner2.run_once()
    assert event_kinds(events) == [EventKind.DEVICE_ABSENT]


def test_absent_returned_not_notified_by_default(store):
    clock = Clock()
    source = FakeSource([obs(DEV1)])
    notifier = FakeNotifier()
    runner = make_runner(store, [source], notifier, clock, absent_after=timedelta(seconds=100))
    runner.run_once()
    source.set_observations([])
    clock.advance(seconds=101)
    runner.run_once()  # DEVICE_ABSENT (not notified)
    source.set_observations([obs(DEV1)])
    runner.run_once()  # DEVICE_RETURNED (not notified)

    assert len(notifier.sent) == 1  # only the initial NEW_DEVICE message
    conn = sqlite3.connect(store.path)
    try:
        rows = conn.execute("SELECT kind, notify FROM events ORDER BY id").fetchall()
    finally:
        conn.close()
    by_kind = {kind: notify for kind, notify in rows}
    assert by_kind["new_device"] == "sent"
    assert by_kind["device_absent"] == "none"
    assert by_kind["device_returned"] == "none"


def test_notification_retry(store):
    source = FakeSource([obs(DEV1)])
    notifier = FakeNotifier(fail_times=1)  # first send fails
    runner = make_runner(store, [source], notifier, Clock())

    events = runner.run_once()  # must not raise
    assert event_kinds(events) == [EventKind.NEW_DEVICE]
    assert notifier.sent == []
    assert len(store.pending_notifications(10)) == 1

    runner.run_once()  # device now known; flush retries the pending event
    assert len(notifier.sent) == 1
    assert DEV1 in notifier.sent[0]
    assert store.pending_notifications(10) == []


def test_notification_cap_per_cycle(store):
    macs = [f"3c:22:fb:00:00:{i:02x}" for i in range(25)]
    source = FakeSource([obs(m, f"192.168.0.{10 + i}") for i, m in enumerate(macs)])
    notifier = FakeNotifier()
    runner = make_runner(store, [source], notifier, Clock(), max_notifications_per_cycle=20)

    runner.run_once()
    assert len(notifier.sent) == 20
    assert len(store.pending_notifications(100)) == 5

    runner.run_once()  # no new events; the remaining 5 are flushed
    assert len(notifier.sent) == 25
    assert store.pending_notifications(100) == []


def test_all_sources_failing_skips_absence(store):
    clock = Clock()
    source = FakeSource([obs(DEV1)])
    runner = make_runner(store, [source], FakeNotifier(), clock, absent_after=timedelta(seconds=10))
    runner.run_once()  # T0

    source.error = DiscoveryError("source down")
    clock.advance(seconds=100)
    assert runner.run_once() == []
    # A blind sensor must not declare devices absent.
    assert store.get_device(DEV1).present is True


def test_partial_source_failure_still_polls(store):
    good = FakeSource([obs(DEV1)])
    bad = FakeSource(error=DiscoveryError("down"))
    runner = make_runner(store, [bad, good], FakeNotifier(), Clock())
    events = runner.run_once()
    assert event_kinds(events) == [EventKind.NEW_DEVICE]
    assert good.calls == 1 and bad.calls == 1


def test_ignore_macs_never_enter_baseline(store):
    source = FakeSource([obs(OWN_MAC, "192.168.0.1"), obs(DEV1)])
    runner = make_runner(store, [source], FakeNotifier(), Clock(), ignore_macs={OWN_MAC})
    events = runner.run_once()
    assert store.get_device(OWN_MAC) is None
    assert [e.mac for e in events] == [DEV1]


def test_no_sources_is_blind(store):
    runner = make_runner(store, [], FakeNotifier(), Clock())
    assert runner.run_once() == []
