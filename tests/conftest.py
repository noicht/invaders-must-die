"""Shared fixtures and fakes for the imd test suite."""

from datetime import UTC, datetime, timedelta

import pytest

from imd.detector import DeviceDetector
from imd.models import EventKind, Observation
from imd.notify import NotifyError
from imd.runner import Runner
from imd.store import Store

T0 = datetime(2026, 12, 7, 4, 0, 0, tzinfo=UTC)

DEV1 = "3c:22:fb:00:00:01"
DEV2 = "3c:22:fb:00:00:02"
DEV3 = "3c:22:fb:00:00:03"
OWN_MAC = "b8:27:eb:11:22:33"


def obs(
    mac: str, ip: str | None = "192.168.0.10", fresh: bool = True, source: str = "fake"
) -> Observation:
    return Observation(mac=mac, ip=ip, fresh=fresh, source=source)


class Clock:
    """Mutable fixed clock for deterministic tests."""

    def __init__(self, start: datetime = T0):
        self.t = start

    def __call__(self) -> datetime:
        return self.t

    def advance(self, **kwargs) -> None:
        self.t += timedelta(**kwargs)


class FakeSource:
    """NeighborSource returning canned observations (or raising)."""

    name = "fake"

    def __init__(self, observations=None, error=None):
        self.observations = list(observations or [])
        self.error = error
        self.calls = 0

    def observe(self):
        self.calls += 1
        if self.error is not None:
            raise self.error
        return list(self.observations)

    def set_observations(self, observations) -> None:
        self.observations = list(observations)


class FakeNotifier:
    """Captures sent texts; can be told to fail a number of times first."""

    def __init__(self, fail_times: int = 0):
        self.sent: list[str] = []
        self.fail_times = fail_times
        self.always_fail = False

    def send(self, text: str) -> None:
        if self.always_fail or self.fail_times > 0:
            if self.fail_times > 0:
                self.fail_times -= 1
            raise NotifyError("fake notifier failure")
        self.sent.append(text)


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "imd.sqlite3"))
    yield s
    s.close()


def make_runner(
    store: Store,
    sources,
    notifier,
    clock: Clock,
    *,
    absent_after: timedelta = timedelta(seconds=900),
    learning_until: datetime | None = None,
    notify_kinds=(EventKind.NEW_DEVICE,),
    ignore_macs=(),
    vendor_lookup=None,
    hostname_lookup=None,
    max_notifications_per_cycle: int = 20,
) -> Runner:
    detector = DeviceDetector(
        store,
        list(sources),
        absent_after=absent_after,
        learning_until=learning_until,
        vendor_lookup=vendor_lookup if vendor_lookup is not None else (lambda mac: None),
        hostname_lookup=hostname_lookup,
        ignore_macs=ignore_macs,
    )
    return Runner(
        store,
        [detector],
        notifier,
        interface="wlan0",
        poll_interval=30.0,
        notify_kinds=notify_kinds,
        learning_until=learning_until,
        clock=clock,
        max_notifications_per_cycle=max_notifications_per_cycle,
    )


def event_kinds(events) -> list[EventKind]:
    return [e.kind for e in events]
