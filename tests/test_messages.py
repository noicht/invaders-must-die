"""Tests for notification message formatting."""

from conftest import T0

from imd.models import Event, EventKind
from imd.notify.messages import format_event as fmt


def make_event(**kwargs) -> Event:
    defaults = dict(
        kind=EventKind.NEW_DEVICE,
        mac="3c:22:fb:00:00:01",
        ip="192.168.0.10",
        hostname=None,
        vendor=None,
        ts=T0,
    )
    defaults.update(kwargs)
    return Event(**defaults)


def test_format_event_full():
    text = fmt(make_event(vendor="Espressif Inc.", hostname="device.local"), "wlan0")
    assert text.splitlines() == [
        "[invaders-must-die] New device on wlan0",
        "MAC: 3c:22:fb:00:00:01",
        "IP: 192.168.0.10",
        "Hostname: device.local",
        "Vendor: Espressif Inc.",
        "Seen: 2026-12-07 04:00:00 UTC",
    ]


def test_format_event_missing_values():
    text = fmt(make_event(ip=None), "wlan0")
    assert "IP: unknown" in text
    assert "Hostname: unknown" in text
    assert "Vendor: unknown" in text


def test_format_event_randomized_mac_vendor():
    text = fmt(make_event(mac="0e:9d:bc:21:92:4e"), "wlan0")
    assert "Vendor: unknown (randomized/private MAC)" in text


def test_format_event_titles():
    assert "Device returned on wlan0" in fmt(make_event(kind=EventKind.DEVICE_RETURNED), "wlan0")
    assert "Device absent on wlan0" in fmt(make_event(kind=EventKind.DEVICE_ABSENT), "wlan0")
    assert "Device learned on wlan0" in fmt(make_event(kind=EventKind.DEVICE_LEARNED), "wlan0")


def test_format_event_naive_ts_treated_as_utc():
    from datetime import datetime

    naive = datetime(2026, 12, 7, 4, 0, 0)  # no tzinfo
    text = fmt(make_event(ts=naive), "wlan0")
    assert "Seen: 2026-12-07 04:00:00 UTC" in text
