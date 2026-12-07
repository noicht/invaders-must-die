"""Tests for the passive ARP source (record() logic + scapy packet path)."""

import logging
import os

import pytest
from conftest import DEV1, OWN_MAC

from imd.discovery.base import DiscoveryError
from imd.discovery.passive import PassiveArpSource


def test_record_filters_invalid_and_special_macs():
    source = PassiveArpSource("wlan0", own_mac=OWN_MAC)
    source.record(OWN_MAC, "192.168.0.1")  # own MAC -> dropped
    source.record("ff:ff:ff:ff:ff:ff", "192.168.0.1")  # broadcast
    source.record("01:00:5e:00:00:01", "192.168.0.1")  # multicast
    source.record("00:00:00:00:00:00", "0.0.0.0")  # all-zero
    source.record("not-a-mac", "192.168.0.1")  # invalid
    source.record(None, "192.168.0.1")  # missing
    assert source.observe() == []


def test_record_ip_handling_and_drain():
    source = PassiveArpSource("wlan0")
    source.record(DEV1, "0.0.0.0")  # ARP probe -> ip None
    obs = source.observe()
    assert len(obs) == 1
    assert obs[0].mac == DEV1
    assert obs[0].ip is None
    assert obs[0].fresh is True
    assert obs[0].source == "arp"
    assert source.observe() == []  # drained


def test_record_keeps_real_ip_over_probe():
    source = PassiveArpSource("wlan0")
    source.record(DEV1, "192.168.0.10")
    source.record(DEV1, "0.0.0.0")  # probe must not erase the real IP
    source.record(DEV1, None)
    obs = source.observe()
    assert obs[0].ip == "192.168.0.10"

    source.record(DEV1, "192.168.0.11")  # a newer real IP wins
    obs = source.observe()
    assert obs[0].ip == "192.168.0.11"


def test_record_pending_cap():
    source = PassiveArpSource("wlan0", max_pending=3)
    for i in range(5):
        source.record(f"3c:22:fb:00:00:{i:02x}", f"192.168.0.{i}")
    assert len(source.observe()) == 3


def test_own_mac_normalization():
    # own_mac given in a different notation still filters correctly.
    source = PassiveArpSource("wlan0", own_mac="B8-27-EB-11-22-33")
    source.record(OWN_MAC, "192.168.0.1")
    assert source.observe() == []


def test_on_packet_with_scapy():
    pytest.importorskip("scapy")
    from scapy.all import ARP, Ether

    source = PassiveArpSource("wlan0")
    pkt = Ether() / ARP(op=1, hwsrc=DEV1, psrc="192.168.0.10")
    source._on_packet(pkt)
    obs = source.observe()
    assert [o.mac for o in obs] == [DEV1]
    assert obs[0].ip == "192.168.0.10"

    # A non-ARP packet is ignored.
    source._on_packet(Ether() / b"payload")
    assert source.observe() == []


# --- sniffer lifecycle tests (fake sniffer, no real scapy/socket) ---


class _FakeThread:
    def __init__(self, alive: bool):
        self._alive = alive

    def is_alive(self) -> bool:
        return self._alive


class FakeSniffer:
    """Minimal AsyncSniffer stand-in.

    ready=True -> start() fires started_callback (success).
    ready=False + alive=False + exc -> capture thread "dies" with exc.
    ready=False + alive=True -> hangs until the start deadline.
    """

    def __init__(self, *, ready: bool, alive: bool = True, exc=None):
        self.ready = ready
        self.exception = exc
        self.thread = _FakeThread(alive=alive)
        self.ready_callback = None
        self.started = False
        self.stopped = False

    def start(self):
        self.started = True
        if self.ready and self.ready_callback is not None:
            self.ready_callback()

    def stop(self):
        self.stopped = True


class _FakePassive(PassiveArpSource):
    """PassiveArpSource whose _make_sniffer pops pre-built fakes."""

    def __init__(self, *args, sniffers=(), **kwargs):
        super().__init__(*args, **kwargs)
        self._sniffers = list(sniffers)

    def _make_sniffer(self, started_callback):
        sniffer = self._sniffers.pop(0)
        sniffer.ready_callback = started_callback
        return sniffer


def _fake_source(sniffers, **kwargs) -> _FakePassive:
    return _FakePassive("wlan0", sniffers=sniffers, **kwargs)


def test_start_success():
    good = FakeSniffer(ready=True)
    source = _fake_source([good])
    source.start()
    assert source._sniffer is good
    assert good.started
    source.stop()
    assert good.stopped
    assert source._wanted is False


def test_start_permission_error_is_cap_net_raw():
    bad = FakeSniffer(
        ready=False,
        alive=False,
        exc=PermissionError(1, "Operation not permitted"),
    )
    source = _fake_source([bad])
    with pytest.raises(DiscoveryError, match="CAP_NET_RAW"):
        source.start()
    assert bad.stopped  # best-effort cleanup ran


def test_start_oserror_surfaces_message():
    bad = FakeSniffer(ready=False, alive=False, exc=OSError("socket died"))
    source = _fake_source([bad])
    with pytest.raises(DiscoveryError, match="socket died"):
        source.start()


def test_start_timeout():
    hang = FakeSniffer(ready=False, alive=True)
    source = _fake_source([hang], start_timeout=0.2)
    with pytest.raises(DiscoveryError, match="timed out"):
        source.start()


def test_observe_restarts_dead_sniffer(caplog):
    first = FakeSniffer(ready=True)
    second = FakeSniffer(ready=True)
    source = _fake_source([first, second])
    source.start()
    source.record(DEV1, "192.168.0.10")

    first.thread._alive = False  # capture socket died (e.g. Wi-Fi dropped)
    with caplog.at_level(logging.WARNING):
        observations = source.observe()

    assert [o.mac for o in observations] == [DEV1]
    assert source._sniffer is second
    assert any("restarted" in r.message for r in caplog.records)


def test_observe_dead_sniffer_failed_restart_raises_when_empty():
    first = FakeSniffer(ready=True)
    bad = FakeSniffer(
        ready=False,
        alive=False,
        exc=PermissionError(1, "Operation not permitted"),
    )
    source = _fake_source([first, bad])
    source.start()
    first.thread._alive = False

    with pytest.raises(DiscoveryError, match="not running"):
        source.observe()


def test_observe_dead_sniffer_failed_restart_keeps_pending(caplog):
    first = FakeSniffer(ready=True)
    bad = FakeSniffer(
        ready=False,
        alive=False,
        exc=PermissionError(1, "Operation not permitted"),
    )
    source = _fake_source([first, bad])
    source.start()
    source.record(DEV1, "192.168.0.10")
    first.thread._alive = False

    with caplog.at_level(logging.WARNING):
        observations = source.observe()

    # Sightings already collected are not lost; restart retried next poll.
    assert [o.mac for o in observations] == [DEV1]
    assert any("restart failed" in r.message for r in caplog.records)


def test_observe_does_not_restart_when_not_wanted():
    first = FakeSniffer(ready=True)
    source = _fake_source([first])
    source.start()
    source.stop()
    first.thread._alive = False
    # _wanted is False after stop(): observe() just drains, no restart.
    assert source.observe() == []


def test_real_sniffer_requires_cap_net_raw():
    pytest.importorskip("scapy")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("root has CAP_NET_RAW; nothing to test")
    source = PassiveArpSource("lo")
    with pytest.raises(DiscoveryError, match="CAP_NET_RAW"):
        source.start()
