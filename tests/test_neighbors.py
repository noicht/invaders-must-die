"""Tests for neighbor-table parsing and the /proc/net/arp fallback."""

import json
import logging
import stat

import pytest

from imd.discovery.base import DiscoveryError
from imd.discovery.neighbors import (
    IpNeighSource,
    parse_ip_neigh_json,
    parse_proc_arp,
)

# Real `ip -json neigh show dev wlan0` output shape (dev key omitted).
IP_NEIGH_SAMPLE = json.dumps(
    [
        {"dst": "192.168.0.1", "lladdr": "ac:3b:77:9f:00:a1", "state": ["REACHABLE"]},
        {"dst": "192.168.0.7", "lladdr": "04:b9:e3:7e:96:f0", "state": ["STALE"]},
        {
            "dst": "fe80::ae3b:77ff:fe9f:a1",
            "lladdr": "ac:3b:77:9f:00:a1",
            "router": None,
            "state": ["REACHABLE"],
        },
    ]
)

PROC_ARP_SAMPLE = """\
IP address       HW type     Flags       HW address            Mask     Device
192.168.0.1      0x1         0x2         ac:3b:77:9f:00:a1     *        wlan0
192.168.0.7      0x1         0x2         04:b9:e3:7e:96:f0     *        wlan0
192.168.0.99     0x1         0x0         (incomplete)          *        wlan0
10.9.9.9         0x1         0x2         aa:bb:cc:dd:ee:05     *        eth0
"""


def test_parse_ip_neigh_json_sample():
    observations = parse_ip_neigh_json(IP_NEIGH_SAMPLE, "wlan0")
    assert len(observations) == 3
    by_key = {(o.mac, o.ip): o for o in observations}
    v4 = by_key[("ac:3b:77:9f:00:a1", "192.168.0.1")]
    assert v4.fresh is True
    assert v4.source == "neigh"
    stale = by_key[("04:b9:e3:7e:96:f0", "192.168.0.7")]
    assert stale.fresh is False  # STALE is known-but-unconfirmed
    v6 = by_key[("ac:3b:77:9f:00:a1", "fe80::ae3b:77ff:fe9f:a1")]
    assert v6.fresh is True


def test_parse_ip_neigh_json_skips():
    entries = [
        # dev present and different -> skipped
        {"dst": "10.0.0.1", "lladdr": "aa:bb:cc:dd:ee:01", "dev": "eth0", "state": ["REACHABLE"]},
        # no lladdr (FAILED/INCOMPLETE) -> skipped
        {"dst": "10.0.0.2", "state": ["FAILED"]},
        {"dst": "10.0.0.3", "lladdr": "aa:bb:cc:dd:ee:03", "state": ["INCOMPLETE"]},
        {"dst": "10.0.0.4", "lladdr": "aa:bb:cc:dd:ee:04", "state": ["NOARP"]},
        # multicast -> skipped
        {"dst": "10.0.0.5", "lladdr": "01:00:5e:00:00:01", "state": ["REACHABLE"]},
        # kept but not fresh
        {"dst": "10.0.0.6", "lladdr": "aa:bb:cc:dd:ee:06", "state": ["PERMANENT"]},
        {"dst": "10.0.0.7", "lladdr": "aa:bb:cc:dd:ee:07", "state": ["REACHABLE"]},
        # invalid lladdr -> skipped
        {"dst": "10.0.0.8", "lladdr": "not-a-mac", "state": ["REACHABLE"]},
    ]
    observations = parse_ip_neigh_json(json.dumps(entries), "wlan0")
    by_mac = {o.mac: o for o in observations}
    assert set(by_mac) == {"aa:bb:cc:dd:ee:06", "aa:bb:cc:dd:ee:07"}
    assert by_mac["aa:bb:cc:dd:ee:06"].fresh is False
    assert by_mac["aa:bb:cc:dd:ee:07"].fresh is True


def test_parse_proc_arp():
    observations = parse_proc_arp(PROC_ARP_SAMPLE, "wlan0")
    by_mac = {o.mac: o for o in observations}
    assert set(by_mac) == {"ac:3b:77:9f:00:a1", "04:b9:e3:7e:96:f0"}
    # The proc table has no NUD state: nothing is ever fresh.
    assert all(not o.fresh for o in observations)
    assert by_mac["ac:3b:77:9f:00:a1"].ip == "192.168.0.1"


def test_ip_neigh_fallback_when_binary_missing(tmp_path, caplog):
    proc = tmp_path / "arp"
    proc.write_text(PROC_ARP_SAMPLE)
    source = IpNeighSource("wlan0", ip_binary="/nonexistent/ip", proc_arp_path=str(proc))
    with caplog.at_level(logging.WARNING):
        first = source.observe()
        second = source.observe()
    assert {o.mac for o in first} == {
        "ac:3b:77:9f:00:a1",
        "04:b9:e3:7e:96:f0",
    }
    assert first == second
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warnings) == 1  # fallback is logged once, not per poll


def test_ip_neigh_fallback_on_invalid_json(tmp_path):
    proc = tmp_path / "arp"
    proc.write_text(PROC_ARP_SAMPLE)
    fake_ip = tmp_path / "fakeip"
    fake_ip.write_text("#!/bin/sh\necho 'this is not json'\n")
    fake_ip.chmod(fake_ip.stat().st_mode | stat.S_IXUSR)
    source = IpNeighSource("wlan0", ip_binary=str(fake_ip), proc_arp_path=str(proc))
    observations = source.observe()
    assert {o.mac for o in observations} == {
        "ac:3b:77:9f:00:a1",
        "04:b9:e3:7e:96:f0",
    }


def test_ip_neigh_fallback_unreadable_raises(tmp_path):
    source = IpNeighSource(
        "wlan0",
        ip_binary="/nonexistent/ip",
        proc_arp_path=str(tmp_path / "missing-arp"),
    )
    with pytest.raises(DiscoveryError):
        source.observe()


def test_ip_neigh_nonzero_exit_falls_back(tmp_path):
    proc = tmp_path / "arp"
    proc.write_text(PROC_ARP_SAMPLE)
    fake_ip = tmp_path / "fakeip"
    fake_ip.write_text("#!/bin/sh\nexit 1\n")
    fake_ip.chmod(fake_ip.stat().st_mode | stat.S_IXUSR)
    source = IpNeighSource("wlan0", ip_binary=str(fake_ip), proc_arp_path=str(proc))
    observations = source.observe()
    assert len(observations) == 2
