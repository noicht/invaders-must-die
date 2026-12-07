"""Tests for MAC normalization and classification helpers."""

import pytest

from imd.models import is_device_mac, is_locally_administered, normalize_mac


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff"),
        ("AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff"),
        ("AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff"),
        ("aabb.ccdd.eeff", "aa:bb:cc:dd:ee:ff"),
        ("AABBCCDDEEFF", "aa:bb:cc:dd:ee:ff"),
        ("  aa:bb:cc:dd:ee:ff  ", "aa:bb:cc:dd:ee:ff"),
        ("3c:22:fb:00:00:01", "3c:22:fb:00:00:01"),
    ],
)
def test_normalize_mac_valid(raw, expected):
    assert normalize_mac(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "not-a-mac",
        "aa:bb:cc:dd:ee",
        "aa:bb:cc:dd:ee:ff:00",
        "gg:bb:cc:dd:ee:ff",
        "aa:bb:cc:dd:ee:fg",
        "a:b:c:d:e:f",
        "aa bb cc dd ee ff",
        "aabbcc",
        None,
        123,
    ],
)
def test_normalize_mac_invalid(raw):
    with pytest.raises(ValueError):
        normalize_mac(raw)


@pytest.mark.parametrize(
    ("mac", "expected"),
    [
        ("02:00:00:00:00:01", True),  # locally administered bit set
        ("03:00:00:00:00:01", True),
        ("0e:9d:bc:21:92:4e", True),  # randomized phone MAC
        ("ac:de:48:00:00:01", False),
        ("b8:27:eb:00:00:01", False),
    ],
)
def test_is_locally_administered(mac, expected):
    assert is_locally_administered(mac) is expected


@pytest.mark.parametrize(
    ("mac", "expected"),
    [
        ("00:00:00:00:00:00", False),  # all-zero
        ("ff:ff:ff:ff:ff:ff", False),  # broadcast
        ("01:00:5e:00:00:01", False),  # IPv4 multicast
        ("33:33:00:00:00:01", False),  # IPv6 multicast
        ("02:00:00:00:00:01", True),  # locally administered is fine
        ("3c:22:fb:00:00:01", True),
    ],
)
def test_is_device_mac(mac, expected):
    assert is_device_mac(mac) is expected
