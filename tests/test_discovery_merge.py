"""Tests for observation merging."""

from conftest import DEV1, obs

from imd.discovery import merge_observations


def test_merge_single():
    merged = merge_observations([obs(DEV1, "192.168.0.1")])
    assert merged[DEV1].ip == "192.168.0.1"
    assert merged[DEV1].fresh is True
    assert merged[DEV1].source == "fake"


def test_merge_prefers_ipv4_then_first_non_none():
    v6_first = obs(DEV1, "fe80::1", source="arp")
    v4 = obs(DEV1, "192.168.0.1", source="neigh")
    merged = merge_observations([v6_first, v4])
    assert merged[DEV1].ip == "192.168.0.1"
    assert merged[DEV1].source == "arp,neigh"
    assert merged[DEV1].fresh is True

    # Once an IPv4 is seen it is not replaced by a later IPv6.
    merged = merge_observations([v4, obs(DEV1, "fe80::2", source="arp")])
    assert merged[DEV1].ip == "192.168.0.1"

    # No IPv4 anywhere -> first non-None wins.
    merged = merge_observations(
        [
            obs(DEV1, None, source="a"),
            obs(DEV1, "fe80::9", source="b"),
        ]
    )
    assert merged[DEV1].ip == "fe80::9"


def test_merge_fresh_is_or_and_sources_deduped():
    merged = merge_observations(
        [
            obs(DEV1, "192.168.0.1", fresh=False, source="neigh"),
            obs(DEV1, "192.168.0.1", fresh=True, source="neigh"),
            obs(DEV1, "192.168.0.1", fresh=False, source="arp"),
        ]
    )
    assert merged[DEV1].fresh is True
    assert merged[DEV1].source == "neigh,arp"
