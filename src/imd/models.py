"""Core data types shared across the package."""

import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class EventKind(StrEnum):
    NEW_DEVICE = "new_device"  # unknown MAC outside learning mode -> alert
    DEVICE_LEARNED = "device_learned"  # unknown MAC added silently during learning mode
    DEVICE_RETURNED = "device_returned"  # known device seen again after being marked absent
    DEVICE_ABSENT = "device_absent"  # known device not confirmed for absent_after


@dataclass(frozen=True)
class Observation:
    mac: str  # normalized
    ip: str | None
    fresh: bool  # True = presence confirmed in this poll window (not just a cached entry)
    source: str


@dataclass
class Device:
    mac: str
    ip: str | None
    hostname: str | None
    vendor: str | None
    first_seen: datetime  # timezone-aware UTC
    last_seen: datetime  # timezone-aware UTC
    present: bool = True
    learned: bool = False  # True if added during learning mode


@dataclass(frozen=True)
class Event:
    kind: EventKind
    mac: str
    ip: str | None
    hostname: str | None
    vendor: str | None
    ts: datetime


def normalize_mac(value: str) -> str:
    """Return the MAC address in lowercase ``aa:bb:cc:dd:ee:ff`` form.

    Accepts ``aa:bb:..``, ``AA-BB-..``, ``aabb.ccdd.eeff`` and the bare
    ``aabbccddeeff`` form. Raises ``ValueError`` for anything else.
    """
    if not isinstance(value, str):
        raise ValueError(f"MAC address must be a string, got {type(value).__name__}")
    stripped = value.strip()
    if re.fullmatch(r"[0-9a-fA-F]{12}", stripped):
        compact = stripped
    else:
        parts = [p for p in re.split(r"[:.\-]", stripped) if p]
        if len(parts) == 6 and all(len(p) == 2 for p in parts):
            compact = "".join(parts)
        elif len(parts) == 3 and all(len(p) == 4 for p in parts):
            compact = "".join(parts)
        else:
            raise ValueError(f"invalid MAC address: {value!r}")
    if not all(c in "0123456789abcdefABCDEF" for c in compact):
        raise ValueError(f"invalid MAC address: {value!r}")
    return ":".join(compact[i : i + 2].lower() for i in range(0, 12, 2))


def is_locally_administered(mac: str) -> bool:
    """True if the MAC has the locally administered (randomized/private) bit set."""
    normalized = normalize_mac(mac)
    first = int(normalized.split(":", 1)[0], 16)
    return bool(first & 0x02)


def is_device_mac(mac: str) -> bool:
    """True for MACs that can belong to a real device.

    Rejects the all-zero address, the broadcast address, and multicast
    addresses (bit 0x01 of the first octet).
    """
    normalized = normalize_mac(mac)
    if normalized == "00:00:00:00:00:00" or normalized == "ff:ff:ff:ff:ff:ff":
        return False
    first = int(normalized.split(":", 1)[0], 16)
    return not (first & 0x01)
