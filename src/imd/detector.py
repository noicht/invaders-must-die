"""Baseline device tracking: emits new/learned/returned/absent events.

The detector only reads sources and updates the devices table; the caller
wraps ``poll`` in a store transaction and is responsible for persisting the
returned events.
"""

import logging
from collections.abc import Callable, Collection, Sequence
from datetime import UTC, datetime, timedelta
from typing import Protocol

from .discovery import DiscoveryError, NeighborSource, merge_observations
from .models import Device, Event, EventKind, Observation, normalize_mac
from .store import Store

log = logging.getLogger(__name__)


class Detector(Protocol):
    def poll(self, now: datetime) -> list[Event]: ...


class DeviceDetector:
    """Compares fresh observations against the stored device baseline."""

    def __init__(
        self,
        store: Store,
        sources: Sequence[NeighborSource],
        *,
        absent_after: timedelta,
        learning_until: datetime | None = None,
        vendor_lookup: Callable[[str], str | None] = lambda mac: None,
        hostname_lookup: Callable[[str], str | None] | None = None,
        ignore_macs: Collection[str] = (),
    ):
        self.store = store
        self.sources = list(sources)
        self.absent_after = absent_after
        self.learning_until = learning_until
        self.vendor_lookup = vendor_lookup
        self.hostname_lookup = hostname_lookup
        self.ignore_macs = {normalize_mac(m) for m in ignore_macs}
        self._started_at: datetime | None = None

    def poll(self, now: datetime) -> list[Event]:
        if now.tzinfo is None:
            now = now.replace(tzinfo=UTC)
        if self._started_at is None:
            self._started_at = now

        observations = self._observe_all()
        if observations is None:
            # Every source failed: a blind sensor must not declare devices absent.
            return []

        events: list[Event] = []
        in_learning = self.learning_until is not None and now < self.learning_until
        fresh_macs: set[str] = set()

        for mac, obs in merge_observations(observations).items():
            if mac in self.ignore_macs:
                continue
            if obs.fresh:
                fresh_macs.add(mac)
            device = self.store.get_device(mac)
            if device is None:
                device, event = self._learn_or_alert(mac, obs, now, in_learning)
                self.store.upsert_device(device)
                events.append(event)
            elif obs.fresh:
                event = self._touch(device, obs, now)
                self.store.upsert_device(device)
                if event is not None:
                    events.append(event)
            elif device.ip is None and obs.ip is not None:
                device.ip = obs.ip
                self.store.upsert_device(device)

        for device in self.store.list_devices():
            if not device.present or device.mac in fresh_macs or device.mac in self.ignore_macs:
                continue
            # max() gives every device a full absent_after window after a
            # daemon restart before it can be declared absent.
            if now - max(device.last_seen, self._started_at) > self.absent_after:
                device.present = False
                self.store.upsert_device(device)
                events.append(
                    Event(
                        kind=EventKind.DEVICE_ABSENT,
                        mac=device.mac,
                        ip=device.ip,
                        hostname=device.hostname,
                        vendor=device.vendor,
                        ts=now,
                    )
                )
        return events

    def _observe_all(self) -> list[Observation] | None:
        observations: list[Observation] = []
        failures = 0
        for source in self.sources:
            try:
                observations.extend(source.observe())
            except DiscoveryError as exc:
                failures += 1
                log.warning("discovery source %r failed: %s", source.name, exc)
            except Exception:
                failures += 1
                log.warning("discovery source %r failed", source.name, exc_info=True)
        if failures == len(self.sources):
            return None
        return observations

    def _learn_or_alert(
        self, mac: str, obs: Observation, now: datetime, in_learning: bool
    ) -> tuple[Device, Event]:
        vendor = self.vendor_lookup(mac)
        hostname = None
        if obs.ip is not None and self.hostname_lookup is not None:
            hostname = self.hostname_lookup(obs.ip)
        device = Device(
            mac=mac,
            ip=obs.ip,
            hostname=hostname,
            vendor=vendor,
            first_seen=now,
            last_seen=now,
            present=True,
            learned=in_learning,
        )
        kind = EventKind.DEVICE_LEARNED if in_learning else EventKind.NEW_DEVICE
        event = Event(
            kind=kind,
            mac=mac,
            ip=device.ip,
            hostname=device.hostname,
            vendor=device.vendor,
            ts=now,
        )
        return device, event

    def _touch(self, device: Device, obs: Observation, now: datetime) -> Event | None:
        """Update a known device seen fresh; returns DEVICE_RETURNED if it was absent."""
        device.last_seen = now
        if obs.ip is not None and obs.ip != device.ip:
            device.ip = obs.ip
            if self.hostname_lookup is not None:
                device.hostname = self.hostname_lookup(obs.ip)
        if not device.present:
            device.present = True
            return Event(
                kind=EventKind.DEVICE_RETURNED,
                mac=device.mac,
                ip=device.ip,
                hostname=device.hostname,
                vendor=device.vendor,
                ts=now,
            )
        return None
