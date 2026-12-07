"""Plain-text formatting of events for notifications."""

from datetime import UTC, datetime

from ..models import Event, EventKind, is_locally_administered

_TITLES = {
    EventKind.NEW_DEVICE: "New device",
    EventKind.DEVICE_LEARNED: "Device learned",
    EventKind.DEVICE_RETURNED: "Device returned",
    EventKind.DEVICE_ABSENT: "Device absent",
}


def _fmt_ts(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _vendor_label(event: Event) -> str:
    if event.vendor:
        return event.vendor
    try:
        if is_locally_administered(event.mac):
            return "unknown (randomized/private MAC)"
    except ValueError:
        pass
    return "unknown"


def format_event(event: Event, interface: str) -> str:
    """Format an event as a plain-text notification."""
    title = _TITLES.get(event.kind, "Device event")
    return "\n".join(
        [
            f"[invaders-must-die] {title} on {interface}",
            f"MAC: {event.mac}",
            f"IP: {event.ip or 'unknown'}",
            f"Hostname: {event.hostname or 'unknown'}",
            f"Vendor: {_vendor_label(event)}",
            f"Seen: {_fmt_ts(event.ts)}",
        ]
    )
