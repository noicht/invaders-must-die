"""Poll loop: detect -> persist events -> flush the notification queue."""

import logging
import threading
from collections.abc import Callable, Collection, Sequence
from datetime import UTC, datetime

from .detector import Detector
from .models import Event, EventKind
from .notify import Notifier, NotifyError, format_event
from .store import Store

log = logging.getLogger(__name__)


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Runner:
    """Drives detectors, records events atomically, and drains notifications."""

    def __init__(
        self,
        store: Store,
        detectors: Sequence[Detector],
        notifier: Notifier,
        *,
        interface: str,
        poll_interval: float,
        notify_kinds: Collection[EventKind] = (EventKind.NEW_DEVICE,),
        learning_until: datetime | None = None,
        clock: Callable[[], datetime] = _utcnow,
        max_notifications_per_cycle: int = 20,
    ):
        self._store = store
        self._detectors = list(detectors)
        self._notifier = notifier
        self._interface = interface
        self._poll_interval = poll_interval
        self._notify_kinds = set(notify_kinds)
        self._learning_until = learning_until
        self._clock = clock
        self._max_notifications_per_cycle = max_notifications_per_cycle

    def run_once(self) -> list[Event]:
        """Run one poll cycle and flush pending notifications. Returns the events."""
        now = self._clock()
        events: list[Event] = []
        # Baseline changes and event rows commit atomically: a crash cannot
        # lose an alert between "device seen" and "event recorded".
        with self._store.transaction():
            for detector in self._detectors:
                for event in detector.poll(now):
                    self._store.add_event(event, notify=event.kind in self._notify_kinds)
                    events.append(event)
                    log.info(
                        "event %s mac=%s ip=%s",
                        event.kind.value,
                        event.mac,
                        event.ip or "-",
                    )
        self._flush_notifications()
        return events

    def run_forever(self, stop: threading.Event) -> None:
        """Poll until ``stop`` is set, announcing startup and learning completion."""
        self._announce_start()
        learning_active = self._learning_until is not None and self._clock() < self._learning_until
        while not stop.is_set():
            try:
                self.run_once()
            except Exception:
                log.exception("poll cycle failed; continuing")
            stop.wait(self._poll_interval)
            if (
                learning_active
                and self._learning_until is not None
                and self._clock() >= self._learning_until
            ):
                learning_active = False
                self._announce_learning_complete()

    def _flush_notifications(self) -> None:
        pending = self._store.pending_notifications(self._max_notifications_per_cycle)
        for event_id, event in pending:
            try:
                self._notifier.send(format_event(event, self._interface))
            except NotifyError as exc:
                log.warning("notification failed, will retry next cycle: %s", exc)
                break
            except Exception:
                log.exception("unexpected notifier error, will retry next cycle")
                break
            self._store.mark_notified(event_id)

    def _send_best_effort(self, text: str) -> None:
        try:
            self._notifier.send(text)
        except Exception as exc:
            log.warning("announcement failed: %s", exc)

    def _announce_start(self) -> None:
        known = len(self._store.list_devices())
        text = f"[invaders-must-die] Sensor started on {self._interface}. Known devices: {known}."
        if self._learning_until is not None and self._clock() < self._learning_until:
            text += (
                f" Learning mode until {self._learning_until:%Y-%m-%d %H:%M} UTC:"
                " new devices are added to the baseline silently."
            )
        self._send_best_effort(text)

    def _announce_learning_complete(self) -> None:
        known = len(self._store.list_devices())
        self._send_best_effort(
            "[invaders-must-die] Learning complete. "
            f"Known devices: {known}. New devices will now raise alerts."
        )
