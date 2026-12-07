"""Notifier that only logs, used by ``imd run --no-notify``."""

import logging

log = logging.getLogger(__name__)


class LogNotifier:
    """Logs each notification at WARNING instead of sending it."""

    def send(self, text: str) -> None:
        log.warning("notification (not sent):\n%s", text)
