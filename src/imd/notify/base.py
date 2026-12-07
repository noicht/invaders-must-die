"""Notifier interface."""

from typing import Protocol


class NotifyError(Exception):
    """Raised when a notification cannot be delivered."""


class Notifier(Protocol):
    """Delivers a plain-text notification."""

    def send(self, text: str) -> None:
        """Send ``text``; raise NotifyError on failure."""
        ...
