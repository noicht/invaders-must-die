"""Reverse-DNS hostname resolution with a hard timeout.

``socket.gethostbyaddr`` has no timeout parameter and can block for a long
time on a dead resolver, so it runs in a daemon thread that is joined with
the timeout; on timeout the thread is simply abandoned.
"""

import logging
import socket
import threading

log = logging.getLogger(__name__)

_MAX_HOSTNAME_LEN = 253


def _sanitize(name: str) -> str | None:
    # Hostnames are untrusted input: keep only printable ASCII.
    cleaned = "".join(c if 0x20 <= ord(c) <= 0x7E else "?" for c in name).strip()
    cleaned = cleaned[:_MAX_HOSTNAME_LEN]
    return cleaned or None


def resolve_hostname(ip: str, timeout: float = 2.0) -> str | None:
    """Return the reverse-DNS name for ``ip`` or None on any failure/timeout."""
    result: list[str | None] = [None]

    def _resolve() -> None:
        try:
            name, _, _ = socket.gethostbyaddr(ip)
        except Exception:  # resolver errors are all mapped to "unknown"
            name = None
        result[0] = _sanitize(name) if name else None

    thread = threading.Thread(target=_resolve, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        log.debug("reverse DNS lookup for %s timed out", ip)
        return None
    return result[0]
