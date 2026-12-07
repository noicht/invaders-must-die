"""Passive ARP observation via scapy (optional ``[passive]`` extra).

Listen-only: this source never sends a packet. It needs the ``passive``
extra (scapy) and CAP_NET_RAW (or root) to capture.

scapy is imported lazily and narrowly (``scapy.sendrecv``/``scapy.layers.l2``
rather than ``scapy.all``) to keep RAM usage low on the Pi.
"""

import logging
import threading
import time

from ..models import Observation, is_device_mac, normalize_mac
from .base import DiscoveryError

log = logging.getLogger(__name__)

_READY_POLL_SECONDS = 0.05


class PassiveArpSource:
    """Collects sender MAC/IP pairs from ARP packets seen on ``interface``.

    ``record()`` is public so the filtering logic can be exercised without
    scapy or a live capture.
    """

    name = "arp"

    def __init__(
        self,
        interface: str,
        *,
        own_mac: str | None = None,
        max_pending: int = 1024,
        start_timeout: float = 10.0,
    ):
        self.interface = interface
        self.own_mac = None
        if own_mac:
            try:
                self.own_mac = normalize_mac(own_mac)
            except ValueError:
                log.warning("ignoring invalid own MAC %r", own_mac)
        self.max_pending = max_pending
        self.start_timeout = start_timeout
        self._pending: dict[str, str | None] = {}
        self._lock = threading.Lock()
        self._dropped = 0
        self._sniffer = None
        self._wanted = False

    def _make_sniffer(self, started_callback):
        """Build the AsyncSniffer; isolated so tests can inject a fake."""
        # Registers Ether/ARP in conf.l2types; without it the listen socket
        # cannot guess the link-layer type and packets stay undecoded.
        import scapy.layers.l2  # noqa: F401
        from scapy.sendrecv import AsyncSniffer

        return AsyncSniffer(
            iface=self.interface,
            filter="arp",
            store=False,
            promisc=False,
            prn=self._on_packet,
            started_callback=started_callback,
        )

    def start(self) -> None:
        """Start the ARP sniffer. Raises DiscoveryError if unavailable."""
        self._wanted = True
        if self._sniffer is not None:
            return
        self._start_sniffer()

    def _start_sniffer(self) -> None:
        # AsyncSniffer.start() only spawns a thread: socket/permission errors
        # surface later as sniffer.exception, so wait for started_callback or
        # for the thread to die before declaring success.
        ready = threading.Event()
        try:
            sniffer = self._make_sniffer(ready.set)
        except ImportError as exc:
            raise DiscoveryError(
                "passive ARP requires scapy; install it with "
                "'pip install invaders-must-die[passive]'"
            ) from exc
        sniffer.start()
        deadline = time.monotonic() + self.start_timeout
        while not ready.wait(_READY_POLL_SECONDS):
            thread = getattr(sniffer, "thread", None)
            if thread is not None and not thread.is_alive():
                break
            if time.monotonic() >= deadline:
                break
        if ready.is_set():
            self._sniffer = sniffer
            return
        self._stop_quietly(sniffer)
        exc = getattr(sniffer, "exception", None)
        if isinstance(exc, PermissionError):
            raise DiscoveryError(
                "passive ARP capture needs CAP_NET_RAW (or root); "
                "the systemd unit grants it when passive_arp is enabled"
            ) from exc
        if exc is not None:
            raise DiscoveryError(f"cannot start ARP capture on {self.interface!r}: {exc}") from exc
        if time.monotonic() >= deadline:
            raise DiscoveryError(f"timed out starting ARP capture on {self.interface!r}")
        raise DiscoveryError(
            f"cannot start ARP capture on {self.interface!r}: "
            "capture thread exited before it was ready"
        )

    @staticmethod
    def _stop_quietly(sniffer) -> None:
        # sniffer.stop()/join() re-raise sniffer.exception; cleanup must not.
        try:
            sniffer.stop()
        except Exception:
            pass

    def stop(self) -> None:
        """Stop the sniffer and disable restarts; safe to call when not started."""
        self._wanted = False
        sniffer = self._sniffer
        self._sniffer = None
        if sniffer is not None:
            self._stop_quietly(sniffer)

    def _on_packet(self, pkt) -> None:
        try:
            from scapy.layers.l2 import ARP
        except ImportError:
            return
        arp = pkt.getlayer(ARP)
        if arp is None:
            return
        self.record(getattr(arp, "hwsrc", None), getattr(arp, "psrc", None))

    def record(self, mac: str | None, ip: str | None) -> None:
        """Record one ARP sender sighting (``ip`` may be None)."""
        try:
            normalized = normalize_mac(mac)
        except (AttributeError, TypeError, ValueError):
            return
        if not is_device_mac(normalized):
            return
        if self.own_mac is not None and normalized == self.own_mac:
            return
        if ip == "0.0.0.0":  # ARP probe, not a real address
            ip = None
        with self._lock:
            if normalized in self._pending:
                if ip is not None:
                    self._pending[normalized] = ip
                return
            if len(self._pending) >= self.max_pending:
                self._dropped += 1
                return
            self._pending[normalized] = ip

    def observe(self) -> list[Observation]:
        """Drain pending sightings into fresh Observations."""
        with self._lock:
            pending = self._pending
            self._pending = {}
            dropped = self._dropped
            self._dropped = 0
        if dropped:
            log.warning(
                "dropped %d ARP sightings: pending table hit max_pending=%d",
                dropped,
                self.max_pending,
            )
        observations = [
            Observation(mac=mac, ip=ip, fresh=True, source=self.name) for mac, ip in pending.items()
        ]
        self._ensure_running(observations)
        return observations

    def _ensure_running(self, drained: list[Observation]) -> None:
        """Restart the sniffer if its thread died (e.g. the Wi-Fi dropped)."""
        if not self._wanted:
            return
        sniffer = self._sniffer
        thread = getattr(sniffer, "thread", None) if sniffer is not None else None
        if thread is not None and thread.is_alive():
            return
        self._sniffer = None
        if sniffer is not None:
            self._stop_quietly(sniffer)
        try:
            self._start_sniffer()
        except DiscoveryError as exc:
            if drained:
                # Do not lose sightings already collected; the next observe()
                # will try the restart again and raise if the list is empty.
                log.warning("ARP sniffer restart failed: %s", exc)
                return
            raise DiscoveryError(f"ARP sniffer is not running: {exc}") from exc
        log.warning("ARP sniffer on %s was restarted", self.interface)
