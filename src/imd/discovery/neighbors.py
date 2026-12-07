"""Neighbor-table discovery via ``ip -json neigh`` with a /proc/net/arp fallback.

This source only reads kernel state; it never sends packets.
"""

import json
import logging
import subprocess
from pathlib import Path

from ..models import Observation, is_device_mac, normalize_mac
from .base import DiscoveryError

log = logging.getLogger(__name__)

_SKIP_STATES = {"FAILED", "INCOMPLETE", "NOARP"}
# /proc/net/arp Flags bit marking a complete entry (ATF_COM).
_PROC_FLAG_COMPLETE = 0x2


def parse_ip_neigh_json(text: str, interface: str) -> list[Observation]:
    """Parse ``ip -json neigh show`` output into Observations."""
    data = json.loads(text)
    if not isinstance(data, list):
        raise ValueError("ip neigh JSON output is not a list")
    observations = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        dev = entry.get("dev")
        if dev is not None and dev != interface:
            continue
        state = entry.get("state") or []
        if isinstance(state, str):
            state = [state]
        states = {str(s).upper() for s in state}
        if states & _SKIP_STATES:
            continue
        lladdr = entry.get("lladdr")
        if not lladdr:
            continue
        try:
            mac = normalize_mac(lladdr)
        except ValueError:
            continue
        if not is_device_mac(mac):
            continue
        dst = entry.get("dst")
        ip = dst if isinstance(dst, str) else None
        # Only REACHABLE confirms presence in this poll window. STALE/DELAY/
        # PROBE/PERMANENT are "known but unconfirmed": on small neighbor tables
        # Linux never garbage-collects STALE entries, so treating them as
        # presence would keep dead devices alive forever.
        observations.append(
            Observation(
                mac=mac,
                ip=ip,
                fresh="REACHABLE" in states,
                source="neigh",
            )
        )
    return observations


def parse_proc_arp(text: str, interface: str) -> list[Observation]:
    """Parse /proc/net/arp content into Observations.

    The proc table carries no NUD state, so every entry is fresh=False.
    """
    observations = []
    for line in text.splitlines()[1:]:  # skip the header line
        fields = line.split()
        if len(fields) < 6:
            continue
        ip, _hw_type, flags, hwaddr, _mask, device = fields[:6]
        if device != interface:
            continue
        try:
            flag_bits = int(flags, 16)
        except ValueError:
            continue
        if not flag_bits & _PROC_FLAG_COMPLETE:
            continue
        try:
            mac = normalize_mac(hwaddr)
        except ValueError:
            continue
        if not is_device_mac(mac):
            continue
        observations.append(Observation(mac=mac, ip=ip, fresh=False, source="neigh"))
    return observations


class IpNeighSource:
    """Reads the kernel neighbor table for ``interface``.

    Primary source is ``ip -json neigh show dev <interface>``; when the iproute2
    tool is missing, fails, or prints invalid JSON, falls back to parsing
    ``/proc/net/arp`` (entries there are never fresh).
    """

    name = "neigh"

    def __init__(
        self,
        interface: str,
        *,
        ip_binary: str = "ip",
        proc_arp_path: str = "/proc/net/arp",
    ):
        self.interface = interface
        self.ip_binary = ip_binary
        self.proc_arp_path = proc_arp_path
        self._fallback_warned = False

    def observe(self) -> list[Observation]:
        try:
            text = self._run_ip()
        except DiscoveryError as exc:
            return self._observe_proc(f"ip neigh failed: {exc}")
        try:
            return parse_ip_neigh_json(text, self.interface)
        except ValueError as exc:
            return self._observe_proc(f"ip neigh printed invalid JSON: {exc}")

    def _run_ip(self) -> str:
        try:
            proc = subprocess.run(
                [self.ip_binary, "-json", "neigh", "show", "dev", self.interface],
                capture_output=True,
                text=True,
                timeout=5,
            )
        except FileNotFoundError as exc:
            raise DiscoveryError(f"'{self.ip_binary}' not found") from exc
        except subprocess.TimeoutExpired as exc:
            raise DiscoveryError(f"'{self.ip_binary}' timed out") from exc
        except OSError as exc:
            raise DiscoveryError(f"cannot run '{self.ip_binary}': {exc}") from exc
        if proc.returncode != 0:
            detail = proc.stderr.strip()
            suffix = f": {detail}" if detail else ""
            raise DiscoveryError(f"'{self.ip_binary}' exited with status {proc.returncode}{suffix}")
        return proc.stdout

    def _observe_proc(self, reason: str) -> list[Observation]:
        # Warn once: the fallback is used on every poll while `ip` is broken.
        if not self._fallback_warned:
            self._fallback_warned = True
            log.warning("%s; falling back to %s", reason, self.proc_arp_path)
        try:
            text = Path(self.proc_arp_path).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise DiscoveryError(
                f"neighbor discovery failed ({reason}) and {self.proc_arp_path} "
                f"is unreadable: {exc}"
            ) from exc
        return parse_proc_arp(text, self.interface)
