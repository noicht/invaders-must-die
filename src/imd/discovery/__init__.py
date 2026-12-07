"""Device discovery sources and observation merging."""

from ..models import Observation
from .base import DiscoveryError, NeighborSource
from .neighbors import IpNeighSource, parse_ip_neigh_json, parse_proc_arp
from .passive import PassiveArpSource

__all__ = [
    "DiscoveryError",
    "IpNeighSource",
    "NeighborSource",
    "Observation",
    "PassiveArpSource",
    "merge_observations",
    "parse_ip_neigh_json",
    "parse_proc_arp",
]


def _is_ipv4(ip: str) -> bool:
    return ":" not in ip


def merge_observations(observations: list[Observation]) -> dict[str, Observation]:
    """Merge observations into one per MAC.

    IP preference: first IPv4 seen, else first non-None. ``fresh`` is the OR
    of all sources; ``source`` is the comma-joined distinct source names.
    """
    merged: dict[str, Observation] = {}
    for obs in observations:
        current = merged.get(obs.mac)
        if current is None:
            merged[obs.mac] = obs
            continue
        ip = current.ip
        if obs.ip is not None and (ip is None or (not _is_ipv4(ip) and _is_ipv4(obs.ip))):
            ip = obs.ip
        sources = current.source.split(",")
        if obs.source not in sources:
            sources.append(obs.source)
        merged[obs.mac] = Observation(
            mac=obs.mac,
            ip=ip,
            fresh=current.fresh or obs.fresh,
            source=",".join(sources),
        )
    return merged
