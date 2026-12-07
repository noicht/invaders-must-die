"""Discovery source interfaces."""

from typing import Protocol

from ..models import Observation


class DiscoveryError(Exception):
    """Raised when a discovery source cannot observe the network."""


class NeighborSource(Protocol):
    """A passive source of device observations."""

    name: str

    def observe(self) -> list[Observation]:
        """Return the devices seen since the last call."""
        ...
