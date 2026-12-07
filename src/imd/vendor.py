"""OUI vendor lookup backed by a local IEEE OUI database file."""

import logging
from pathlib import Path

from .models import is_locally_administered, normalize_mac

log = logging.getLogger(__name__)

# First existing file wins. These cover the common distro packages
# (ieee-data, nmap, arp-scan, hwdata).
_DEFAULT_PATHS = (
    "/usr/share/ieee-data/oui.txt",
    "/var/lib/ieee-data/oui.txt",
    "/usr/share/nmap/nmap-mac-prefixes",
    "/usr/share/arp-scan/ieee-oui.txt",
    "/usr/share/hwdata/oui.txt",
)

_CACHE_LIMIT = 512
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _match_line(line: str, prefix: str) -> str | None:
    """Return the vendor name if ``line`` is an OUI record for ``prefix``."""
    if len(line) < 7 or line[:6].upper() != prefix:
        return None
    if line[6] in _HEX_DIGITS:
        return None  # longer prefix than the 6 hex digits we look for
    rest = line[6:]
    for marker in ("(base 16)", "(hex)"):
        if marker in rest:
            rest = rest.split(marker, 1)[1]
            break
    vendor = rest.strip()
    return vendor or None


class OuiLookup:
    """Resolve vendor names from a local OUI file.

    The file is scanned line by line on each lookup: lookups are rare (only
    for previously unseen MACs) and the Pi has a tight RAM budget, so the
    whole file is never loaded into memory. Results — hits and misses — are
    cached in a small bounded dict.
    """

    def __init__(self, path: str | None = None):
        self._path = self._resolve(path)
        self._cache: dict[str, str | None] = {}
        self._missing_logged = False

    @staticmethod
    def _resolve(path: str | None) -> Path | None:
        if path is not None:
            candidate = Path(path)
            if candidate.is_file():
                return candidate
            log.warning("OUI file %s not found; vendor lookup disabled", path)
            return None
        for candidate in _DEFAULT_PATHS:
            if Path(candidate).is_file():
                return Path(candidate)
        return None

    def lookup(self, mac: str) -> str | None:
        """Return the vendor for ``mac`` or None (unknown/local/invalid)."""
        try:
            normalized = normalize_mac(mac)
        except ValueError:
            return None
        if is_locally_administered(normalized):
            return None
        if normalized in self._cache:
            return self._cache[normalized]
        vendor = self._scan(normalized)
        if len(self._cache) < _CACHE_LIMIT:
            self._cache[normalized] = vendor
        return vendor

    def _scan(self, mac: str) -> str | None:
        if self._path is None:
            if not self._missing_logged:
                self._missing_logged = True
                log.info("no OUI database file found; vendor lookup disabled")
            return None
        prefix = mac.replace(":", "").upper()[:6]
        try:
            with open(self._path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    vendor = _match_line(line, prefix)
                    if vendor is not None:
                        return vendor
        except OSError as exc:
            log.warning("cannot read OUI file %s: %s", self._path, exc)
            return None
        return None
