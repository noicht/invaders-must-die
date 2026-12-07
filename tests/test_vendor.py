"""Tests for OUI vendor lookup."""

from pathlib import Path

import pytest

from imd.vendor import OuiLookup

NMAP_FILE = "AC3B77 Sagemcom Broadband SAS\n04B9E3 Samsung Electronics\n"
ARP_SCAN_FILE = "AC3B77\tSagemcom Broadband SAS\n04B9E3\tSamsung Electronics\n"
IEEE_FILE = (
    "AC-3B-77   (hex)\t\tSagemcom Broadband SAS\n"
    "AC3B77     (base 16)\t\tSagemcom Broadband SAS\n"
    "\t\t4 Allée des Messageries\n"
    "\t\tBois-Colombes  haut de seine  92270\n"
    "04-B9-E3   (hex)\t\tSamsung Electronics Co.,Ltd\n"
    "04B9E3     (base 16)\t\tSamsung Electronics Co.,Ltd\n"
)
ROUTER_MAC = "ac:3b:77:9f:00:a1"
SAMSUNG_MAC = "04:b9:e3:7e:96:f0"


@pytest.mark.parametrize(
    ("content", "samsung_vendor"),
    [
        (NMAP_FILE, "Samsung Electronics"),
        (ARP_SCAN_FILE, "Samsung Electronics"),
        (IEEE_FILE, "Samsung Electronics Co.,Ltd"),
    ],
    ids=["nmap", "arp-scan", "ieee"],
)
def test_lookup_formats(tmp_path, content, samsung_vendor):
    path = tmp_path / "oui.txt"
    path.write_text(content, encoding="utf-8")
    lookup = OuiLookup(str(path))
    assert lookup.lookup(ROUTER_MAC) == "Sagemcom Broadband SAS"
    assert lookup.lookup(SAMSUNG_MAC) == samsung_vendor


def test_lookup_unknown_prefix(tmp_path):
    path = tmp_path / "oui.txt"
    path.write_text(NMAP_FILE)
    lookup = OuiLookup(str(path))
    assert lookup.lookup("3c:22:fb:00:00:01") is None


def test_lookup_locally_administered_returns_none(tmp_path):
    path = tmp_path / "oui.txt"
    path.write_text("020000 Vendor Name\n")
    lookup = OuiLookup(str(path))
    # Never touches the file for randomized/private MACs.
    assert lookup.lookup("02:00:00:00:00:01") is None


def test_lookup_missing_file_returns_none(tmp_path):
    lookup = OuiLookup(str(tmp_path / "nope.txt"))
    assert lookup.lookup(ROUTER_MAC) is None


def test_lookup_invalid_mac_returns_none(tmp_path):
    path = tmp_path / "oui.txt"
    path.write_text(NMAP_FILE)
    lookup = OuiLookup(str(path))
    assert lookup.lookup("not-a-mac") is None


def test_lookup_cache(tmp_path):
    path = tmp_path / "oui.txt"
    path.write_text(NMAP_FILE)
    lookup = OuiLookup(str(path))
    assert lookup.lookup(ROUTER_MAC) == "Sagemcom Broadband SAS"
    path.unlink()  # cached result must survive the file disappearing
    assert lookup.lookup(ROUTER_MAC) == "Sagemcom Broadband SAS"


_REAL_OUI_FILES = [
    "/usr/share/nmap/nmap-mac-prefixes",
    "/usr/share/hwdata/oui.txt",
]


@pytest.mark.parametrize("oui_path", _REAL_OUI_FILES)
def test_lookup_real_files(oui_path):
    """Regression check against the OUI databases shipped on Debian/Ubuntu."""
    if not Path(oui_path).is_file():
        pytest.skip(f"{oui_path} not present")
    lookup = OuiLookup(oui_path)
    assert lookup.lookup(ROUTER_MAC) == "Sagemcom Broadband SAS"
    assert lookup.lookup(SAMSUNG_MAC) is not None
