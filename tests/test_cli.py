"""Tests for the imd command-line interface."""

import sqlite3

import pytest
from conftest import DEV1, T0, FakeSource, obs

from imd.cli import main
from imd.discovery.base import DiscoveryError
from imd.models import Device
from imd.store import Store


def write_config(tmp_path, *, window_minutes=0, telegram=False, passive_arp=False) -> str:
    db = tmp_path / "imd.sqlite3"
    token_lines = (
        'bot_token = "123456:TEST-token_abc"\nchat_id = "42"\n'
        if telegram
        else 'bot_token = ""\nchat_id = ""\n'
    )
    text = f"""
[network]
interface = "wlan0"
poll_interval_seconds = 5
absent_after_seconds = 60
resolve_hostnames = false
passive_arp = {"true" if passive_arp else "false"}

[learning]
window_minutes = {window_minutes}

[storage]
database = "{db}"

[telegram]
{token_lines}
"""
    path = tmp_path / "imd.toml"
    path.write_text(text)
    return str(path)


def seed_device(db_path, mac=DEV1):
    store = Store(str(db_path))
    try:
        store.upsert_device(
            Device(
                mac=mac,
                ip="192.168.0.10",
                hostname=None,
                vendor=None,
                first_seen=T0,
                last_seen=T0,
                present=True,
                learned=False,
            )
        )
    finally:
        store.close()


def test_baseline_empty(tmp_path, capsys):
    cfg = write_config(tmp_path)
    assert main(["--config", cfg, "baseline"]) == 0
    assert "No known devices yet." in capsys.readouterr().out


def test_baseline_populated(tmp_path, capsys):
    cfg = write_config(tmp_path)
    seed_device(tmp_path / "imd.sqlite3")
    assert main(["--config", cfg, "baseline"]) == 0
    out = capsys.readouterr().out
    assert "MAC" in out and "STATE" in out
    assert DEV1 in out
    assert "192.168.0.10" in out
    assert "present" in out


def test_forget(tmp_path, capsys):
    cfg = write_config(tmp_path)
    seed_device(tmp_path / "imd.sqlite3")

    assert main(["--config", cfg, "forget", DEV1]) == 0
    assert f"Forgot {DEV1}" in capsys.readouterr().out
    assert main(["--config", cfg, "forget", DEV1]) == 1
    assert "No known device" in capsys.readouterr().out


def test_forget_invalid_mac(tmp_path, capsys):
    cfg = write_config(tmp_path)
    assert main(["--config", cfg, "forget", "not-a-mac"]) == 2
    assert "invalid MAC" in capsys.readouterr().err


def test_run_once_no_notify(tmp_path, monkeypatch):
    cfg = write_config(tmp_path)
    fake = FakeSource([obs(DEV1, "192.168.0.10")])
    monkeypatch.setattr("imd.cli.IpNeighSource", lambda interface: fake)
    # wlan0 does not exist in containers; pretend it does.
    monkeypatch.setattr("imd.cli._interface_exists", lambda iface: True)

    assert main(["--config", cfg, "run", "--once", "--no-notify"]) == 0

    store = Store(str(tmp_path / "imd.sqlite3"))
    try:
        assert store.get_device(DEV1) is not None
        assert len(store.pending_notifications(10)) == 0  # LogNotifier "sent" them
        conn = sqlite3.connect(store.path)
        try:
            kinds = [r[0] for r in conn.execute("SELECT kind FROM events")]
        finally:
            conn.close()
        assert kinds == ["new_device"]
    finally:
        store.close()

    # Second run: device known -> no new events.
    fake.set_observations([obs(DEV1, "192.168.0.10")])
    assert main(["--config", cfg, "run", "--once", "--no-notify"]) == 0
    store = Store(str(tmp_path / "imd.sqlite3"))
    try:
        conn = sqlite3.connect(store.path)
        try:
            count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        finally:
            conn.close()
        assert count == 1
    finally:
        store.close()


def test_run_once_without_telegram_settings_fails(tmp_path, capsys):
    cfg = write_config(tmp_path)  # telegram section empty, no --no-notify
    assert main(["--config", cfg, "run", "--once"]) == 2
    err = capsys.readouterr().err
    assert "telegram" in err.lower()


def test_learning_anchor_persisted_and_relearn(tmp_path, monkeypatch):
    cfg = write_config(tmp_path, window_minutes=15)
    fake = FakeSource([])
    monkeypatch.setattr("imd.cli.IpNeighSource", lambda interface: fake)
    monkeypatch.setattr("imd.cli._interface_exists", lambda iface: True)
    db = tmp_path / "imd.sqlite3"

    def get_anchor():
        store = Store(str(db))
        try:
            return store.get_meta("learning_started_at")
        finally:
            store.close()

    assert main(["--config", cfg, "run", "--once", "--no-notify"]) == 0
    anchor1 = get_anchor()
    assert anchor1 is not None

    # A second run must NOT move the anchor (restart must not reopen the window).
    assert main(["--config", cfg, "run", "--once", "--no-notify"]) == 0
    assert get_anchor() == anchor1

    # --relearn resets the anchor to now.
    store = Store(str(db))
    try:
        store.set_meta("learning_started_at", "2001-01-01T00:00:00+00:00")
    finally:
        store.close()
    assert main(["--config", cfg, "run", "--once", "--no-notify", "--relearn"]) == 0
    anchor3 = get_anchor()
    assert anchor3 != "2001-01-01T00:00:00+00:00"
    assert anchor3 >= anchor1


def test_version(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert "0.1.0" in capsys.readouterr().out


def test_run_missing_interface_exit_1(tmp_path, monkeypatch, capsys):
    cfg = write_config(tmp_path)
    monkeypatch.setattr("imd.cli._interface_exists", lambda iface: False)
    assert main(["--config", cfg, "run", "--once", "--no-notify"]) == 1
    assert "not found" in capsys.readouterr().err


def test_run_passive_start_failure_exit_1(tmp_path, monkeypatch, capsys):
    cfg = write_config(tmp_path, passive_arp=True)

    class _BoomPassive:
        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            raise DiscoveryError("cannot start ARP capture")

        def stop(self):
            pass

    monkeypatch.setattr("imd.cli.PassiveArpSource", _BoomPassive)
    monkeypatch.setattr("imd.cli._interface_exists", lambda iface: True)
    assert main(["--config", cfg, "run", "--once", "--no-notify"]) == 1
    assert "cannot start ARP capture" in capsys.readouterr().err
