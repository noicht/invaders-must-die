"""Tests for TOML config loading and validation."""

import os
import stat
from pathlib import Path

import pytest

from imd.config import Config, ConfigError, load_config
from imd.models import EventKind


def write_config(tmp_path: Path, text: str, name: str = "imd.toml") -> Path:
    path = tmp_path / name
    path.write_text(text)
    return path


def test_defaults(tmp_path):
    path = write_config(tmp_path, "")
    config = load_config(str(path))
    assert config.interface == "wlan0"
    assert config.poll_interval_seconds == 30.0
    assert config.absent_after_seconds == 900.0
    assert config.passive_arp is False
    assert config.resolve_hostnames is True
    assert config.oui_file is None
    assert config.window_minutes == 15.0
    assert config.bot_token == ""
    assert config.chat_id == ""
    assert config.notify_events == (EventKind.NEW_DEVICE,)
    assert config.log_level == "INFO"
    assert config.path == str(path)


def test_full_file(tmp_path):
    path = write_config(
        tmp_path,
        """
[network]
interface = "eth0"
poll_interval_seconds = 10
absent_after_seconds = 120
passive_arp = true
resolve_hostnames = false
oui_file = "/tmp/oui.txt"

[learning]
window_minutes = 0

[storage]
database = "data/imd.sqlite3"

[telegram]
bot_token = "123456:TEST-token_abc"
chat_id = 123456

[notify]
events = ["new_device", "device_returned", "device_absent"]

[logging]
level = "debug"
""",
    )
    config = load_config(str(path))
    assert config.interface == "eth0"
    assert config.poll_interval_seconds == 10.0
    assert config.absent_after_seconds == 120.0
    assert config.passive_arp is True
    assert config.resolve_hostnames is False
    assert config.oui_file == "/tmp/oui.txt"
    assert config.window_minutes == 0.0
    # relative database resolved against the config file's directory
    assert config.database == str(tmp_path / "data" / "imd.sqlite3")
    assert config.bot_token == "123456:TEST-token_abc"
    assert config.chat_id == "123456"  # integer chat_id stored as str
    assert config.notify_events == (
        EventKind.NEW_DEVICE,
        EventKind.DEVICE_RETURNED,
        EventKind.DEVICE_ABSENT,
    )
    assert config.log_level == "DEBUG"


def test_absolute_database_not_rewritten(tmp_path):
    path = write_config(
        tmp_path,
        '[storage]\ndatabase = "/var/lib/imd/imd.sqlite3"\n',
    )
    assert load_config(str(path)).database == "/var/lib/imd/imd.sqlite3"


@pytest.mark.parametrize(
    "text,match",
    [
        ("[bogus]\nx = 1\n", "unknown section"),
        ("[network]\nbogus = 1\n", "unknown key"),
        ('[network]\npoll_interval_seconds = "30"\n', "must be a number"),
        ("[network]\npoll_interval_seconds = true\n", "must be a number"),
        ('[network]\npassive_arp = "yes"\n', "must be a boolean"),
        ("[network]\ninterface = 42\n", "must be a string"),
        ("[network]\npoll_interval_seconds = 4\n", ">= 5"),
        ("[network]\nabsent_after_seconds = 20\n", ">= poll_interval"),
        ("[learning]\nwindow_minutes = -1\n", ">= 0"),
        ('[network]\ninterface = ""\n', "invalid"),
        ('[network]\ninterface = "bad iface!"\n', "invalid"),
        ('[network]\ninterface = "aaaaaaaaaaaaaaaa"\n', "invalid"),
        ('[notify]\nevents = ["bogus"]\n', "unknown notify event"),
        ('[notify]\nevents = ["device_learned"]\n', "unknown notify event"),
        ('[notify]\nevents = "new_device"\n', "list of event names"),
        ('[logging]\nlevel = "VERBOSE"\n', "level must be one of"),
        ("[telegram]\nchat_id = 1.5\n", "string or integer"),
        ("[telegram]\nbot_token = 123\n", "must be a string"),
        ('[network]\ninterface = "wlan0"\n[network]\n', "TOML"),
    ],
)
def test_validation_errors(tmp_path, text, match):
    path = write_config(tmp_path, text)
    with pytest.raises(ConfigError, match=match):
        load_config(str(path))


def test_notify_events_dedup_and_order(tmp_path):
    path = write_config(
        tmp_path, '[notify]\nevents = ["device_absent", "new_device", "device_absent"]\n'
    )
    config = load_config(str(path))
    assert config.notify_events == (EventKind.DEVICE_ABSENT, EventKind.NEW_DEVICE)


def test_env_overrides(tmp_path, monkeypatch):
    path = write_config(
        tmp_path,
        '[telegram]\nbot_token = "111:FILE-token_abc"\nchat_id = "111"\n',
    )
    path.chmod(0o600)  # avoid the permission warning noise
    monkeypatch.setenv("IMD_TELEGRAM_BOT_TOKEN", "222:ENV-token_xyz")
    monkeypatch.setenv("IMD_TELEGRAM_CHAT_ID", "999")
    config = load_config(str(path))
    assert config.bot_token == "222:ENV-token_xyz"
    assert config.chat_id == "999"


def test_empty_env_does_not_override(tmp_path, monkeypatch):
    path = write_config(tmp_path, '[telegram]\nbot_token = "111:FILE-token_abc"\n')
    path.chmod(0o600)
    monkeypatch.setenv("IMD_TELEGRAM_BOT_TOKEN", "")
    assert load_config(str(path)).bot_token == "111:FILE-token_abc"


def test_bad_bot_token_rejected_without_echo(tmp_path):
    bad = "not a token with spaces"
    path = write_config(tmp_path, f'[telegram]\nbot_token = "{bad}"\n')
    with pytest.raises(ConfigError) as excinfo:
        load_config(str(path))
    assert "does not look like a Telegram bot token" in str(excinfo.value)
    assert bad not in str(excinfo.value)


def test_bad_bot_token_from_env_rejected(tmp_path, monkeypatch):
    bad = "999:bad token\nwith newline"
    path = write_config(tmp_path, '[telegram]\nbot_token = "111:FILE-token_abc"\n')
    path.chmod(0o600)
    monkeypatch.setenv("IMD_TELEGRAM_BOT_TOKEN", bad)
    with pytest.raises(ConfigError) as excinfo:
        load_config(str(path))
    assert bad not in str(excinfo.value)


def test_empty_oui_file_treated_as_unset(tmp_path):
    path = write_config(tmp_path, '[network]\noui_file = ""\n')
    assert load_config(str(path)).oui_file is None


def test_imd_config_env_search(tmp_path, monkeypatch):
    path = write_config(tmp_path, '[network]\ninterface = "eth9"\n')
    monkeypatch.setenv("IMD_CONFIG", str(path))
    assert load_config().interface == "eth9"


def test_cwd_search(tmp_path, monkeypatch):
    path = write_config(tmp_path, '[network]\ninterface = "eth8"\n')
    monkeypatch.delenv("IMD_CONFIG", raising=False)
    monkeypatch.chdir(tmp_path)
    # ./imd.toml wins over ~/.config and /etc
    monkeypatch.setenv("HOME", str(tmp_path / "nohome"))
    assert load_config().interface == "eth8"
    assert load_config().path == str(path)


def test_no_config_found(tmp_path, monkeypatch):
    if Path("/etc/imd/config.toml").is_file():
        pytest.skip("/etc/imd/config.toml exists on this machine")
    monkeypatch.delenv("IMD_CONFIG", raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "nohome"))
    with pytest.raises(ConfigError, match="no config file found"):
        load_config()


def test_missing_explicit_path(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(str(tmp_path / "missing.toml"))


def test_missing_imd_config_env(tmp_path, monkeypatch):
    monkeypatch.setenv("IMD_CONFIG", str(tmp_path / "missing.toml"))
    with pytest.raises(ConfigError, match="IMD_CONFIG"):
        load_config()


def test_require_telegram(tmp_path):
    path = write_config(tmp_path, "")
    config = load_config(str(path))
    with pytest.raises(ConfigError, match="telegram"):
        config.require_telegram()
    config2 = Config(bot_token="t", chat_id="1")
    config2.require_telegram()  # must not raise


def test_token_file_permission_warning(tmp_path, caplog):
    import logging

    path = write_config(tmp_path, '[telegram]\nbot_token = "123456:TEST-token_abc"\n')
    path.chmod(0o644)
    with caplog.at_level(logging.WARNING):
        load_config(str(path))
    assert any("chmod 640" in r.message for r in caplog.records)

    caplog.clear()
    path.chmod(0o640)  # documented root:imd deployment: no warning
    with caplog.at_level(logging.WARNING):
        load_config(str(path))
    assert not any("chmod 640" in r.message for r in caplog.records)

    caplog.clear()
    path.chmod(0o600)
    with caplog.at_level(logging.WARNING):
        load_config(str(path))
    assert not any("chmod 640" in r.message for r in caplog.records)


def test_invalid_toml(tmp_path):
    path = write_config(tmp_path, "this is = = not toml [[[\n")
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_config(str(path))


@pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0,
    reason="root can read files regardless of permission bits",
)
def test_unreadable_file_is_config_error(tmp_path):
    path = write_config(tmp_path, "")
    path.chmod(0)
    try:
        with pytest.raises(ConfigError):
            load_config(str(path))
    finally:
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
