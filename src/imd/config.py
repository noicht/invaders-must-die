"""Configuration loading and validation (TOML via tomllib)."""

import logging
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from .models import EventKind

log = logging.getLogger(__name__)


class ConfigError(Exception):
    """Raised when the configuration file is missing or invalid."""


_INTERFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
_BOT_TOKEN_RE = re.compile(r"^[0-9]+:[A-Za-z0-9_-]+$")
_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
_NOTIFY_EVENT_NAMES = {
    EventKind.NEW_DEVICE.value,
    EventKind.DEVICE_RETURNED.value,
    EventKind.DEVICE_ABSENT.value,
}

_SECTIONS = {
    "network": {
        "interface",
        "poll_interval_seconds",
        "absent_after_seconds",
        "passive_arp",
        "resolve_hostnames",
        "oui_file",
    },
    "learning": {"window_minutes"},
    "storage": {"database"},
    "telegram": {"bot_token", "chat_id"},
    "notify": {"events"},
    "logging": {"level"},
}


@dataclass(frozen=True)
class Config:
    interface: str = "wlan0"
    poll_interval_seconds: float = 30.0
    absent_after_seconds: float = 900.0
    passive_arp: bool = False
    resolve_hostnames: bool = True
    oui_file: str | None = None
    window_minutes: float = 15.0
    database: str = "/var/lib/imd/imd.sqlite3"
    bot_token: str = ""
    chat_id: str = ""
    notify_events: tuple[EventKind, ...] = (EventKind.NEW_DEVICE,)
    log_level: str = "INFO"
    path: str | None = None

    def require_telegram(self) -> None:
        """Raise ConfigError unless both Telegram credentials are set."""
        missing = []
        if not self.bot_token:
            missing.append("telegram.bot_token")
        if not self.chat_id:
            missing.append("telegram.chat_id")
        if missing:
            raise ConfigError(
                "Telegram notifications are not configured (missing: "
                + ", ".join(missing)
                + "). Set them in the config file or via IMD_TELEGRAM_BOT_TOKEN / "
                "IMD_TELEGRAM_CHAT_ID, or run with --no-notify."
            )


def _collect(data: dict, values: dict, config_path: Path) -> None:
    for section, table in data.items():
        allowed = _SECTIONS.get(section)
        if allowed is None:
            raise ConfigError(f"{config_path}: unknown section [{section}]")
        if not isinstance(table, dict):
            raise ConfigError(f"{config_path}: [{section}] must be a table")
        for key, value in table.items():
            if key not in allowed:
                raise ConfigError(f"{config_path}: unknown key '{key}' in [{section}]")
            values[key] = value


def _as_bool(value: object, key: str, config_path: Path) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{config_path}: [{key}] must be a boolean")
    return value


def _as_number(value: object, key: str, config_path: Path) -> float:
    # bool is a subclass of int in Python, so exclude it explicitly.
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{config_path}: [{key}] must be a number")
    return float(value)


def _as_str(value: object, key: str, config_path: Path) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{config_path}: [{key}] must be a string")
    return value


def _as_opt_str(values: dict, key: str, config_path: Path) -> str | None:
    if key not in values:
        return None
    return _as_str(values[key], key, config_path)


def _as_str_or_int(value: object, key: str, config_path: Path) -> str:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ConfigError(f"{config_path}: [{key}] must be a string or integer")
    return str(value)


def _as_event_list(value: object, config_path: Path) -> tuple[EventKind, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(
            f"{config_path}: [notify] events must be a list of event names "
            f"(any of: {', '.join(sorted(_NOTIFY_EVENT_NAMES))})"
        )
    kinds = []
    for name in value:
        if name not in _NOTIFY_EVENT_NAMES:
            raise ConfigError(
                f"{config_path}: unknown notify event '{name}' "
                f"(allowed: {', '.join(sorted(_NOTIFY_EVENT_NAMES))})"
            )
        kind = EventKind(name)
        if kind not in kinds:
            kinds.append(kind)
    return tuple(kinds)


def _find_config_path(explicit: str | None) -> Path:
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file():
            raise ConfigError(f"config file not found: {path}")
        return path
    env_path = os.environ.get("IMD_CONFIG")
    if env_path:
        path = Path(env_path).expanduser()
        if not path.is_file():
            raise ConfigError(f"config file from IMD_CONFIG not found: {path}")
        return path
    candidates = [
        Path.cwd() / "imd.toml",
        Path.home() / ".config" / "imd" / "config.toml",
        Path("/etc/imd/config.toml"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    searched = ", ".join(str(c) for c in candidates)
    raise ConfigError(
        f"no config file found; searched IMD_CONFIG, {searched} (or pass --config PATH)"
    )


def load_config(path: str | None = None) -> Config:
    """Load and validate the configuration.

    Search order when ``path`` is None: ``$IMD_CONFIG``, ``./imd.toml``,
    ``~/.config/imd/config.toml``, ``/etc/imd/config.toml``.
    """
    config_path = _find_config_path(path)
    try:
        with config_path.open("rb") as fh:
            data = tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{config_path}: invalid TOML: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"{config_path}: cannot read config file: {exc}") from exc

    values: dict[str, object] = {}
    _collect(data, values, config_path)

    def get(key: str, default: object) -> object:
        return values.get(key, default)

    interface = _as_str(get("interface", "wlan0"), "network.interface", config_path)
    if not _INTERFACE_RE.fullmatch(interface):
        raise ConfigError(
            f"{config_path}: [network] interface {interface!r} is invalid "
            "(expected 1-15 chars of A-Z a-z 0-9 _ . -)"
        )

    poll_interval = _as_number(
        get("poll_interval_seconds", 30), "network.poll_interval_seconds", config_path
    )
    if poll_interval < 5:
        raise ConfigError(f"{config_path}: [network] poll_interval_seconds must be >= 5")

    absent_after = _as_number(
        get("absent_after_seconds", 900), "network.absent_after_seconds", config_path
    )
    if absent_after < poll_interval:
        raise ConfigError(
            f"{config_path}: [network] absent_after_seconds must be >= poll_interval_seconds"
        )

    passive_arp = _as_bool(get("passive_arp", False), "network.passive_arp", config_path)
    resolve_hostnames = _as_bool(
        get("resolve_hostnames", True), "network.resolve_hostnames", config_path
    )
    oui_file = _as_opt_str(values, "oui_file", config_path)
    if oui_file == "":
        oui_file = None

    window_minutes = _as_number(get("window_minutes", 15), "learning.window_minutes", config_path)
    if window_minutes < 0:
        raise ConfigError(f"{config_path}: [learning] window_minutes must be >= 0")

    database = _as_str(get("database", "/var/lib/imd/imd.sqlite3"), "storage.database", config_path)
    if not Path(database).is_absolute():
        database = str(config_path.parent / database)

    file_token = _as_str(get("bot_token", ""), "telegram.bot_token", config_path)
    file_chat_id = _as_str_or_int(get("chat_id", ""), "telegram.chat_id", config_path)

    if "events" in values:
        notify_events = _as_event_list(values["events"], config_path)
    else:
        notify_events = (EventKind.NEW_DEVICE,)

    level = _as_str(get("level", "INFO"), "logging.level", config_path).upper()
    if level not in _LOG_LEVELS:
        raise ConfigError(
            f"{config_path}: [logging] level must be one of " + ", ".join(sorted(_LOG_LEVELS))
        )

    bot_token = os.environ.get("IMD_TELEGRAM_BOT_TOKEN") or file_token
    chat_id = os.environ.get("IMD_TELEGRAM_CHAT_ID") or file_chat_id

    if bot_token and not _BOT_TOKEN_RE.fullmatch(bot_token):
        # Never echo the value: a malformed token can carry whitespace or
        # control chars that later leak into exception messages via URLs.
        raise ConfigError(
            f"{config_path}: telegram.bot_token does not look like a Telegram "
            "bot token (expected '<digits>:<secret>')"
        )

    if file_token:
        try:
            mode = config_path.stat().st_mode
        except OSError:
            mode = 0
        # Group-readable is the documented deployment (root:imd 0640); only
        # world-readable files are a problem.
        if mode & 0o007:
            log.warning(
                "%s contains a Telegram bot token readable by other users; "
                "restrict it, e.g. 'chmod 640 %s'",
                config_path,
                config_path,
            )

    return Config(
        interface=interface,
        poll_interval_seconds=poll_interval,
        absent_after_seconds=absent_after,
        passive_arp=passive_arp,
        resolve_hostnames=resolve_hostnames,
        oui_file=oui_file,
        window_minutes=window_minutes,
        database=database,
        bot_token=bot_token,
        chat_id=chat_id,
        notify_events=notify_events,
        log_level=level,
        path=str(config_path),
    )
