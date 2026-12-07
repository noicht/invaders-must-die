"""Command-line interface: ``imd run``, ``imd baseline``, ``imd forget``."""

import argparse
import logging
import signal
import sqlite3
import sys
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import __version__
from .config import Config, ConfigError, load_config
from .detector import DeviceDetector
from .discovery.base import DiscoveryError
from .discovery.neighbors import IpNeighSource
from .discovery.passive import PassiveArpSource
from .hostname import resolve_hostname
from .models import normalize_mac
from .notify import LogNotifier, Notifier, TelegramNotifier
from .runner import Runner
from .store import Store
from .vendor import OuiLookup

log = logging.getLogger(__name__)

_OWN_MAC_PATH = "/sys/class/net/{interface}/address"


def _interface_exists(interface: str) -> bool:
    return Path(f"/sys/class/net/{interface}").is_dir()


def _read_own_mac(interface: str) -> str | None:
    try:
        raw = Path(_OWN_MAC_PATH.format(interface=interface)).read_text(encoding="ascii").strip()
    except OSError:
        return None
    try:
        return normalize_mac(raw)
    except ValueError:
        return None


def build_runner(
    config: Config,
    store: Store,
    notifier: Notifier,
    *,
    relearn: bool = False,
) -> tuple[Runner, Callable[[], None]]:
    """Wire sources, detector and runner for ``config``.

    Returns ``(runner, cleanup)``; call ``cleanup()`` on exit to stop the
    passive sniffer and close the store.
    """
    now = datetime.now(UTC)
    started: datetime | None = None
    stored = store.get_meta("learning_started_at")
    if stored is not None and not relearn:
        try:
            started = datetime.fromisoformat(stored)
        except ValueError:
            started = None
    if started is None:
        # The learning window is anchored to the FIRST run and persisted in the
        # database: restarting the daemon must not reopen the window, or any
        # reboot would silently trust whoever joins next.
        started = now
        store.set_meta(
            "learning_started_at",
            started.astimezone(UTC).isoformat(timespec="seconds"),
        )
    if started.tzinfo is None:
        started = started.replace(tzinfo=UTC)
    learning_until = (
        started + timedelta(minutes=config.window_minutes) if config.window_minutes > 0 else None
    )

    own_mac = _read_own_mac(config.interface)

    passive = None
    if config.passive_arp:
        # Fail fast: the user explicitly asked for passive mode; running
        # without it is worse than a clear startup error (systemd retries).
        passive = PassiveArpSource(config.interface, own_mac=own_mac)
        passive.start()

    sources = [IpNeighSource(config.interface)]
    if passive is not None:
        sources.append(passive)

    detector = DeviceDetector(
        store,
        sources,
        absent_after=timedelta(seconds=config.absent_after_seconds),
        learning_until=learning_until,
        vendor_lookup=OuiLookup(config.oui_file).lookup,
        hostname_lookup=resolve_hostname if config.resolve_hostnames else None,
        ignore_macs={own_mac} if own_mac else (),
    )
    runner = Runner(
        store,
        [detector],
        notifier,
        interface=config.interface,
        poll_interval=config.poll_interval_seconds,
        notify_kinds=config.notify_events,
        learning_until=learning_until,
    )

    def cleanup() -> None:
        if passive is not None:
            passive.stop()
        store.close()

    return runner, cleanup


def _configure_logging(config: Config, verbose: bool) -> None:
    level = logging.DEBUG if verbose else getattr(logging, config.log_level, logging.INFO)
    logging.basicConfig(
        stream=sys.stderr,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        level=level,
        force=True,
    )


def _install_signal_handlers(stop: threading.Event) -> None:
    def _on_signal(signum: int, _frame) -> None:
        log.info("received signal %s, shutting down", signum)
        stop.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)


def _baseline_ts(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%d %H:%M")


def _cmd_run(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    _configure_logging(config, args.verbose)
    if args.no_notify:
        notifier: Notifier = LogNotifier()
    else:
        config.require_telegram()
        notifier = TelegramNotifier(config.bot_token, config.chat_id)
    if not _interface_exists(config.interface):
        raise DiscoveryError(f"interface {config.interface!r} not found")
    store = Store(config.database)
    try:
        runner, cleanup = build_runner(config, store, notifier, relearn=args.relearn)
    except Exception:
        store.close()
        raise
    try:
        if args.once:
            runner.run_once()
            return 0
        stop = threading.Event()
        _install_signal_handlers(stop)
        runner.run_forever(stop)
        return 0
    finally:
        cleanup()


_BASELINE_HEADER = ("MAC", "IP", "HOSTNAME", "VENDOR", "FIRST SEEN", "LAST SEEN", "STATE")


def _cmd_baseline(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    _configure_logging(config, args.verbose)
    store = Store(config.database)
    try:
        devices = store.list_devices()
    finally:
        store.close()
    if not devices:
        print("No known devices yet.")
        return 0
    rows = [
        (
            d.mac,
            d.ip or "-",
            d.hostname or "-",
            d.vendor or "-",
            _baseline_ts(d.first_seen),
            _baseline_ts(d.last_seen),
            "present" if d.present else "absent",
        )
        for d in devices
    ]
    table = [_BASELINE_HEADER, *rows]
    widths = [max(len(row[i]) for row in table) for i in range(len(_BASELINE_HEADER))]
    for row in table:
        print("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip())
    return 0


def _cmd_forget(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    _configure_logging(config, args.verbose)
    try:
        mac = normalize_mac(args.mac)
    except ValueError:
        print(f"imd: invalid MAC address: {args.mac!r}", file=sys.stderr)
        return 2
    store = Store(config.database)
    try:
        forgotten = store.forget(mac)
    finally:
        store.close()
    if forgotten:
        print(f"Forgot {mac}")
        return 0
    print(f"No known device with MAC {mac}")
    return 1


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="imd",
        description="Passive home-network sensor: alerts on unknown devices.",
    )
    parser.add_argument("--config", metavar="PATH", help="path to the TOML config file")
    parser.add_argument("-v", "--verbose", action="store_true", help="enable debug logging")
    parser.add_argument("--version", action="version", version=f"imd {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run the sensor")
    run.add_argument("--once", action="store_true", help="run a single poll cycle and exit")
    run.add_argument(
        "--no-notify",
        action="store_true",
        help="log notifications instead of sending them",
    )
    run.add_argument(
        "--relearn",
        action="store_true",
        help="restart the learning window now",
    )
    run.set_defaults(func=_cmd_run)

    baseline = sub.add_parser("baseline", help="list known devices")
    baseline.set_defaults(func=_cmd_baseline)

    forget = sub.add_parser("forget", help="remove a device from the baseline")
    forget.add_argument("mac", help="MAC address to forget")
    forget.set_defaults(func=_cmd_forget)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ConfigError as exc:
        print(f"imd: {exc}", file=sys.stderr)
        return 2
    except (DiscoveryError, OSError, sqlite3.Error) as exc:
        # Retryable runtime failures (missing interface, unreadable DB, ...).
        print(f"imd: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
