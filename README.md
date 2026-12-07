# invaders-must-die

A **defensive, passive** network sensor for your own home network, designed to
run on a Raspberry Pi Zero 2W. It learns the set of known devices (by MAC
address) and sends a Telegram alert when an unknown device appears.

## What it is — and what it is not

`imd` is strictly **read-only**. It reads the kernel neighbor table
(`ip neigh`) and, optionally, listens to ARP broadcasts already present on
the wire. It **never** scans, probes, pings, sends ARP requests, redirects,
intercepts or modifies any traffic. There is no nmap, no sweep, nothing that
could be mistaken for an attack by other devices on your network.

Phase 1 scope: detect *that* an unknown device joined. Identifying *what* it
is doing comes later (see Roadmap).

## How it works

Each poll cycle (`poll_interval_seconds`, default 30 s) every configured
discovery source reports the devices it can currently see:

- **`neigh`** — the kernel neighbor table via `ip -json neigh show dev
  <iface>`. Only entries in `REACHABLE` state count as fresh presence;
  `STALE`/`DELAY`/`PROBE`/`PERMANENT` entries are known-but-unconfirmed and
  never refresh `last_seen`. If `ip` is missing or fails, the source falls
  back to parsing `/proc/net/arp` (those entries are never fresh).
- **`arp`** (optional, `passive_arp = true`) — a listen-only scapy sniffer on
  ARP frames. Every distinct sender MAC/IP seen since the last poll is
  reported as fresh. Requires the `passive` extra (`pip install
  '.[passive]'`) and `libpcap0.8`; the systemd unit already grants
  `CAP_NET_RAW`. If the capture cannot be started (e.g. missing
  `CAP_NET_RAW`), `imd run` fails fast with exit 1 and systemd retries —
  it never silently runs without the requested passive mode. If the sniffer
  thread dies later (e.g. Wi-Fi dropped), `observe()` restarts it
  automatically.

Observations are merged per MAC and compared against the SQLite baseline:

- unknown MAC → `new_device` event (alert) — or `device_learned`, added
  silently, while the learning window is open;
- known device freshly seen after being marked absent → `device_returned`;
- known device unconfirmed for `absent_after_seconds` → `device_absent`;
- everything is persisted in `events` as an audit trail.

**Learning mode** is anchored to the *first* run and persisted in the
database (`meta.learning_started_at`), so restarting the daemon does not
reopen the window — otherwise any reboot would silently trust whoever joins
next. Use `imd run --relearn` to deliberately restart it.

**Notifications** are queued in the `events` table (`notify='pending'`) and
flushed after each cycle, oldest first, capped per cycle to respect Telegram
rate limits. If sending fails, the event stays pending and is retried on the
next cycle — a Wi-Fi dropout never loses an alert. By default only
`new_device` is notified; `device_returned`/`device_absent` are recorded but
not sent.

## Requirements

- Raspberry Pi OS Bookworm (or any Linux) with Python ≥ 3.11 — tested on
  Python 3.11/3.14, stdlib only.
- `iproute2` (for `ip neigh`); `/proc/net/arp` as automatic fallback.
- Optional: `ieee-data`/`nmap`/`hwdata` OUI files for vendor names
  (`/usr/share/nmap/nmap-mac-prefixes`, `/usr/share/hwdata/oui.txt`, …).
- Optional: `libpcap0.8` + the `passive` extra for ARP listening.

## Install on the Pi

```sh
sudo apt update
sudo apt install -y python3-venv python3-pip
sudo apt install -y ieee-data        # optional: vendor names
sudo apt install -y libpcap0.8        # only if you want passive_arp
                                      # (package is libpcap0.8t64 on Debian 13 / Pi OS Trixie)

sudo useradd --system --no-create-home --shell /usr/sbin/nologin imd
sudo mkdir -p /opt/invaders-must-die /etc/imd
sudo git clone <repo-url> /opt/invaders-must-die   # or copy this checkout (without .venv)
cd /opt/invaders-must-die
sudo python3 -m venv .venv
sudo .venv/bin/pip install .            # add '.[passive]' for ARP listening

sudo cp config/imd.example.toml /etc/imd/config.toml
sudo chown root:imd /etc/imd/config.toml
sudo chmod 640 /etc/imd/config.toml     # contains the bot token!

sudo cp deploy/imd.service /etc/systemd/system/imd.service
sudo systemctl daemon-reload
sudo systemctl enable --now imd
journalctl -u imd -f
```

The unit runs as `User=imd`, keeps state in `/var/lib/imd` (`StateDirectory`),
and grants `CAP_NET_RAW` only for the optional passive ARP listener.

### Verify it works

1. On first start the daemon announces itself on Telegram: *"Sensor started
   on wlan0. Known devices: N. Learning mode until ..."*. If that message
   does not arrive, check `journalctl -u imd` — a bad bot token or chat id
   is logged on every cycle.
2. After the learning window has closed, run
   `sudo -u imd /opt/invaders-must-die/.venv/bin/imd --config /etc/imd/config.toml forget <MAC of your phone>`,
   toggle the phone's Wi-Fi off/on, and expect a *"New device"* alert —
   with `passive_arp` enabled it should arrive within one poll interval of
   the phone's ARP broadcast.

## Telegram bot setup

1. In Telegram, talk to **@BotFather** → `/newbot` → copy the bot token.
2. Send any message to your new bot (it must see you once).
3. Open `https://api.telegram.org/bot<TOKEN>/getUpdates` in a browser and
   read `message.chat.id` (a number, possibly negative for groups).
4. Put both in `[telegram]` of the config, or use the environment variables
   `IMD_TELEGRAM_BOT_TOKEN` / `IMD_TELEGRAM_CHAT_ID` (handy for systemd
   `EnvironmentFile=`).

Messages are plain text — `parse_mode` is deliberately not set, so
hostnames and vendor strings are never interpreted as markup.

## Configuration

`imd` reads the first of: `--config PATH`, `$IMD_CONFIG`, `./imd.toml`,
`~/.config/imd/config.toml`, `/etc/imd/config.toml`.

| Key | Default | Meaning |
| --- | --- | --- |
| `network.interface` | `"wlan0"` | interface to watch (1–15 chars) |
| `network.poll_interval_seconds` | `30` | poll period, ≥ 5 |
| `network.absent_after_seconds` | `900` | unconfirmed-for this long → absent, ≥ poll interval |
| `network.passive_arp` | `false` | listen to ARP broadcasts (needs `[passive]` + `CAP_NET_RAW`) |
| `network.resolve_hostnames` | `true` | reverse DNS through the system resolver (2 s timeout) |
| `network.oui_file` | auto | OUI database path (else first found of the usual locations) |
| `learning.window_minutes` | `15` | learning window anchored to first run; `0` disables |
| `storage.database` | `/var/lib/imd/imd.sqlite3` | SQLite path; relative → resolved against the config dir |
| `telegram.bot_token` / `chat_id` | `""` | BotFather token / chat id (env vars override) |
| `notify.events` | `["new_device"]` | any of `new_device`, `device_returned`, `device_absent` |
| `logging.level` | `"INFO"` | `DEBUG`/`INFO`/`WARNING`/`ERROR`/`CRITICAL` |

See `config/imd.example.toml` for a commented template. Unknown sections or
keys, wrong types and out-of-range values are rejected with a clear error.
If the config file contains a token and is readable by *other* users, a
warning suggests restricting it (e.g. `chmod 640`); group-readable
`root:imd 0640` — the documented deployment — is fine.

## CLI

Global options (`--config`, `-v/--verbose`, `--version`) go **before** the
subcommand:

```sh
imd --config /etc/imd/config.toml run
imd -v run --once
```

```sh
imd run                 # daemon loop (SIGTERM/SIGINT for clean stop)
imd run --once         # single poll cycle
imd run --once --no-notify   # log notifications instead of sending
imd run --relearn       # restart the learning window now
imd baseline            # aligned table of known devices
imd forget aa:bb:cc:dd:ee:ff
imd --version
```

To inspect or edit the baseline of a running service, run the CLI as the
service user against the service database:

```sh
sudo -u imd /opt/invaders-must-die/.venv/bin/imd \
    --config /etc/imd/config.toml baseline
sudo -u imd /opt/invaders-must-die/.venv/bin/imd \
    --config /etc/imd/config.toml forget aa:bb:cc:dd:ee:ff
```

`baseline` and `forget` only need `[storage]` — they work without Telegram
settings and without touching the network.

### Exit codes

- `0` — success.
- `1` — runtime failure (missing interface, unreadable database, failed
  passive capture, ...). systemd retries these (`Restart=on-failure`).
- `2` — configuration error (bad/missing config, invalid MAC argument,
  missing Telegram settings). Not retried (`RestartPreventExitStatus=2`).

## Development

```sh
make install   # venv + '.[dev,passive]'
make test      # pytest
make lint      # ruff check + ruff format --check
make run       # imd --config imd.toml run
```

## Limitations

Be aware of what passive sensing can and cannot see:

1. **The neighbor table only contains hosts that exchanged ARP/NDP with the
   Pi itself.** On a quiet Pi, neighbor-table-only mode can miss devices
   that never talk to it. Enabling `passive_arp` (ARP broadcasts emitted by
   devices joining the network) is strongly recommended for reliable
   new-device detection.
2. **Presence/absence is only as good as passive evidence.** `device_absent`
   and `device_returned` are recorded but not notified by default, because a
   silent device is not necessarily a gone device.
3. **A device cloning a known MAC is not detected** — the baseline keys on
   MAC only.
4. **Randomized/private MACs** (phones, laptops) appear as new devices per
   network and have no vendor; their vendor line reads
   `unknown (randomized/private MAC)`.
5. **AP/client isolation** hides other wireless clients from each other, so
   the Pi may simply never see some devices' traffic.

## Roadmap

- **Phase 2** — service/port diffing of the user's own subnet, reusing
  GLEP's nmap wrapper behind a scope guard pinned to the local subnet.
  Plugs in as another `Detector`.
- **Phase 3** — a typed decision-model classifier triaging alerts as
  expected/benign/suspect; sits between detectors and the notifier.
- **Phase 4** — containment through the user's own router/firewall (MAC
  block or quarantine VLAN with a captive-portal landing page). Explicitly
  *no* ARP spoofing, *no* deauth, *no* traffic interception.
