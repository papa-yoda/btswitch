# BTSwitch

Move a pre-paired Bluetooth peripheral, such as a Magic Trackpad, between registered macOS and Linux computers. Run the command from the computer that should initiate the switch; no computer is the permanent primary.

```sh
./btswitch status                 # Where is each registered device connected?
./btswitch pull trackpad          # Bring the trackpad to this computer
./btswitch push trackpad macbook  # Send the trackpad from this computer to macbook
```

## Before you start

Install these on **each** computer:

- Python 3.9+ and OpenSSL or LibreSSL with P-256 support. The LibreSSL included with macOS works.
- Linux: `bluetoothctl` (BlueZ). macOS: `blueutil` with JSON `--info` support (`brew install blueutil`).
- Bluetooth permissions for the account running BTSwitch, including its background service.
- Your peripheral paired separately with each operating system. Use the same device name and Bluetooth address on every computer.

Optional LAN discovery needs `zeroconf` and `ifaddr`. Install them before creating your configuration, using the Python environment you will keep active for BTSwitch:

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements.txt
```

Run these commands from the checkout. Configuration and keys live in `${XDG_CONFIG_HOME:-~/.config}/btswitch/` by default, outside the source tree, with private permissions. To use another location, pass `--config /absolute/private/path/config.json` as the **first** option to every command below, including `service install`. Setup does not overwrite an existing configuration or identity.

## Set up each computer

Run the appropriate command on each machine. Replace the host names, private LAN addresses, and peripheral address with your own.

```sh
# Desktop
./btswitch setup desktop --listen 192.168.1.10 --device trackpad=AA:BB:CC:DD:EE:FF

# MacBook
./btswitch setup macbook --listen 192.168.1.11 --device trackpad=AA:BB:CC:DD:EE:FF
```

`--listen` must be a loopback or private IPv4 address belonging to that computer. Add `--discovery` to both setup commands only if you installed the optional discovery packages and want BTSwitch to announce itself on your LAN. Otherwise, pair using the addresses above.

Allow inbound TCP port **47163** (or your chosen port) from trusted computers only. Do not expose it to the internet. BTSwitch does not configure firewalls. Use it only on a trusted network, and stop the agent on untrusted networks.

## Pair the computers once

Start the agent on both computers, leaving each terminal open:

```sh
./btswitch agent
```

In a second terminal on each computer, display its fingerprint:

```sh
./btswitch fingerprint
```

Now pair from **both** sides. At each prompt, enter the **other computer's** SHA-256 fingerprint, read from its own console or a trusted channel. Do not copy the unverified value printed in the pairing prompt itself.

```sh
# Desktop: pair with the MacBook
./btswitch pair macbook --ip 192.168.1.11 --allow trackpad

# MacBook: pair with the desktop
./btswitch pair desktop --ip 192.168.1.10 --allow trackpad
```

With discovery enabled, `./btswitch discover` lists nearby agents. You can then omit `--ip` and pair by the discovered name. Discovery only supplies an untrusted address hint; the fingerprint check still establishes trust.

Check the result on both computers:

```sh
./btswitch status
```

A successful status lists each registered device on every paired computer. Exit code `0` means all states were read; `1` means at least one is unknown. Endpoints are stored, so if a computer's IP address changes, revoke and re-pair that peer.

## Start automatically at login (optional)

Stop the foreground agents first, then on each computer:

```sh
./btswitch service install
```

This creates and starts a per-user systemd service or macOS LaunchAgent without `sudo`. Keep the checkout and Python environment in place. To stop and remove it, retaining your configuration and keys:

```sh
./btswitch service remove
```

## Daily use

- `./btswitch pull trackpad` — bring the device here. BTSwitch finds which paired computer holds it and releases it first.
- `./btswitch push trackpad macbook` — send a device that is connected here to a named computer.
- `./btswitch status` — check live connections without changing anything.

Start one handoff at a time. A destination must be reachable and ready before BTSwitch releases the device. If the result is unknown, run `status` on both computers before retrying.

## Devices and access

- **Add a device:** `./btswitch register mouse AA:BB:CC:DD:EE:01`. Register it on each computer that will use it, then grant access with `--allow mouse` when pairing. Repeat `--allow` for multiple devices. Existing peers must be revoked and re-paired to change their permissions.
- **Remove a computer:** `./btswitch revoke macbook` removes local trust. Revoke on both sides to make them forget each other. If a computer or its key is lost, revoke its identity on every remaining computer.
- **Protect keys:** never share or sync `<config>.key.pem`, the configuration, or its directory. A paired computer can disconnect or connect any device you allowed it to control. Start with a trackpad, not your only keyboard.
- **Identities changed between protocol versions:** setup never overwrites an existing config. To replace identities, stop the agents, move `~/.config/btswitch` aside, rerun setup on each computer, and pair again.

## Development

```sh
./scripts/test   # complete test suite with fake radios and local test agents
./scripts/lint   # Python syntax, example JSON, and whitespace checks
```

See [AGENTS.md](AGENTS.md) for project constraints and [TECHNICAL.md](TECHNICAL.md) for design and protocol details.

## More information

- [Technical reference](TECHNICAL.md) — protocol, security model, handoff behavior, limits, tests, and legacy SSH setup.
- [Product design](design.md) — goals and scope.
