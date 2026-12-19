# BTSwitch — technical reference

This document covers implementation, trust, protocol, failure handling, and the legacy SSH mode. For installation and everyday commands, start with [README.md](README.md).

## Components

- `btswitch` — CLI, agent client, Bluetooth operations, handoff state machine, and legacy SSH mode.
- `bt_agent.py` — mutual-TLS transport, exact certificate pins, request validation, and per-config handoff lock.
- `bt_setup.py` — identity generation, setup, reciprocal pairing, device registration, revocation, and discovery command.
- `bt_platform.py` — per-user systemd/launchd definitions and opt-in mDNS advertisement/discovery.
- `tests/` — offline unit tests and a local two-agent integration test with fake Bluetooth tools.
- `requirements.txt` — optional discovery dependencies only (`zeroconf`, `ifaddr`).

Agent mode keeps the existing CLI commands but replaces SSH with a per-user background agent. There is no central server, cloud dependency, or general-purpose remote execution.

## Configuration and identity

An agent config is JSON:

```json
{
  "local_host": "desktop",
  "listen": "192.168.1.10",
  "port": 47163,
  "discovery": false,
  "devices": {"trackpad": "AA:BB:CC:DD:EE:FF"},
  "peers": {
    "macbook": {
      "ip": "192.168.1.11",
      "port": 47163,
      "cert": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
      "allow": ["trackpad"]
    }
  }
}
```

`listen` and peer `ip` values must be loopback or RFC 1918 IPv4 addresses. `port` is 1–65535. A peer's `allow` list contains only locally registered device names. Unknown or duplicate fields are rejected.

`setup` creates one self-signed P-256 certificate and private key with OpenSSL-compatible tools (including macOS LibreSSL), plus the JSON config. It generates the key with `ecparam` and the certificate with a temporary `req` configuration rather than `-addext`. Certificates have `CA:TRUE` and `keyCertSign` so older TLS stacks such as macOS LibreSSL can use them as pinned trust anchors; exact DER pin checks still reject every other certificate. By default they are stored in `${XDG_CONFIG_HOME:-~/.config}/btswitch/`: the directory is created with `0700` permissions, and the config, `<config>.cert.pem`, and `<config>.key.pem` have `0600` permissions. The private key is unencrypted at rest. Setup refuses to overwrite existing files; use a new config path rather than copying or sharing identities. Keep production configuration and identities outside the checkout.

Legacy SSH configs have `local_host`, `hosts` (`platform`, `ssh` alias), and `devices`. An agent config is distinguished by the `listen` key.

## Trust and network model

Pairing is a one-time, per-direction enrollment:

1. With both agents running, `pair` opens a TLS 1.2+ probe without client credentials and obtains the other host's certificate. The agent requests an optional client certificate during the handshake but rejects an absent or unpinned one before reading any request. This avoids requiring TLS 1.3, which older macOS LibreSSL builds lack.
2. The CLI displays its SHA-256 fingerprint and requires the operator to type the fingerprint obtained separately from the other computer.
3. On a match, the CLI stores the peer certificate, address, port, and device allowlist in the local config.

Pairing must be completed and fingerprint-checked on both hosts. A record is a pin, not a CA relationship. TLS handshakes validate certificates with standard certificate verification and the configured pins, then compare the presented DER certificate exactly with the current pin set. A certificate from an otherwise valid or trusted chain that is not explicitly pinned is rejected before the server reads application data. Revocation and allowlist changes are reloaded from the config on each connection and again when dispatching an established request, without restarting the agent. A removed peer is denied; its previous TLS session does not retain access.

Only the configured private IPv4 endpoint is bound; there is no wildcard listener. Loopback is the setup default. Peers must be explicitly paired, and each operation is checked against that peer's device allowlist. The protocol exposes no shell, file access, or arbitrary command. Operations are limited to connection status, readiness checks, connect, and disconnect.

A paired peer can disconnect or connect allowed devices. Treat pairing as a trust decision: a compromised paired computer can affect those peripherals, which is especially significant for keyboards and pointing devices. Restrict inbound TCP 47163 to trusted peers with your firewall and stop the agent on untrusted networks. BTSwitch does not manage firewall or router rules. An authenticated LAN peer can still hold a connection for a handshake timeout before authentication; the server is serial, so this can delay another request.

### Discovery

Discovery is off by default. `--discovery` requires an explicitly assigned RFC 1918 listen address and the optional packages. mDNS advertises only the local host name, configured IP, and port; it does not advertise the device list. `discover` returns endpoint hints and filters malformed, self, and excessive results. Discovery is not authentication: always verify fingerprints. Stored peer endpoints are not automatically updated after a DHCP change, so revoke and re-pair when a peer's address changes.

### Service definitions

`service install` writes a user-level `btswitch.service` under the systemd user directory or a `local.btswitch` LaunchAgent plist under `~/Library/LaunchAgents`. Definitions contain the resolved interpreter, checkout's `btswitch`, and absolute config path. They restart on failure (systemd with a burst limit, launchd with throttling) and require per-user service management only, not `sudo`. Installation refuses to replace an unmanaged or different definition; removal deletes only a BTSwitch-managed definition and keeps config and keys. Keep the checkout and Python environment at those paths. macOS GUI services get an explicit PATH that includes Homebrew locations; verify your Bluetooth tool and permissions are reachable from the service account.

## Handoff behavior

A live connection is distinct from a remembered pairing. If the destination already has the device connected, the command succeeds without interrupting it.

Before releasing anything, the destination must be reachable, Bluetooth powered on, and the device paired. `push` requires the device to be connected locally and never takes it from a third host. `pull` checks the paired hosts for a holder; it refuses to act if multiple hosts claim the device or any host's state is unknown. If no holder is known, it attempts a local connect.

The handoff is serial and cautious:

1. Disconnect the source (when there is one), then verify it reports disconnected.
2. Ask the destination to connect, then read live state to verify success. A command's exit status alone is not success.
3. If the destination is confirmed disconnected after a completed connect attempt, attempt recovery of the original source once and verify the outcome.
4. If the connect request or destination state is unconfirmed, do not attempt recovery: a late connect could contend with it. Report an unknown result and tell the operator to run `status`.

A destination that is offline or not ready causes no release and no queued transfer. A failed handoff exits `1`, even if recovery restored the original source. `status` prints every available row and exits `1` if any state is unknown, `0` if all are known. Command-line syntax errors exit `2`.

### Timing and concurrency

- TCP/TLS connection attempt timeout: 3 seconds.
- Bluetooth read/readiness subprocess deadline: 8 seconds; disconnect: 10 seconds; connect: 20 seconds.
- Release verification: up to five reads, 0.4 seconds apart after each read if needed.
- A failed or unconfirmed connect command is retried up to four times, one second apart; a successful command is verified with up to six reads, 0.5 seconds apart.
- Client request deadline: 45 seconds. Commands run serially; total time depends on paired hosts, devices, and checks performed.

A timeout or broken connection cannot prove a remote mutation was cancelled. A per-config local lock serializes handoffs for that config file and rejects incoming agent operations while held. This is not a distributed reservation: separate config copies or two computers initiating at once are not coordinated. Avoid concurrent handoffs. Readiness is preflight, not a reservation; verification checks Bluetooth link state, not pointer input or gestures. OS or peripheral automatic reconnection is outside BTSwitch's control. There is no group switching, TUI, or migration support.

## Protocol

One request is one newline-terminated UTF-8 JSON object, at most 1024 bytes, sent over a mutually authenticated TLS session. The only fields are `op` and `device`; `op` is one of `status`, `ready`, `connect`, or `disconnect`, and `device` is a registered name. The server answers with a single JSON object. `status` returns a boolean `connected`; mutations return `{"result":"ok"}`, or `failed`, `unconfirmed`, `denied`, `invalid`, or `busy`. A `failed` result includes a bounded human-readable `detail` field used in CLI errors and logs; clients accept only a string detail and bound what they display. Peer certificate pin, host identity, listen address, port, and discovery setting must still match the running agent; changes require restart. Peer additions, revocations, and allowlist changes take effect on subsequent connections and dispatch checks.

## Legacy SSH mode

SSH mode needs no agent or Python packages. Linux uses `bluetoothctl`; macOS uses `blueutil` with JSON `--info`. Tools must be on PATH for the SSH account and usable without `sudo`, pairing, or permission prompts. macOS Bluetooth privacy permissions and non-interactive PATH are common failure points.

Create the config in `${XDG_CONFIG_HOME:-~/.config}/btswitch/config.json` from `btswitch.example.json` (or pass `--config PATH` before the command). Set `local_host` to that computer, each host's `platform`, existing non-interactive OpenSSH aliases, and Bluetooth addresses. Only explicitly registered hosts are queried. BTSwitch does not enroll SSH keys, alter SSH configuration, or bypass host-key checking; use already-verified host keys and trusted aliases. SSH authentication and firewall config remain your responsibility. No remote script is installed: peer commands are limited to native Bluetooth tools.

Budget an SSH connection timeout of 3 seconds and 8 seconds per subprocess. Use the same one-initiator rule and handoff semantics above; SSH and timeouts cannot prove a remote operation was cancelled.

## Tests

```sh
./scripts/test
```

The suite uses temporary directories, fake `bluetoothctl`, `blueutil`, and `ssh` tools, and an integration test with two real local mutual-TLS agents. Coverage includes setup, reciprocal pairing, status, push, pull, revocation, allowlists, untrusted and unpinned certificates, malformed messages, discovery validation, individual service definitions, and recovery paths. No physical Bluetooth, LAN mDNS, SSH, or actual launchd/systemd installation was exercised; real hardware and macOS behavior remain unverified.
