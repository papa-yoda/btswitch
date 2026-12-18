# BTSwitch — agent instructions

BTSwitch moves pre-paired Bluetooth peripherals between macOS and Linux computers. Agent mode is the default wiring; legacy SSH mode is retained. This is a per-user desktop utility, not an HTTP service.

## Layout

- `btswitch` — executable CLI, client, Bluetooth operations, handoff state machine, and legacy SSH mode.
- `bt_agent.py` — pinned mutual-TLS transport, validation, and handoff lock.
- `bt_setup.py` — identity setup, pairing, registration, revocation, and discovery command.
- `bt_platform.py` — per-user service definitions and opt-in mDNS.
- `tests/` — isolated tests using fake Bluetooth tools and local loopback agents.
- `README.md` — end-user setup and use. `TECHNICAL.md` — implementation and security reference. `design.md` — product scope.

## Constraints

- Keep the core Python 3.10+ standard-library only. `zeroconf` and `ifaddr` are optional discovery dependencies in `requirements.txt`; do not add a framework or a background dependency for features that do not need it.
- This runs on each computer beside the OS Bluetooth stack, not in a homelab container. Do not add Docker Compose, Traefik, a web UI, or a central server without a concrete requirement.
- Live configuration and identities belong in `${XDG_CONFIG_HOME:-~/.config}/btswitch/`, outside the checkout. Never commit configs, keys, certificates, `.venv`, or generated data.
- Preserve fail-closed behavior: exact certificate pins, mutual TLS, per-device allowlists, private/loopback addresses only, no arbitrary remote commands, and no release before destination readiness or success before live verification. Revocation and allowlist changes must take effect without restarting the agent.
- Keep destructive/uncertain handoff branches covered by tests. A failed or unconfirmed remote command must not trigger blind recovery.
- Update `README.md` for user-visible setup or commands and `TECHNICAL.md` for protocol, trust, limits, or legacy SSH changes. Keep both concise and do not duplicate the same explanation.
- Tests must use `tests/fake_tool.py` or temporary loopback TLS identities. Do not touch real Bluetooth adapters, SSH, systemd, or launchd in automated tests.

## Checks

Run from the repository root:

```sh
./scripts/test
./scripts/lint
git diff --check
```

The full suite must pass before publishing. Real Bluetooth hardware, macOS permissions, LAN mDNS, and actual service installation are verified manually on the target computers.
