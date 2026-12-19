#!/usr/bin/env python3
"""Fake the exact external programs; never fall through to real tools."""
import json
import os
from pathlib import Path
import shlex
import sys
import time

root = Path(os.environ["BTSWITCH_FIXTURE"])
state_path = root / "state.json"
state = json.loads(state_path.read_text())
program = Path(sys.argv[0]).name
args = sys.argv[1:]
host = state["local_host"]
transport = "local"
if program == "ssh":
    with (root / "ssh.jsonl").open("a") as trace:
        print(json.dumps(args), file=trace)
    host, remote = args[-2:]
    assert host in {"desktop", "macbook", "spare"}, args
    assert host != state["local_host"], args
    program, *args = shlex.split(remote)
    transport = "ssh"

machine = state[host]
mac = "02:11:22:33:44:55"
assert args and (len(args) == 1 or args[1:] in ([mac], ["json", "--info", mac])), args
command = args[0]
with (root / "calls.jsonl").open("a") as trace:
    print(json.dumps([transport, host, program, command]), file=trace)
if machine.get("offline") or command in machine.get("offline_on", []):
    sys.exit(255)
if command in machine.get("slow", []):
    time.sleep(60)
if command in machine.get("fail_once", []):
    machine["fail_once"].remove(command)
    state_path.write_text(json.dumps(state))
    sys.exit(1)
if command in machine.get("failed", []):
    sys.exit(1)

if program == "bluetoothctl":
    assert host in {"desktop", "spare"}
    if command == "show":
        print("Controller 02:00:00:00:00:00 (public)")
        print(f"\tPowered: {'yes' if machine['powered'] else 'no'}")
    elif command == "info":
        print(f"Device {mac} (public)")
        print(f"\tPaired: {'yes' if machine['paired'] else 'no'}")
        print(f"\tConnected: {'yes' if machine['connected'] else 'no'}")
    else:
        assert command in {"connect", "disconnect"}, args
elif program == "blueutil":
    assert host == "macbook"
    if command == "--power":
        print(int(machine["powered"]))
    elif command == "--is-connected":
        print(int(machine["connected"]))
    elif command == "--format":
        assert args == ["--format", "json", "--info", mac], args
        print(json.dumps({"address": mac.lower().replace(":", "-"), "paired": machine["paired"]}))
    else:
        assert command in {"--connect", "--disconnect"}, args
else:
    raise AssertionError(program)

if command.lstrip("-") in {"connect", "disconnect"}:
    if command not in machine.get("noop", []):
        machine["connected"] = command.lstrip("-") == "connect"
    machine["offline_on"] = machine.get("offline_on", []) + machine.get("offline_after", {}).get(command, [])
    state_path.write_text(json.dumps(state))
