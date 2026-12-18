import fcntl
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
from typing import Any
import unittest


ROOT = Path(__file__).resolve().parents[1]
MAC = "02:11:22:33:44:55"


def loopback_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@unittest.skipUnless(shutil.which("openssl"), "test certificates require openssl")
@unittest.skipUnless(sys.platform.startswith("linux"), "fixture peripheral emulates BlueZ")
class AgentTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        cls.fixtures = Path(scratch.name)
        for name in ("desktop", "mac", "stranger"):
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                "-subj", f"/CN={name}", "-config", os.devnull, "-addext", "basicConstraints=critical,CA:TRUE",
                "-keyout", str(cls.fixtures / f"{name}.key"),
                "-out", str(cls.fixtures / f"{name}.pem"),
            ], check=True, capture_output=True, timeout=15)
        subprocess.run([
            "openssl", "req", "-new", "-key", str(cls.fixtures / "stranger.key"),
            "-subj", "/CN=chain-valid-but-not-pinned", "-out", str(cls.fixtures / "child.csr"),
        ], check=True, capture_output=True, timeout=15)
        subprocess.run([
            "openssl", "x509", "-req", "-days", "2", "-in", str(cls.fixtures / "child.csr"),
            "-CA", str(cls.fixtures / "desktop.pem"), "-CAkey", str(cls.fixtures / "desktop.key"),
            "-set_serial", "2", "-out", str(cls.fixtures / "child.pem"),
        ], check=True, capture_output=True, timeout=15)
        shutil.copy2(cls.fixtures / "stranger.key", cls.fixtures / "child.key")

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.script = self.root / "btswitch"
        shutil.copy2(ROOT / "btswitch", self.script)
        if (ROOT / "bt_agent.py").exists():
            shutil.copy2(ROOT / "bt_agent.py", self.root)
        (self.root / "bt_platform.py").write_text("""
from contextlib import contextmanager
from pathlib import Path
import os

@contextmanager
def advertise(cfg):
    with (Path(os.environ['BTSWITCH_FIXTURE']) / 'discovery').open('a') as trace:
        print(cfg['local_host'], cfg['listen'], cfg['port'], file=trace, flush=True)
        try:
            yield
        finally:
            print('stopped', file=trace, flush=True)
""")
        (self.root / "bt_setup.py").write_text("""
def add_commands(subparsers):
    commands = ("setup", "discover", "pair", "revoke", "service")
    for name in commands:
        subparsers.add_parser(name)
    return iter(commands)

def run(args, path):
    print(f'{args.command}: {path.name}')
    return 0

def cert_paths(path):
    return path.with_suffix('.pem'), path.with_suffix('.key')
""")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        (self.bin / "python3").symlink_to(sys.executable)
        shutil.copy2(ROOT / "tests" / "fake_tool.py", self.bin / "bluetoothctl")
        (self.bin / "bluetoothctl").chmod(0o700)
        (self.bin / "ssh").write_text("#!/bin/sh\nprintf called > \"$BTSWITCH_FIXTURE/ssh-called\"\nexit 99\n")
        (self.bin / "ssh").chmod(0o700)
        self.peer_port = loopback_port()
        self.configs: dict[str, dict[str, Any]] = {}
        for name, peer, port, peer_port in (
                ("desktop", "mac", loopback_port(), self.peer_port),
                ("mac", "desktop", self.peer_port, loopback_port())):
            self.configs[name] = {
                "local_host": name, "listen": "127.0.0.1", "port": port, "discovery": False,
                "devices": {"trackpad": MAC},
                "peers": {peer: {"ip": "127.0.0.1", "port": peer_port, "cert": self.pem(peer),
                                 "allow": ["trackpad"]}},
            }
            self.save(name)
            for suffix in ("pem", "key"):
                shutil.copy2(self.fixtures / f"{name}.{suffix}", self.root)
            (self.root / name).mkdir()
            self.state_path(name).write_text(json.dumps({
                "local_host": "desktop",  # both fake peripherals use the BlueZ fixture
                "desktop": {"powered": True, "paired": True, "connected": name == "mac"},
            }))

    def pem(self, name):
        return (self.fixtures / f"{name}.pem").read_text()

    def save(self, name):
        path = self.root / f"{name}.json"
        draft = path.with_suffix(".new")
        draft.write_text(json.dumps(self.configs[name]))
        draft.replace(path)

    def state_path(self, name):
        return self.root / name / "state.json"

    def command(self, name, *args):
        return [str(self.script), "--config", str(self.root / f"{name}.json"), *args]

    def env(self, name):
        return {**os.environ, "PATH": str(self.bin), "PYTHONDONTWRITEBYTECODE": "1",
                "BTSWITCH_FIXTURE": str(self.root / name)}

    def cli(self, name, *args):
        return subprocess.run(self.command(name, *args), env=self.env(name),
                              capture_output=True, text=True, timeout=30, check=False)

    def start_agent(self, name):
        agent = subprocess.Popen(self.command(name, "agent"), env=self.env(name),
                                 stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)

        def reap():
            if agent.poll() is None:
                agent.terminate()
            try:
                agent.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                agent.kill()
                agent.communicate(timeout=5)

        self.addCleanup(reap)
        assert agent.stderr is not None
        self.assertTrue(select.select([agent.stderr], [], [], 5)[0], "agent did not start")
        line = agent.stderr.readline()
        self.assertIn("agent listening on 127.0.0.1:", line)
        return agent

    def raw_client(self, identity="desktop", trust=None):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.load_verify_locations(cadata=trust or self.pem("mac"))
        if identity is not None:
            ctx.load_cert_chain(self.fixtures / f"{identity}.pem", self.fixtures / f"{identity}.key")
        with socket.create_connection(("127.0.0.1", self.peer_port), timeout=4) as raw:
            return ctx.wrap_socket(raw.dup())

    def raw_request(self, sock, payload):
        sock.sendall(payload)
        with sock.makefile("rb") as stream:
            return stream.readline()

    def test_rejects_incoming_operation_during_local_handoff_after_config_replace(self):
        self.start_agent("mac")
        lock = self.root / "mac.json.handoff.lock"
        with lock.open("a") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.save("mac")
            with self.raw_client() as sock:
                self.assertEqual(json.loads(self.raw_request(sock, b'{"op":"disconnect","device":"trackpad"}\n')),
                                 {"result": "busy"})
        self.assertTrue(self.connected("mac"))
        self.assertFalse((self.root / "mac" / "calls.jsonl").exists())

    def test_rejects_local_handoff_during_guard(self):
        with (self.root / "desktop.json.handoff.lock").open("a") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = self.cli("desktop", "pull", "trackpad")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("another handoff", result.stderr)
        self.assertFalse((self.root / "desktop" / "calls.jsonl").exists())

    def test_discovery_context_wraps_foreground_agent_and_its_cleanup(self):
        self.configs["mac"]["discovery"] = True
        self.save("mac")
        agent = self.start_agent("mac")
        trace = self.root / "mac" / "discovery"
        self.assertTrue(trace.exists(), "advertise was not entered")
        self.assertEqual(trace.read_text(), f"mac 127.0.0.1 {self.peer_port}\n")
        agent.send_signal(signal.SIGTERM)
        self.assertEqual(agent.wait(timeout=5), 0)
        self.assertTrue(trace.read_text().endswith("stopped\n"))

    def assert_not_probed(self, name="mac"):
        self.assertFalse((self.root / name / "calls.jsonl").exists())
        self.assertTrue(self.connected("mac"))

    def test_server_requires_client_certificate(self):
        self.start_agent("mac")
        try:
            with self.raw_client(identity=None) as sock:
                self.assertEqual(self.raw_request(sock, b'{"op":"disconnect","device":"trackpad"}\n'), b"")
        except (ssl.SSLError, ConnectionResetError):
            pass
        self.assert_not_probed()

    def test_server_rejects_untrusted_client_certificate(self):
        self.start_agent("mac")
        try:
            with self.raw_client(identity="stranger") as sock:
                self.assertEqual(self.raw_request(sock, b'{"op":"disconnect","device":"trackpad"}\n'), b"")
        except (ssl.SSLError, ConnectionResetError):
            pass
        self.assert_not_probed()

    def test_server_rejects_chain_valid_but_unpinned_client_before_request(self):
        self.start_agent("mac")
        with self.raw_client(identity="child") as sock:
            sock.settimeout(1)
            self.assertEqual(sock.recv(1), b"")  # TLS authenticated the chain; do not wait for a request
        self.assert_not_probed()

    def test_malformed_operation_type_is_rejected_without_stopping_agent(self):
        self.start_agent("mac")
        with self.raw_client() as sock:
            response = self.raw_request(sock, b'{"op":["disconnect"],"device":"trackpad"}\n')
            self.assertEqual(json.loads(response), {"result": "invalid"})
        self.assertTrue(self.connected("mac"))

    def test_client_rejects_chain_valid_but_unpinned_server(self):
        for suffix in ("pem", "key"):
            shutil.copy2(self.fixtures / f"child.{suffix}", self.root / f"mac.{suffix}")
        self.configs["desktop"]["peers"]["mac"]["cert"] = self.pem("desktop")
        self.save("desktop")
        self.start_agent("mac")
        result = self.cli("desktop", "status")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("agent server certificate does not match its pin", result.stdout)
        self.assert_not_probed()

    def test_revocation_applies_after_handshake_without_restart(self):
        self.start_agent("mac")
        with self.raw_client() as sock:
            del self.configs["mac"]["peers"]["desktop"]
            self.save("mac")
            self.assertEqual(json.loads(self.raw_request(sock, b'{"op":"disconnect","device":"trackpad"}\n')),
                             {"result": "denied"})
        result = self.cli("desktop", "status")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("trackpad mac: unknown", result.stdout)
        self.assert_not_probed()

    def test_pinned_peer_cannot_act_on_device_outside_allowlist(self):
        self.configs["mac"]["peers"]["desktop"]["allow"] = []
        self.save("mac")
        self.start_agent("mac")
        with self.raw_client() as sock:
            self.assertEqual(json.loads(self.raw_request(sock, b'{"op":"disconnect","device":"trackpad"}\n')),
                             {"result": "denied"})
        self.assert_not_probed()

    def test_rejects_invalid_and_oversize_protocol_before_peripheral_access(self):
        self.start_agent("mac")
        for payload in (
            b'{"op":"run","device":"trackpad"}\n',
            b'{"op":"disconnect","device":"trackpad","address":"02:11:22:33:44:55"}\n',
            b'{"op":"disconnect","device":"trackpad; id"}\n',
            b'{"op":"status","op":"disconnect","device":"trackpad"}\n',
            b'{"op":"disconnect","device":"trackpad"}' + b" " * 1024 + b"\n",
        ):
            with self.subTest(payload=payload[:80]), self.raw_client() as sock:
                reply = self.raw_request(sock, payload)
                if reply:
                    self.assertEqual(json.loads(reply), {"result": "invalid"})
        self.assert_not_probed()

    def test_agent_rejects_invalid_bind_and_peer_config(self):
        import copy
        baseline = self.configs["mac"]
        for section, key, value in (
            (None, "listen", "0.0.0.0"), (None, "listen", "::1"), (None, "listen", "8.8.8.8"),
            (None, "listen", "localhost"), (None, "port", True), (None, "discovery", 1),
            ("desktop", "ip", "0.0.0.0"), ("desktop", "ip", "169.254.1.2"),
            ("desktop", "ip", "100.64.0.1"), ("desktop", "port", 65536),
            ("desktop", "allow", ["unregistered"]), ("desktop", "cert", self.pem("desktop") * 2),
        ):
            with self.subTest(section=section, key=key, value=str(value)[:40]):
                cfg = copy.deepcopy(baseline)
                target = cfg if section is None else cfg["peers"][section]
                target[key] = value
                self.configs["mac"] = cfg
                self.save("mac")
                result = self.cli("mac", "status")
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertNotIn("Traceback", result.stderr)
        self.assert_not_probed()

    def test_setup_dispatch_does_not_require_existing_config(self):
        (self.root / "desktop.json").unlink()
        for command in ("setup", "discover", "pair", "revoke", "service"):
            result = self.cli("desktop", command)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), f"{command}: desktop.json")

    def connected(self, name):
        return json.loads(self.state_path(name).read_text())["desktop"]["connected"]

    def test_pull_releases_peer_then_connects_here(self):
        self.start_agent("mac")
        result = self.cli("desktop", "pull", "trackpad")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.connected("desktop"))
        self.assertFalse(self.connected("mac"))
        self.assertIn("trackpad connected on desktop", result.stdout)
        self.assertFalse((self.root / "desktop" / "ssh-called").exists())

    def test_push_releases_here_then_connects_peer(self):
        self.start_agent("mac")
        self.assertEqual(self.cli("desktop", "pull", "trackpad").returncode, 0)
        result = self.cli("desktop", "push", "trackpad", "mac")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.connected("desktop"))
        self.assertTrue(self.connected("mac"))
        self.assertIn("trackpad connected on mac", result.stdout)

    def test_unconfirmed_peer_connect_does_not_recover_source(self):
        for name in ("desktop", "mac"):
            path = self.state_path(name)
            state = json.loads(path.read_text())
            state["desktop"]["connected"] = name == "desktop"
            if name == "mac":
                state["desktop"]["slow"] = ["connect"]
            path.write_text(json.dumps(state))
        self.start_agent("mac")
        result = self.cli("desktop", "push", "trackpad", "mac")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("no recovery attempted", result.stderr)
        self.assertFalse(self.connected("desktop"))
        self.assertFalse(self.connected("mac"))

    def test_status_reads_live_peer_over_loopback_tls_without_ssh(self):
        self.start_agent("mac")
        self.assertFalse((self.root / "mac" / "discovery").exists())
        result = self.cli("desktop", "status")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "trackpad desktop (local): disconnected", "trackpad mac: connected",
        ])
        self.assertFalse((self.root / "desktop" / "ssh-called").exists())
