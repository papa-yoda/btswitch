import argparse
import hashlib
import json
from pathlib import Path
import socket
import ssl
import stat
import sys
import tempfile
from types import SimpleNamespace
from threading import Thread
import unittest
from unittest.mock import patch


class SetupTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.path = Path(workspace.name) / "btswitch.json"

    def run_command(self, *argv, path=None):
        import bt_setup

        parser = argparse.ArgumentParser()
        commands = bt_setup.add_commands(parser.add_subparsers(dest="command", required=True))
        args = parser.parse_args(argv)
        self.assertIn(args.command, commands)
        return bt_setup.run(args, path or self.path)

    def setup_host(self, path=None, name="desktop", *options):
        return self.run_command("setup", name, "--device", "trackpad=aa:bb:cc:dd:ee:ff",
                                *options, path=path)

    def test_setup_creates_unique_protected_identity_and_exact_config(self):
        self.assertEqual(self.setup_host(), 0)
        from bt_setup import cert_paths

        cert, key = cert_paths(self.path)
        self.assertEqual(json.loads(self.path.read_text()), {
            "local_host": "desktop", "listen": "127.0.0.1", "port": 47163,
            "discovery": False, "devices": {"trackpad": "AA:BB:CC:DD:EE:FF"}, "peers": {},
        })
        for file in (self.path, cert, key):
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)
        second = self.path.with_name("another.json")
        self.assertEqual(self.setup_host(second), 0)
        cert2, key2 = cert_paths(second)
        self.assertNotEqual(cert.read_bytes(), cert2.read_bytes())
        self.assertNotEqual(key.read_bytes(), key2.read_bytes())

    def test_identity_generation_avoids_addext_for_libressl_compatibility(self):
        from bt_setup import _generate_identity

        cert = self.path.with_name("portable.cert.pem")
        key = self.path.with_name("portable.key.pem")
        calls = []
        configs = []

        def fake_run(command, **kwargs):
            calls.append(command)
            if command[1] == "ecparam":
                key.write_text("key")
            else:
                config = Path(command[command.index("-config") + 1])
                configs.append(config.read_text())
                cert.write_text("cert")
            return SimpleNamespace(returncode=0)

        with patch("bt_setup.subprocess.run", side_effect=fake_run):
            _generate_identity("desktop", cert, key)
        self.assertTrue(calls)
        self.assertTrue(all("-addext" not in command for command in calls))
        self.assertEqual(len(configs), 1)
        self.assertIn("CN = desktop", configs[0])
        self.assertIn("basicConstraints = critical,CA:TRUE", configs[0])
        self.assertIn("keyUsage = critical,digitalSignature,keyCertSign", configs[0])
        self.assertIn("extendedKeyUsage = serverAuth,clientAuth", configs[0])
        self.assertFalse(cert.with_name("openssl.cnf").exists())
        self.assertEqual(stat.S_IMODE(cert.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)

    def test_setup_refuses_existing_config_or_identity_without_altering_it(self):
        from bt_setup import cert_paths

        for file in (self.path, *cert_paths(self.path)):
            with self.subTest(file=file.name):
                file.write_text("preserve existing file")
                with self.assertRaises(FileExistsError):
                    self.setup_host()
                self.assertEqual(file.read_text(), "preserve existing file")
                file.unlink()

    def test_setup_accepts_opt_in_private_listener(self):
        self.setup_host(self.path, "desktop", "--listen", "192.168.1.50", "--port", "47164", "--discovery")
        cfg = json.loads(self.path.read_text())
        self.assertEqual((cfg["listen"], cfg["port"], cfg["discovery"]), ("192.168.1.50", 47164, True))

    def test_setup_rejects_non_private_or_non_literal_bind_and_invalid_device(self):
        for options in (("--listen", "0.0.0.0"), ("--listen", "203.0.113.1"),
                        ("--listen", "localhost"), ("--listen", "::1"),
                        ("--port", "0"), ("--device", "mouse=not-a-mac"),
                        ("--device", "mouse=aa:bb:cc:dd:ee:ff")):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.setup_host(self.path, "desktop", *options)
        self.assertFalse(self.path.exists())

    def test_fingerprint_displays_sha256_of_public_der(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from bt_setup import cert_paths

        self.setup_host()
        cert, _ = cert_paths(self.path)
        out = StringIO()
        with redirect_stdout(out):
            self.assertEqual(self.run_command("fingerprint"), 0)
        digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        self.assertIn(digest, out.getvalue())
        self.assertNotIn("PRIVATE KEY", out.getvalue())

    def cert_digest(self, path):
        from bt_setup import cert_paths

        cert, _ = cert_paths(path)
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()

    def pair_to(self, server_path, client_path, server_name, fingerprint, *, endpoint=("--ip", "127.0.0.1", "--port", "47164")):
        from bt_setup import cert_paths

        server_cert, server_key = cert_paths(server_path)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(server_cert, server_key)
        context.verify_mode = ssl.CERT_OPTIONAL
        client_socket, server_socket = socket.socketpair()
        observed = []

        def server():
            try:
                with context.wrap_socket(server_socket, server_side=True) as connection:
                    version = connection.version()
                    presented = connection.getpeercert(binary_form=True)
                    try:
                        received = connection.recv(1)
                    except OSError as exc:
                        received = exc
                    observed.append((version, presented, received))
            except OSError as exc:
                observed.append(exc)

        with client_socket, server_socket:
            client_socket.settimeout(3)
            server_socket.settimeout(3)
            serving = Thread(target=server)
            serving.start()
            try:
                with (patch("socket.create_connection", return_value=client_socket) as dial,
                      patch("builtins.input", return_value=fingerprint)):
                    return self.run_command("pair", server_name, *endpoint, "--allow", "trackpad", path=client_path)
            finally:
                client_socket.close()
                serving.join(timeout=4)
                self.assertFalse(serving.is_alive())
                # A credential-free probe must present no client certificate or application data.
                if 'dial' in locals() and dial.called:
                    self.assertEqual(len(observed), 1)
                    version, presented, received = observed[0]
                    self.assertEqual(version, "TLSv1.2")
                    self.assertIsNone(presented)
                    if isinstance(received, bytes):
                        self.assertEqual(received, b"")
                    else:
                        self.assertIsInstance(received, OSError)

    def test_pair_pins_reciprocally_over_tls12_without_client_credentials(self):
        from bt_setup import cert_paths

        other = self.path.with_name("mac.json")
        self.setup_host()
        self.setup_host(other, "mac")
        for here, there, name in ((self.path, other, "mac"), (other, self.path, "desktop")):
            with self.subTest(name=name):
                self.assertEqual(self.pair_to(there, here, name, self.cert_digest(there)), 0)
                cert, _ = cert_paths(there)
                self.assertEqual(json.loads(here.read_text())["peers"], {name: {
                    "ip": "127.0.0.1", "port": 47164, "cert": cert.read_text(), "allow": ["trackpad"],
                }})
                self.assertEqual(stat.S_IMODE(here.stat().st_mode), 0o600)

    def test_pair_wrong_fingerprint_leaves_config_unchanged(self):
        other = self.path.with_name("mac.json")
        self.setup_host()
        self.setup_host(other, "mac")
        before = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            self.pair_to(other, self.path, "mac", self.cert_digest(self.path))
        self.assertEqual(self.path.read_bytes(), before)

    def test_pair_rejects_existing_name_and_invalid_access_before_connecting(self):
        other = self.path.with_name("mac.json")
        self.setup_host()
        self.setup_host(other, "mac")
        self.pair_to(other, self.path, "mac", self.cert_digest(other))
        before = self.path.read_bytes()
        for name, ip, device, error in (("mac", "127.0.0.1", "trackpad", "already"),
                                        ("desktop", "127.0.0.1", "trackpad", "local"),
                                        ("new", "8.8.8.8", "trackpad", "IPv4"),
                                        ("new", "127.0.0.1", "absent", "device")):
            with (self.subTest(name=name, ip=ip, device=device),
                  patch("socket.create_connection") as dial,
                  self.assertRaisesRegex(ValueError, error)):
                self.run_command("pair", name, "--ip", ip, "--allow", device)
            dial.assert_not_called()
        self.assertEqual(self.path.read_bytes(), before)

    def test_manual_device_registration_adds_one_mac_without_replacing_devices(self):
        self.setup_host()
        self.assertEqual(self.run_command("register", "mouse", "01:02:03:04:05:ab"), 0)
        devices = json.loads(self.path.read_text())["devices"]
        self.assertEqual(devices, {"trackpad": "AA:BB:CC:DD:EE:FF", "mouse": "01:02:03:04:05:AB"})
        before = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "already registered"):
            self.run_command("register", "mouse", "02:02:02:02:02:02")
        self.assertEqual(self.path.read_bytes(), before)

    def test_discover_lists_only_unverified_private_hints_without_dialing_or_editing(self):
        from contextlib import redirect_stdout
        from io import StringIO

        self.setup_host(self.path, "desktop", "--listen", "192.168.1.50", "--discovery")
        records = [{"name": "mac", "ip": "192.168.1.51", "port": 47164},
                   {"name": "external", "ip": "8.8.8.8", "port": 47164},
                   {"name": "bad\nrecord", "ip": "192.168.1.52", "port": 47164}]
        platform = SimpleNamespace(discover=lambda cfg: records)
        before = self.path.read_bytes()
        out = StringIO()
        with (patch.dict(sys.modules, {"bt_platform": platform}), patch("socket.create_connection") as dial,
              redirect_stdout(out)):
            self.assertEqual(self.run_command("discover"), 0)
        self.assertIn("mac 192.168.1.51:47164 (unverified)", out.getvalue())
        self.assertNotIn("external", out.getvalue())
        self.assertNotIn("record", out.getvalue())
        dial.assert_not_called()
        self.assertEqual(self.path.read_bytes(), before)

    def test_discovered_pair_rejects_ambiguity_then_requires_independent_fingerprint(self):
        other = self.path.with_name("mac.json")
        self.setup_host(self.path, "desktop", "--listen", "192.168.1.50", "--discovery")
        self.setup_host(other, "mac")
        records = [{"name": "mac", "ip": "192.168.1.51", "port": 47164},
                   {"name": "mac", "ip": "192.168.1.52", "port": 47164}]
        with patch.dict(sys.modules, {"bt_platform": SimpleNamespace(discover=lambda cfg: records)}):
            with patch("socket.create_connection") as dial, self.assertRaisesRegex(ValueError, "ambiguous"):
                self.run_command("pair", "mac", "--allow", "trackpad")
            dial.assert_not_called()
            records.pop()
            before = self.path.read_bytes()
            with self.assertRaisesRegex(ValueError, "fingerprint"):
                self.pair_to(other, self.path, "mac", "wrong", endpoint=())
            self.assertEqual(self.path.read_bytes(), before)
            self.assertEqual(self.pair_to(other, self.path, "mac", self.cert_digest(other), endpoint=()), 0)
        self.assertEqual(json.loads(self.path.read_text())["peers"]["mac"]["ip"], "192.168.1.51")

    def test_setup_rejects_discovery_without_explicit_lan_listener(self):
        with self.assertRaisesRegex(ValueError, "discovery"):
            self.run_command("setup", "desktop", "--discovery")
        self.assertFalse(self.path.exists())

    def test_revoke_removes_only_named_local_peer(self):
        other = self.path.with_name("mac.json")
        self.setup_host()
        self.setup_host(other, "mac")
        original = json.loads(self.path.read_text())
        self.pair_to(other, self.path, "mac", self.cert_digest(other))
        self.pair_to(self.path, other, "desktop", self.cert_digest(self.path))
        remote_before = other.read_bytes()
        self.assertEqual(self.run_command("revoke", "mac"), 0)
        self.assertEqual(json.loads(self.path.read_text()), original)
        self.assertEqual(other.read_bytes(), remote_before)
        with self.assertRaisesRegex(ValueError, "unknown peer"):
            self.run_command("revoke", "mac")

    def test_service_delegates_absolute_config_path_without_installing(self):
        from unittest.mock import Mock

        service = Mock()
        with patch.dict(sys.modules, {"bt_platform": SimpleNamespace(service=service)}):
            for action in ("install", "remove"):
                self.assertEqual(self.run_command("service", action, path=Path("example.json")), 0)
                service.assert_called_with(action, Path.cwd() / "example.json")

    def test_registration_preserves_peer_with_empty_access_list_and_pem_whitespace(self):
        other = self.path.with_name("mac.json")
        self.setup_host()
        self.setup_host(other, "mac")
        self.pair_to(other, self.path, "mac", self.cert_digest(other))
        cfg = json.loads(self.path.read_text())
        peer = cfg["peers"]["mac"]
        peer["cert"] = "\n" + peer["cert"] + "\n"
        peer["allow"] = []
        self.path.write_text(json.dumps(cfg))
        self.assertEqual(self.run_command("register", "mouse", "01:02:03:04:05:ab"), 0)
        self.assertEqual(json.loads(self.path.read_text())["peers"], cfg["peers"])

    def test_registration_rejects_excessively_nested_config_without_writing(self):
        before = "[" * 5000 + "]" * 5000
        self.path.write_text(before)
        with self.assertRaises(ValueError):
            self.run_command("register", "mouse", "01:02:03:04:05:ab")
        self.assertEqual(self.path.read_text(), before)

    def test_agent_accepts_reciprocally_pinned_setup_identities(self):
        import bt_agent
        from bt_setup import cert_paths

        other = self.path.with_name("mac.json")
        self.setup_host()
        self.setup_host(other, "mac")
        self.pair_to(other, self.path, "mac", self.cert_digest(other))
        self.pair_to(self.path, other, "desktop", self.cert_digest(self.path))
        client_cfg = bt_agent.load_config(self.path)
        server_cfg = bt_agent.load_config(other)
        client_ctx = bt_agent.context(cert_paths(self.path), client_cfg["peers"].values(), server=False)
        server_ctx = bt_agent.context(cert_paths(other), server_cfg["peers"].values(), server=True)
        client_socket, server_socket = socket.socketpair()
        observed = []

        def serve_once():
            try:
                with server_ctx.wrap_socket(server_socket, server_side=True) as conn:
                    observed.append(conn.getpeercert(binary_form=True))
            except OSError as exc:
                observed.append(exc)

        with client_socket, server_socket:
            client_socket.settimeout(3)
            server_socket.settimeout(3)
            serving = Thread(target=serve_once)
            serving.start()
            try:
                with client_ctx.wrap_socket(client_socket) as conn:
                    self.assertEqual(conn.getpeercert(binary_form=True), bt_agent.pin(client_cfg["peers"]["mac"]))
            finally:
                serving.join(timeout=4)
        self.assertFalse(serving.is_alive())
        self.assertEqual(observed, [bt_agent.pin(server_cfg["peers"]["desktop"])])
