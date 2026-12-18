import ipaddress
import json
import os
from pathlib import Path
import plistlib
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from bt_platform import advertise, discover, service


ROOT = Path(__file__).resolve().parents[1]
SERVICE = "_btswitch._tcp.local."
UNIT = "btswitch.service"
LABEL = "local.btswitch"
CFG = {"local_host": "desktop", "listen": "192.168.1.10", "port": 47163,
       "discovery": True, "devices": {"trackpad": "AA:BB:CC:DD:EE:FF"},
       "peers": {"secret": {"token": "not-mdns-metadata"}}}


FAKE_TOOL = r"""
import json, os, sys
from pathlib import Path

program = Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ['TEST_LOG'], 'a') as f:
    f.write(json.dumps([program, *args]) + '\n')
if os.environ.get('TEST_FAIL') in args:
    sys.exit(1)
if program == 'launchctl':
    state = Path(os.environ['TEST_LOG']).with_suffix('.loaded')
    if args[0] == 'bootstrap':
        state.touch()
    elif args[0] == 'bootout':
        state.unlink()
    elif args[0] == 'print' and args[1].count('/') == 2 and not state.exists():
        sys.exit(113)
"""


class ServiceTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.home = Path(scratch.name)
        tools = self.home / "bin"
        tools.mkdir()
        for name in ["systemctl", "launchctl"]:
            tool = tools / name
            tool.write_text(f"#!{sys.executable}\n" + FAKE_TOOL, encoding="utf-8")
            tool.chmod(0o700)
        self.log = self.home / "calls.jsonl"
        env = patch.dict(os.environ, {"HOME": str(self.home), "PATH": str(tools),
                                     "TEST_LOG": str(self.log)}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        platform = patch("sys.platform", "linux")
        platform.start()
        self.addCleanup(platform.stop)
        self.config = self.home / 'bt switch "%n" $HOME \\.json'
        self.config.write_text('{"sensitive": "do not include config contents"}', encoding="utf-8")
        self.unit = self.home / ".config/systemd/user" / UNIT
        self.plist = self.home / "Library/LaunchAgents" / (LABEL + ".plist")

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_linux_service_arguments_lifecycle_and_no_sudo(self):
        service("install", self.config)
        unit = self.unit.read_text()
        config_arg = str(self.config).replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
        self.assertIn(f'ExecStart=:"{sys.executable}" "{ROOT / "btswitch"}" "--config" "{config_arg}" "agent"\n', unit)
        self.assertIn("WantedBy=default.target", unit)
        self.assertNotIn("sensitive", unit)
        self.assertEqual(self.unit.stat().st_mode & 0o777, 0o600)
        service("install", self.config)
        service("remove", self.config)
        service("remove", self.config)
        self.assertFalse(self.unit.exists())
        self.assertTrue(self.config.exists())
        self.assertEqual(self.calls(), [["systemctl", "--user", *args] for args in [
            ["daemon-reload"], ["enable", "--now", UNIT],
            ["daemon-reload"], ["enable", "--now", UNIT],
            ["disable", "--now", UNIT], ["daemon-reload"],
        ]])

    def test_linux_xdg_config_home(self):
        xdg = self.home / "xdg config"
        with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg)}):
            service("install", self.config)
        self.assertTrue((xdg / "systemd/user" / UNIT).is_file())
        self.assertFalse(self.unit.exists())

    def test_macos_launchagent_keeps_literal_argv(self):
        uid = os.getuid()
        domain = f"gui/{uid}"
        job = f"{domain}/{LABEL}"
        with patch("sys.platform", "darwin"):
            service("install", self.config)
            data = plistlib.loads(self.plist.read_bytes())
            self.assertEqual(data["Label"], LABEL)
            self.assertEqual(data["ProgramArguments"], [sys.executable, str(ROOT / "btswitch"),
                                                        "--config", str(self.config), "agent"])
            self.assertTrue(data["RunAtLoad"])
            self.assertNotIn("sensitive", self.plist.read_text())
            self.assertIn("/opt/homebrew/bin", data["EnvironmentVariables"]["PATH"].split(":"))
            service("install", self.config)
            service("remove", self.config)
            service("remove", self.config)
        self.assertFalse(self.plist.exists())
        self.assertEqual(self.calls(), [["launchctl", *args] for args in [
            ["print", domain], ["print", job], ["bootstrap", domain, str(self.plist)],
            ["print", domain], ["print", job],
            ["print", domain], ["print", job], ["bootout", job],
        ]])

    def test_mac_manager_unavailable_does_not_write_plist(self):
        with patch("sys.platform", "darwin"), patch.dict(os.environ, {"TEST_FAIL": "print"}):
            with self.assertRaises(OSError):
                service("install", self.config)
        self.assertFalse(self.plist.exists())

    def test_invalid_actions_paths_and_platform_do_not_call_tools(self):
        for action, path in [("start", self.config), ("install", Path("relative")),
                             ("install", self.home / "invalid\npath")]:
            with self.subTest(action=action, path=path), self.assertRaises(ValueError):
                service(action, path)
        with patch("sys.platform", "freebsd"), self.assertRaises(ValueError):
            service("install", self.config)
        with self.assertRaises(OSError):
            service("install", self.home / "missing.json")
        with patch.dict(os.environ, {"PATH": ""}), self.assertRaises(OSError):
            service("install", self.config)
        self.assertFalse(self.unit.exists())
        self.assertEqual(self.calls(), [])

    def test_foreign_definition_and_symlink_never_replaced_or_removed(self):
        self.unit.parent.mkdir(parents=True)
        self.unit.write_text("not managed")
        for action in ["install", "remove"]:
            with self.assertRaises(OSError):
                service(action, self.config)
        self.assertEqual(self.unit.read_text(), "not managed")
        self.unit.unlink()
        self.unit.symlink_to(self.config)
        for action in ["install", "remove"]:
            with self.assertRaises(OSError):
                service(action, self.config)
        self.assertTrue(self.unit.is_symlink())
        self.assertEqual(self.calls(), [])

    def test_different_config_requires_explicit_remove(self):
        service("install", self.config)
        before = self.unit.read_bytes()
        second = self.home / "other.json"
        second.touch()
        with self.assertRaises(OSError):
            service("install", second)
        self.assertEqual(self.unit.read_bytes(), before)
        self.assertEqual(len(self.calls()), 2)

    def test_manager_failure_preserves_definition_for_retry_or_remove(self):
        with patch.dict(os.environ, {"TEST_FAIL": "enable"}), self.assertRaises(OSError):
            service("install", self.config)
        with patch.dict(os.environ, {"TEST_FAIL": "disable"}), self.assertRaises(OSError):
            service("remove", self.config)
        self.assertTrue(self.unit.exists())
        service("remove", self.config)
        self.assertFalse(self.unit.exists())


def instance(name):
    return f"{name}.{SERVICE}"


def record(name, ip="192.168.1.20", port=47163, **extra):
    return SimpleNamespace(**({"type": SERVICE, "name": instance(name), "port": port,
                              "parsed_addresses": lambda *_: [ip], "properties": {b"token": b"untrusted"}}
                             | extra))


class FakeZeroconf:
    IPVersion = SimpleNamespace(V4Only=object())
    ServiceInfo = staticmethod(lambda type_, name, **kw: SimpleNamespace(type=type_, name=name, **kw))

    def __init__(self):
        self.calls = []
        self.records = {}
        self.events = []
        self.fail = None

    def Zeroconf(self, **kw):
        self.calls.append(("open", kw))
        return self

    def register_service(self, info):
        self.calls.append(("register", info))
        if self.fail:
            raise self.fail

    def unregister_service(self, info):
        self.calls.append(("unregister", info))

    def close(self):
        self.calls.append(("close",))

    def ServiceBrowser(self, zc, type_, listener):
        assert zc is self and type_ == SERVICE
        self.calls.append(("browse",))
        for action, event_type, name in self.events:
            getattr(listener, action + "_service")(self, event_type, name)
        return self

    def cancel(self):
        self.calls.append(("cancel",))

    def get_service_info(self, type_, name, timeout):
        self.calls.append(("resolve", type_, name, timeout))
        if self.fail:
            raise self.fail
        return self.records.get(name)


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.zc = FakeZeroconf()
        adapter = SimpleNamespace(ips=[SimpleNamespace(ip=CFG["listen"])])
        ifaddr = SimpleNamespace(get_adapters=lambda: [adapter])
        self.modules = patch.dict(sys.modules, {"zeroconf": self.zc, "ifaddr": ifaddr})
        self.modules.start()
        self.addCleanup(self.modules.stop)
        sleep = patch("bt_platform.time.sleep")
        sleep.start()
        self.addCleanup(sleep.stop)

    def test_disabled_discovery_is_lazy_even_without_dependency(self):
        with patch.dict(sys.modules, {"zeroconf": None}):
            for cfg in [{}, {"listen": "0.0.0.0", "discovery": False}]:
                with advertise(cfg):
                    self.assertEqual(discover(cfg), [])
            with self.assertRaisesRegex(OSError, "zeroconf"):
                discover(CFG)

    def test_validation_fails_before_importing_or_opening_network(self):
        for key, values in {
            "listen": ["0.0.0.0", "127.0.0.1", "8.8.8.8", "::1", "192.0.2.11", "169.254.1.1", 123],
            "discovery": [1, "true"], "local_host": ["host\n", "-host", "é", "a" * 64],
            "port": [False, 0, 65536, "47163"],
        }.items():
            for value in values:
                with self.subTest(key=key, value=value):
                    bad = CFG | {key: value}
                    with self.assertRaises(ValueError):
                        discover(bad)
                    with self.assertRaises(ValueError), advertise(bad):
                        pass
        self.assertEqual(self.zc.calls, [])

    def test_unassigned_private_address_fails_before_opening_mdns(self):
        config = CFG | {"listen": "192.168.1.11"}
        with self.assertRaisesRegex(OSError, "interface"):
            discover(config)
        with self.assertRaisesRegex(OSError, "interface"), advertise(config):
            pass
        self.assertEqual(self.zc.calls, [])

    def test_advertisement_only_contains_name_port_and_explicit_private_ipv4(self):
        with advertise(CFG):
            self.assertEqual(self.zc.calls[0], ("open", {"interfaces": [CFG["listen"]],
                                                         "ip_version": self.zc.IPVersion.V4Only}))
            info = self.zc.calls[1][1]
            self.assertEqual((info.name, info.type, info.port), (instance("desktop"), SERVICE, 47163))
            self.assertEqual(info.addresses, [ipaddress.IPv4Address(CFG["listen"]).packed])
            self.assertEqual(info.properties, {})
            self.assertNotIn("secret", str(info))
        self.assertEqual(self.zc.calls[2:], [("unregister", info), ("close",)])

    def test_advertise_cleanup_on_body_and_registration_failures(self):
        with self.assertRaisesRegex(RuntimeError, "body"):
            with advertise(CFG):
                raise RuntimeError("body")
        self.assertEqual([event[0] for event in self.zc.calls], ["open", "register", "unregister", "close"])
        self.zc.calls.clear()
        self.zc.fail = RuntimeError("collision")
        with self.assertRaises(OSError), advertise(CFG):
            self.fail("should not enter the context")
        self.assertEqual([event[0] for event in self.zc.calls], ["open", "register", "close"])

    def announce(self, name, info, action="add"):
        self.zc.events.append((action, SERVICE, instance(name)))
        self.zc.records[instance(name)] = info

    def test_discovery_filters_untrusted_and_self_results(self):
        self.announce("macbook", record("macbook"))
        self.announce("macbook", record("macbook"), "update")
        self.announce("mac.book", record("mac.book", "10.0.0.2"))
        self.announce("desktop", record("desktop"))
        self.announce("other", record("other", CFG["listen"]))
        self.announce("public", record("public", "8.8.8.8"))
        self.announce("loopback", record("loopback", "127.0.0.1"))
        self.announce("v6", record("v6", "::ffff:192.168.1.20"))
        self.announce("bogus", record("bogus", "192.168.1.20\n"))
        self.announce("cast", record("cast", "224.0.0.1"))
        self.announce("wildcard", record("wildcard", "0.0.0.0"))
        self.announce("port", record("port", port=True))
        self.announce("mismatch", record("another"))
        self.announce("missing-name", SimpleNamespace(type=SERVICE, name=None, port=47163))
        self.announce("broadcast", record("broadcast", "192.168.255.255"))
        self.announce("network", record("network", "10.0.0.0"))
        self.announce("ambiguous", record("ambiguous", parsed_addresses=lambda *_: [
            "192.168.1.20", "192.168.1.21"]))
        self.announce("wrong-type", record("wrong-type", type="_http._tcp.local."))
        self.announce("bad name", record("bad name"))
        self.announce("gone", record("gone"))
        self.announce("gone", None, "remove")
        self.announce("incomplete", None)
        self.zc.events.append(("add", "_http._tcp.local.", instance("wrong-event-type")))
        self.assertEqual(discover(CFG), [{"name": "mac.book", "ip": "10.0.0.2", "port": 47163},
                                         {"name": "macbook", "ip": "192.168.1.20", "port": 47163}])
        self.assertEqual(self.zc.calls[0], ("open", {"interfaces": [CFG["listen"]],
                                                     "ip_version": self.zc.IPVersion.V4Only}))
        resolve_names = [e[2] for e in self.zc.calls if e[0] == "resolve"]
        self.assertEqual(resolve_names.count(instance("macbook")), 1)
        for name in ["bad name", "gone", "desktop", "wrong-event-type"]:
            self.assertNotIn(instance(name), resolve_names)
        self.assertEqual(self.zc.calls[-1], ("close",))
        self.assertIn(("cancel",), self.zc.calls)

    def test_flood_is_bounded_and_resolver_failure_closes_browser_and_socket(self):
        for i in range(100):
            name = f"host-{i}"
            self.announce(name, record(name))
        discovered = discover(CFG)
        self.assertGreater(len(discovered), 0)
        self.assertLessEqual(len(discovered), 32)
        self.assertLessEqual(sum(e[0] == "resolve" for e in self.zc.calls), 32)
        self.zc.calls.clear()
        self.zc.fail = RuntimeError("resolver stopped")
        with self.assertRaises(OSError):
            discover(CFG)
        self.assertIn(("cancel",), self.zc.calls)
        self.assertEqual(self.zc.calls[-1], ("close",))


if __name__ == "__main__":
    unittest.main()
