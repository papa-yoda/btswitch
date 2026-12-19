import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any
import unittest


ROOT = Path(__file__).resolve().parents[1]
MAC = "02:11:22:33:44:55"


class BTSwitchTest(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        (self.bin / "python3").symlink_to(sys.executable)
        for program in ("bluetoothctl", "blueutil", "ssh"):
            fake = self.bin / program
            shutil.copyfile(ROOT / "tests" / "fake_tool.py", fake)
            fake.chmod(0o700)
        self.config: dict[str, Any] = {
            "local_host": "desktop",
            "hosts": {"desktop": {"platform": "linux", "ssh": "desktop"},
                      "macbook": {"platform": "macos", "ssh": "macbook"}},
            "devices": {"trackpad": MAC},
        }
        self.state: dict[str, Any] = {
            "local_host": "desktop",
            "desktop": {"powered": True, "paired": True, "connected": False},
            "macbook": {"powered": True, "paired": True, "connected": True},
        }

    def invoke(self, *args, encode_config=json.dumps):
        config = self.root / "btswitch.json"
        config.write_text(encode_config(self.config))
        (self.root / "state.json").write_text(json.dumps(self.state))
        script = self.root / "btswitch"
        shutil.copy2(ROOT / "btswitch", script)
        command = [str(script), "--config", str(config), *args]
        env = {**os.environ, "PATH": str(self.bin), "BTSWITCH_FIXTURE": str(self.root)}
        return subprocess.run(command, env=env, cwd=self.root, capture_output=True,
                              text=True, timeout=30, check=False)

    def trace(self, file="calls.jsonl"):
        path = self.root / file
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def mutations(self):
        return [(host, command) for _, host, _, command in self.trace()
                if command.lstrip("-") in {"connect", "disconnect"}]

    def test_status_reports_live_not_paired_state(self):
        result = self.invoke("status")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("trackpad desktop (local): disconnected", result.stdout)
        self.assertIn("trackpad macbook: connected", result.stdout)
        self.assertEqual(self.mutations(), [])
        self.assertTrue(all(kind == "local" for kind, host, *_ in self.trace() if host == "desktop"))
        args = self.trace("ssh.jsonl")[0]
        self.assertIn("BatchMode=yes", args)
        self.assertIn("StrictHostKeyChecking=yes", args)
        self.assertIn("ConnectTimeout=3", args)
        self.assertEqual(args[-2], "macbook")

    def test_failed_recovery_reports_verified_disconnected_source(self):
        self.state["desktop"]["failed"] = ["connect"]
        self.state["macbook"]["failed"] = ["--connect"]
        result = self.invoke("pull", "trackpad")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("recovery failed; trackpad is disconnected on macbook", result.stderr)
        self.assertEqual(self.mutations(), [("macbook", "--disconnect")]
                         + [("desktop", "connect")] * 4 + [("macbook", "--connect")] * 4)

    def test_unpaired_mac_is_not_mutated(self):
        self.state["desktop"]["connected"] = True
        self.state["macbook"]["connected"] = False
        self.state["macbook"]["paired"] = False
        result = self.invoke("push", "trackpad", "macbook")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("pairing could not be confirmed", result.stderr)
        self.assertEqual(self.mutations(), [])

    def test_pull_wont_assume_offline_peer_is_disconnected(self):
        self.state["macbook"]["offline"] = True
        result = self.invoke("pull", "trackpad")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("no handoff attempted", result.stderr)
        self.assertEqual(self.mutations(), [])

    def test_status_keeps_displaying_known_hosts_when_peer_is_offline(self):
        self.state["macbook"]["offline"] = True
        result = self.invoke("status")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("trackpad desktop (local): disconnected", result.stdout)
        self.assertIn("trackpad macbook: unknown", result.stdout)
        self.assertEqual(self.mutations(), [])

    def test_push_wont_take_device_from_third_host(self):
        self.config["hosts"]["spare"] = {"platform": "linux", "ssh": "spare"}
        self.state["spare"] = {"connected": True, "powered": True, "paired": True}
        self.state["macbook"]["connected"] = False
        result = self.invoke("push", "trackpad", "macbook")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("run pull on macbook", result.stderr)
        self.assertEqual(self.mutations(), [])

    def test_repeated_push_does_not_interrupt_connected_destination(self):
        result = self.invoke("push", "trackpad", "macbook")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("already connected on macbook", result.stdout)
        self.assertEqual(self.mutations(), [])

    def test_pull_can_connect_without_releasing_any_host(self):
        self.state["macbook"]["connected"] = False
        result = self.invoke("pull", "trackpad")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.mutations(), [("desktop", "connect")])

    def test_transient_connect_failure_is_retried(self):
        self.state["macbook"]["connected"] = True
        self.state["desktop"]["connected"] = False
        self.state["desktop"]["fail_once"] = ["connect"]
        result = self.invoke("pull", "trackpad")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("trackpad connected on desktop", result.stdout)
        self.assertEqual(self.mutations(), [("macbook", "--disconnect"),
                                            ("desktop", "connect"), ("desktop", "connect")])

    def test_failed_release_does_not_start_destination_connect(self):
        self.state["macbook"]["noop"] = ["--disconnect"]
        result = self.invoke("pull", "trackpad")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("still connected there", result.stderr)
        self.assertEqual(self.mutations(), [("macbook", "--disconnect")])

    def test_successful_command_is_not_success_without_live_link(self):
        self.state["desktop"]["noop"] = ["connect"]
        result = self.invoke("pull", "trackpad")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("trackpad restored on macbook", result.stderr)
        self.assertEqual(self.mutations(), [("macbook", "--disconnect")]
                         + [("desktop", "connect")] * 4 + [("macbook", "--connect")])

    def test_unregistered_device_and_host_are_rejected_before_probing(self):
        for args, error in [(("pull", MAC), "unknown device"),
                            (("push", "trackpad", "unknown"), "unknown host")]:
            with self.subTest(args=args):
                result = self.invoke(*args)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(error, result.stderr)
                self.assertEqual(self.trace(), [])

    def test_ssh_option_injection_is_rejected_before_probing(self):
        self.config["hosts"]["macbook"]["ssh"] = "-oProxyCommand=unsafe"
        result = self.invoke("status")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("safe SSH alias", result.stderr)
        self.assertEqual(self.trace(), [])

    def test_pull_on_mac_routes_linux_commands_through_ssh(self):
        self.config["local_host"] = self.state["local_host"] = "macbook"
        self.state["desktop"]["connected"] = True
        self.state["macbook"]["connected"] = False
        result = self.invoke("pull", "trackpad")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("trackpad connected on macbook", result.stdout)
        self.assertEqual(self.mutations(), [("desktop", "disconnect"), ("macbook", "--connect")])

    def test_push_on_mac_routes_linux_commands_through_ssh(self):
        self.config["local_host"] = self.state["local_host"] = "macbook"
        result = self.invoke("push", "trackpad", "desktop")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("trackpad connected on desktop", result.stdout)
        self.assertEqual(self.mutations(), [("macbook", "--disconnect"), ("desktop", "connect")])

    def test_unconfirmed_connect_times_out_without_recovery(self):
        self.state["desktop"]["connected"] = True
        self.state["macbook"]["connected"] = False
        self.state["macbook"]["slow"] = ["--connect"]
        result = self.invoke("push", "trackpad", "macbook")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("timed out", result.stderr)
        self.assertIn("no recovery attempted", result.stderr)
        self.assertEqual(self.mutations(), [("desktop", "disconnect"), ("macbook", "--connect")])

    def test_rejects_duplicate_json_registration_before_probing(self):
        def duplicate_config(config):
            return json.dumps(config).replace('"trackpad":', '"trackpad": "02:00:00:00:00:01", "trackpad":')

        result = self.invoke("status", encode_config=duplicate_config)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("duplicate config key", result.stderr)
        self.assertEqual(self.trace(), [])

    def test_rejects_competing_local_handoff_before_probing(self):
        import fcntl
        config = self.root / "btswitch.json"
        config.write_text(json.dumps(self.config))
        with config.open() as active:
            fcntl.flock(active, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = self.invoke("pull", "trackpad")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("another handoff", result.stderr)
        self.assertEqual(self.trace(), [])

    def test_ssh_drop_during_connect_never_tries_recovery(self):
        self.state["desktop"]["connected"] = True
        self.state["macbook"]["connected"] = False
        self.state["macbook"]["offline_on"] = ["--connect"]
        result = self.invoke("push", "trackpad", "macbook")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("no recovery attempted; run status", result.stderr)
        self.assertEqual(self.mutations(), [("desktop", "disconnect"), ("macbook", "--connect")])

    def test_ssh_drop_during_verification_never_tries_recovery(self):
        self.state["desktop"]["connected"] = True
        self.state["macbook"]["connected"] = False
        self.state["macbook"]["offline_after"] = {"--connect": ["--is-connected"]}
        result = self.invoke("push", "trackpad", "macbook")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("destination result unconfirmed", result.stderr)
        self.assertEqual(self.mutations(), [("desktop", "disconnect"), ("macbook", "--connect")])

    def test_known_target_failure_recovers_original_source(self):
        self.state["desktop"]["failed"] = ["connect"]
        result = self.invoke("pull", "trackpad")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("trackpad restored on macbook", result.stderr)
        self.assertEqual(self.mutations(), [("macbook", "--disconnect")]
                         + [("desktop", "connect")] * 4 + [("macbook", "--connect")])
        calls = self.trace()
        connects = [index for index, call in enumerate(calls)
                    if call == ["local", "desktop", "bluetoothctl", "connect"]]
        recovery = calls.index(["ssh", "macbook", "blueutil", "--connect"])
        self.assertEqual(len(connects), 4)
        self.assertLess(connects[-1], recovery)
        self.assertIn(["ssh", "macbook", "blueutil", "--is-connected"], calls[recovery + 1:])

    def test_offline_push_target_leaves_source_connected(self):
        self.state["desktop"]["connected"] = True
        self.state["macbook"]["offline"] = True
        result = self.invoke("push", "trackpad", "macbook")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("macbook", result.stderr)
        self.assertIn("no handoff attempted", result.stderr)
        self.assertEqual(self.mutations(), [])

    def test_push_releases_linux_only_after_mac_readiness(self):
        self.state["desktop"]["connected"] = True
        self.state["macbook"]["connected"] = False
        result = self.invoke("push", "trackpad", "macbook")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("trackpad connected on macbook", result.stdout)
        self.assertEqual(self.mutations(), [("desktop", "disconnect"), ("macbook", "--connect")])
        calls = self.trace()
        release = calls.index(["local", "desktop", "bluetoothctl", "disconnect"])
        for action in ("--power", "--format"):
            self.assertIn(["ssh", "macbook", "blueutil", action], calls[:release])
        connect = calls.index(["ssh", "macbook", "blueutil", "--connect"])
        self.assertIn(["local", "desktop", "bluetoothctl", "info"], calls[release + 1:connect])
        self.assertIn(["ssh", "macbook", "blueutil", "--is-connected"], calls[connect + 1:])

    def test_pull_releases_mac_only_after_linux_readiness(self):
        result = self.invoke("pull", "trackpad")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("trackpad connected on desktop", result.stdout)
        self.assertEqual(self.mutations(), [("macbook", "--disconnect"), ("desktop", "connect")])
        calls = self.trace()
        release = calls.index(["ssh", "macbook", "blueutil", "--disconnect"])
        self.assertIn(["local", "desktop", "bluetoothctl", "show"], calls[:release])
        self.assertIn(["local", "desktop", "bluetoothctl", "info"], calls[:release])
        connect = calls.index(["local", "desktop", "bluetoothctl", "connect"])
        self.assertIn(["ssh", "macbook", "blueutil", "--is-connected"], calls[release + 1:connect])
        self.assertIn(["local", "desktop", "bluetoothctl", "info"], calls[connect + 1:])

    @unittest.skipUnless(shutil.which("openssl"), "setup identity requires openssl")
    def test_default_config_and_identity_live_in_private_user_config_directory(self):
        xdg = self.root / "xdg"
        env = {**os.environ, "XDG_CONFIG_HOME": str(xdg), "PYTHONDONTWRITEBYTECODE": "1"}
        result = subprocess.run(
            [str(ROOT / "btswitch"), "setup", "desktop", "--listen", "127.0.0.1",
             "--device", f"trackpad={MAC}"],
            env=env, capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        config = xdg / "btswitch" / "config.json"
        self.assertTrue(config.is_file())
        self.assertEqual(config.parent.stat().st_mode & 0o777, 0o700)
        for path in (config, config.with_name("config.json.cert.pem"), config.with_name("config.json.key.pem")):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
