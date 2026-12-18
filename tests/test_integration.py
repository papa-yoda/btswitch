"""End-to-end CLI flow: real setup, pairing, agents and local fake radios."""
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
MAC = "02:11:22:33:44:55"


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@unittest.skipUnless(shutil.which("openssl"), "integration identity requires openssl")
@unittest.skipUnless(sys.platform.startswith("linux"), "fixture radios emulate BlueZ")
class AgentCliIntegrationTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        for name in ("btswitch", "bt_agent.py", "bt_setup.py", "bt_platform.py"):
            shutil.copy2(ROOT / name, self.root / name)
        self.script = self.root / "btswitch"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        (self.bin / "python3").symlink_to(sys.executable)
        shutil.copy2(ROOT / "tests" / "fake_tool.py", self.bin / "bluetoothctl")
        (self.bin / "bluetoothctl").chmod(0o700)
        self.config = {name: self.root / f"{name}.json" for name in ("desktop", "spare")}
        self.ports = {"desktop": free_port(), "spare": free_port()}
        for name in self.config:
            (self.root / name).mkdir()
            self.state(name).write_text(json.dumps({
                "local_host": name,
                "desktop": {"powered": True, "paired": True, "connected": True},
                "spare": {"powered": True, "paired": True, "connected": False},
            }))
        self.agents = []
        self.logs = {}
        self.addCleanup(self.stop_agents)

    def state(self, name):
        return self.root / name / "state.json"

    def env(self, name):
        return {**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}",
                "PYTHONDONTWRITEBYTECODE": "1", "BTSWITCH_FIXTURE": str(self.root / name)}

    def cli(self, name, *args, input_text=None):
        result = subprocess.run(
            [str(self.script), "--config", str(self.config[name]), *args],
            env=self.env(name), input=input_text, text=True,
            capture_output=True, timeout=35, check=False,
        )
        return result

    def start_agent(self, name):
        log_path = self.root / f"{name}.log"
        with log_path.open("w") as log:
            agent = subprocess.Popen(
                [str(self.script), "--config", str(self.config[name]), "agent"],
                env=self.env(name), stdout=subprocess.DEVNULL, stderr=log,
            )
        self.logs[name] = log_path
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if "agent listening on 127.0.0.1:" in log_path.read_text():
                break
            if agent.poll() is not None:
                self.fail(f"agent exited early: {log_path.read_text()}")
            time.sleep(0.05)
        else:
            agent.terminate()
            self.fail(f"agent did not start: {log_path.read_text()}")
        self.agents.append(agent)

    def stop_agents(self):
        for agent in self.agents:
            if agent.poll() is None:
                agent.send_signal(signal.SIGTERM)
            try:
                agent.communicate(timeout=6)
            except subprocess.TimeoutExpired:
                agent.kill()
                agent.communicate(timeout=6)

    def fingerprint(self, name):
        result = self.cli(name, "fingerprint")
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip().split()[-1]

    def test_pair_push_pull_and_revoke_with_real_agents(self):
        # Use the actual CLI and identities; nothing below contacts a physical radio.
        for name in self.config:
            result = self.cli(name, "setup", name, "--listen", "127.0.0.1", "--port", str(self.ports[name]),
                              "--device", f"trackpad={MAC}")
            self.assertEqual(result.returncode, 0, result.stderr)
        for name in self.config:
            self.start_agent(name)
        outbound = {"desktop": "spare", "spare": "desktop"}
        for name, peer in outbound.items():
            result = self.cli(name, "pair", peer, "--ip", "127.0.0.1", "--port", str(self.ports[peer]),
                              "--allow", "trackpad", input_text=self.fingerprint(peer) + "\n")
            self.assertEqual(result.returncode, 0, result.stderr)

        status = self.cli("desktop", "status")
        self.assertEqual(status.returncode, 0, status.stdout + status.stderr + "\n" +
                         "\n".join(path.read_text() for path in self.logs.values()))
        self.assertIn("connected", status.stdout.lower())

        result = self.cli("desktop", "push", "trackpad", "spare")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertFalse(json.loads(self.state("desktop").read_text())["desktop"]["connected"])
        self.assertTrue(json.loads(self.state("spare").read_text())["spare"]["connected"])

        result = self.cli("desktop", "pull", "trackpad")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertTrue(json.loads(self.state("desktop").read_text())["desktop"]["connected"])
        self.assertFalse(json.loads(self.state("spare").read_text())["spare"]["connected"])

        result = self.cli("desktop", "revoke", "spare")
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.cli("spare", "push", "trackpad", "desktop")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertTrue(json.loads(self.state("desktop").read_text())["desktop"]["connected"])
        self.assertFalse(json.loads(self.state("spare").read_text())["spare"]["connected"])


if __name__ == "__main__":
    unittest.main()
