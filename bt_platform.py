"""Per-user service definitions and opt-in, unauthenticated LAN discovery."""
from __future__ import annotations

from collections.abc import Mapping
from contextlib import contextmanager
import ipaddress
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time


_UNIT = "btswitch.service"
_LABEL = "local.btswitch"
_MARK = b"Managed by BTSwitch"
_SYSTEMD_MARK = b"# " + _MARK + b"\n"
_PLIST_MARK = b"<!-- " + _MARK + b" -->\n"
_TYPE = "_btswitch._tcp.local."
_SUFFIX = "." + _TYPE
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")
_LAN = tuple(ipaddress.IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
_MAX_CANDIDATES = 32
_BROWSE_SECONDS = 1.25
_RESOLVE_SECONDS = 1.5


def _path_arg(path):
    text = str(path)
    if not path.is_absolute() or any(ord(c) < 32 or c in "\x7f\ufffe\uffff" for c in text):
        raise ValueError("service paths must be absolute and have no control characters")
    try:
        text.encode("utf-8")
    except UnicodeError:
        raise ValueError("service paths must be UTF-8 encodable") from None
    return text


def _systemd_arg(arg):
    # ExecStart's ':' disables environment expansion; '%' specifiers still apply.
    return '"' + arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"'


def _definition(argv, linux):
    if linux:
        command = " ".join(map(_systemd_arg, argv))
        return _SYSTEMD_MARK + (
            "[Unit]\nDescription=BTSwitch agent\nStartLimitIntervalSec=60s\nStartLimitBurst=4\n\n"
            f"[Service]\nExecStart=:{command}\nRestart=on-failure\nRestartSec=5s\nTimeoutStopSec=10s\n\n"
            "[Install]\nWantedBy=default.target\n"
        ).encode("utf-8")
    header, body = plistlib.dumps({
        "Label": _LABEL,
        "ProgramArguments": argv,
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ThrottleInterval": 30,
        # GUI sessions need not inherit an interactive Homebrew PATH.
        "EnvironmentVariables": {"PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"},
    }).split(b"\n", 1)
    return header + b"\n" + _PLIST_MARK + body


def _read_definition(path, marker):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError(f"refusing non-regular service definition: {path}")
        data = stream.read(64 * 1024 + 1)
    prefix = data if marker == _SYSTEMD_MARK else data.partition(b"\n")[2]
    if len(data) > 64 * 1024 or not prefix.startswith(marker):
        raise OSError(f"refusing unmanaged service definition: {path}")
    return data


def _create_definition(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    # Publish a complete, private file without replacing an existing definition.
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".btswitch-") as stream:
        stream.write(data)
        stream.flush()
        os.link(stream.name, path)


def _manager(executable, *args, absent_code=None):
    try:
        result = subprocess.run([executable, *args], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=30, check=False)
    except subprocess.TimeoutExpired:
        raise OSError(f"{Path(executable).name} timed out; service state may be incomplete") from None
    if result.returncode == 0:
        return True
    if absent_code is not None and result.returncode == absent_code:
        return False
    raise OSError(f"{Path(executable).name} {' '.join(args[:2])} failed (exit {result.returncode})")


def service(action, path):
    """Install or remove one user agent. A failed manager call can leave a definition for retry."""
    if action not in ("install", "remove"):
        raise ValueError("service action must be install or remove")
    if not isinstance(path, Path):
        raise ValueError("service config must be an absolute pathlib.Path")
    config_arg = _path_arg(path)
    linux = sys.platform == "linux"
    if not linux and sys.platform != "darwin":
        raise ValueError("user services are supported only on Linux and macOS")
    try:
        home = Path.home()
    except RuntimeError as exc:
        raise OSError("cannot determine the user home directory") from exc
    if not home.is_absolute():
        raise ValueError("the user home directory must be absolute")
    if linux:
        xdg = Path(os.environ.get("XDG_CONFIG_HOME", ""))
        target = (xdg if xdg.is_absolute() else home / ".config") / "systemd/user" / _UNIT
    else:
        target = home / "Library/LaunchAgents" / f"{_LABEL}.plist"
    old = _read_definition(target, _SYSTEMD_MARK if linux else _PLIST_MARK)
    if action == "remove" and old is None:
        return

    data = None
    if action == "install":
        script = Path(__file__).resolve().with_name("btswitch")
        if not path.is_file():
            raise OSError(f"config is not a regular file: {path}")
        if not script.is_file():
            raise OSError(f"BTSwitch executable not found: {script}")
        # Use the calling interpreter (including its venv), not a login shell.
        argv = [_path_arg(Path(sys.executable)), _path_arg(script), "--config", config_arg, "agent"]
        data = _definition(argv, linux)
        if old is not None and old != data:
            raise OSError("BTSwitch already has a different service definition; remove it before reinstalling")

    tool = "systemctl" if linux else "launchctl"
    executable = shutil.which(tool)
    if executable is None:
        raise OSError(f"{tool} not found on PATH")

    if linux:
        if action == "install":
            if old is None:
                _create_definition(target, data)
            _manager(executable, "--user", "daemon-reload")
            _manager(executable, "--user", "enable", "--now", _UNIT)
        else:
            _manager(executable, "--user", "disable", "--now", _UNIT)
            target.unlink()
            _manager(executable, "--user", "daemon-reload")
    else:
        domain = f"gui/{os.getuid()}"
        job = f"{domain}/{_LABEL}"
        _manager(executable, "print", domain)
        loaded = _manager(executable, "print", job, absent_code=113)  # launchd: no such service
        if action == "install":
            if old is None:
                if loaded:
                    raise OSError("the BTSwitch LaunchAgent label is already in use")
                _create_definition(target, data)
            if not loaded:
                _manager(executable, "bootstrap", domain, str(target))
        else:
            if loaded:
                _manager(executable, "bootout", job)
            target.unlink()


def _private_ipv4(value):
    if not isinstance(value, str):
        return None
    try:
        addr = ipaddress.IPv4Address(value)
    except ValueError:
        return None
    for net in _LAN:
        if addr in net and addr not in (net.network_address, net.broadcast_address):
            return addr
    return None


def _port(value):
    return type(value) is int and 1 <= value <= 65535


def _discovery_config(cfg):
    if not isinstance(cfg, Mapping):
        raise ValueError("discovery config must be a mapping")
    enabled = cfg.get("discovery", False)
    if enabled is False:
        return None
    if enabled is not True:
        raise ValueError("discovery must be a boolean")
    name, addr, port = cfg.get("local_host"), _private_ipv4(cfg.get("listen")), cfg.get("port")
    if addr is None:
        raise ValueError("discovery requires an explicit RFC 1918 IPv4 listen address")
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise ValueError("invalid local_host for discovery (maximum 63 ASCII characters)")
    if not _port(port):
        raise ValueError("invalid port for discovery")
    return name, addr, port


def _zc_call(operation, func, *args, **kwargs):
    # zeroconf has its own exception hierarchy; keep the public API stable.
    try:
        return func(*args, **kwargs)
    except Exception as exc:
        raise OSError(f"mDNS {operation} failed ({type(exc).__name__})") from exc


@contextmanager
def _mdns(addr):
    try:
        import ifaddr
        import zeroconf
    except ImportError as exc:
        raise OSError("discovery requires zeroconf and ifaddr; install requirements.txt") from exc
    address = str(addr)
    # Zeroconf can silently skip an unavailable interface. Do not start if
    # the configured address is not actually assigned on this machine.
    adapters = _zc_call("interface enumeration", ifaddr.get_adapters)
    if not any(ip.ip == address for adapter in adapters for ip in adapter.ips):
        raise OSError("mDNS listen IPv4 is not assigned to a local interface")
    zc = _zc_call("interface setup", zeroconf.Zeroconf,
                  interfaces=[address], ip_version=zeroconf.IPVersion.V4Only)
    try:
        yield zeroconf, zc
    finally:
        _zc_call("close", zc.close)


@contextmanager
def advertise(cfg):
    """Advertise the agent endpoint while the context is active, only if opted in."""
    settings = _discovery_config(cfg)
    if settings is None:
        yield
        return
    name, addr, port = settings
    with _mdns(addr) as (lib, zc):
        # A distinct SRV target avoids claiming the user's system hostname.
        info = _zc_call("record creation", lib.ServiceInfo, _TYPE, name + _SUFFIX,
                        server=f"btswitch-{addr.packed.hex()}.local.", port=port,
                        addresses=[addr.packed], properties={})
        _zc_call("registration", zc.register_service, info)
        try:
            yield
        finally:
            _zc_call("unregistration", zc.unregister_service, info)


def _instance(name):
    if isinstance(name, str) and name.lower().endswith(_SUFFIX):
        label = name[:-len(_SUFFIX)]
        if _NAME.fullmatch(label):
            return label
    return None


class _Candidates:
    """Browser listener; only its worker mutates names until cancel returns."""

    def __init__(self, local_name):
        self.local_name = local_name.lower()
        self.names = {}

    def add_service(self, zc, type_, name):
        label = _instance(name)
        if type_.lower() != _TYPE or label is None or label.lower() == self.local_name:
            return
        if len(self.names) < _MAX_CANDIDATES:
            self.names.setdefault(name.lower(), name)

    update_service = add_service

    def remove_service(self, zc, type_, name):
        if type_.lower() == _TYPE:
            self.names.pop(name.lower(), None)


def _endpoint(info, fqdn, local_addr, v4):
    kind, name, port = (getattr(info, field, None) for field in ("type", "name", "port"))
    if (not isinstance(kind, str) or kind.lower() != _TYPE or not isinstance(name, str)
            or name.lower() != fqdn.lower() or not _port(port)):
        return None
    # Only accept an unambiguous IPv4 endpoint. Never use the SRV hostname or TXT.
    try:
        addresses = info.parsed_addresses(v4)
    except (OSError, ValueError):
        return None
    if len(addresses) != 1:
        return None
    addr = _private_ipv4(addresses[0])
    if addr is None or addr == local_addr:
        return None
    return {"name": _instance(fqdn), "ip": str(addr), "port": port}


def discover(cfg):
    """Return bounded, untrusted endpoint suggestions; never enroll or connect to a peer."""
    settings = _discovery_config(cfg)
    if settings is None:
        return []
    name, addr, _ = settings
    listener = _Candidates(name)
    found = []
    with _mdns(addr) as (lib, zc):
        browser = _zc_call("browse", lib.ServiceBrowser, zc, _TYPE, listener=listener)
        try:
            time.sleep(_BROWSE_SECONDS)
        finally:
            _zc_call("browser cancellation", browser.cancel)
        deadline = time.monotonic() + _RESOLVE_SECONDS
        for fqdn in sorted(listener.names.values(), key=str.lower):
            timeout = min(200, int((deadline - time.monotonic()) * 1000))
            if timeout <= 0:
                break
            info = _zc_call("resolve", zc.get_service_info, _TYPE, fqdn, timeout=timeout)
            endpoint = _endpoint(info, fqdn, addr, lib.IPVersion.V4Only)
            if endpoint is not None:
                found.append(endpoint)
    return found
