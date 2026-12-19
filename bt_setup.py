"""Local BTSwitch identity and peer enrollment; discovery is not authentication."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import tempfile


DEFAULT_PORT = 47163
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*")
MAC = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")
LAN_RANGES = tuple(ipaddress.IPv4Network(block) for block in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
))


def add_commands(subparsers: argparse._SubParsersAction) -> tuple[str, ...]:
    setup = subparsers.add_parser("setup", help="create a config and unique local TLS identity")
    setup.add_argument("name", metavar="HOST")
    setup.add_argument("--listen", default="127.0.0.1", help="loopback or RFC 1918 IPv4 (default: 127.0.0.1)")
    setup.add_argument("--port", type=int, default=DEFAULT_PORT)
    setup.add_argument("--discovery", action="store_true", help="enable LAN discovery")
    setup.add_argument("--device", action="append", default=[], metavar="NAME=MAC", help="repeat for each device")
    subparsers.add_parser("fingerprint", help="show this host's public certificate SHA-256 fingerprint")
    pair = subparsers.add_parser("pair", help="pin a peer after independent SHA-256 confirmation")
    pair.add_argument("name", metavar="PEER")
    pair.add_argument("--ip", metavar="IP", help="peer IPv4 literal; omit for discovery")
    pair.add_argument("--port", type=int, help=f"manual endpoint port (default: {DEFAULT_PORT})")
    pair.add_argument("--allow", action="append", required=True, metavar="DEVICE",
                      help="allow a registered device for this peer (repeat for each device)")
    register = subparsers.add_parser("register", help="add a pre-paired Bluetooth device by MAC")
    register.add_argument("name", metavar="DEVICE")
    register.add_argument("address", metavar="MAC")
    subparsers.add_parser("discover", help="list unverified peer endpoints (opt-in mDNS)")
    subparsers.add_parser("revoke", help="remove a locally pinned peer").add_argument("name", metavar="PEER")
    service = subparsers.add_parser("service", help="manage this user's BTSwitch agent service")
    service.add_argument("action", choices=("install", "remove"))
    return "setup", "fingerprint", "register", "discover", "pair", "revoke", "service"


def cert_paths(path: Path) -> tuple[Path, Path]:
    """Separate, config-specific identity files beside the JSON."""
    return path.with_name(path.name + ".cert.pem"), path.with_name(path.name + ".key.pem")


def _valid_name(value):
    return isinstance(value, str) and NAME.fullmatch(value) is not None


def _ip(value):
    try:
        address = ipaddress.IPv4Address(value) if isinstance(value, str) else None
    except ValueError:
        address = None
    if address is None or not (address.is_loopback or any(address in block for block in LAN_RANGES)):
        raise ValueError("address must be a loopback or RFC 1918 IPv4 literal")
    return value


def _port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("port must be between 1 and 65535")
    return value


def _add_device(devices, name, address):
    if not _valid_name(name) or not isinstance(address, str) or not MAC.fullmatch(address):
        raise ValueError("device requires a valid name and colon-separated Bluetooth MAC")
    address = address.upper()
    if name in devices or address in devices.values():
        raise ValueError("device name or Bluetooth MAC already registered")
    devices[name] = address


@contextmanager
def _config_lock(path):
    # Lock a stable inode: locking the config itself would not survive os.replace.
    lock = path.with_name(path.name + ".lock")
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(lock, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("config lock must be a regular file")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def _write_config(path, cfg, *, create=False):
    fd, filename = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    staged = Path(filename)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(cfg, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        if create:
            os.link(staged, path)  # Commit without replacing any existing path.
        else:
            os.replace(staged, path)
    finally:
        staged.unlink(missing_ok=True)


def _generate_identity(name, cert, key):
    config = cert.with_name("openssl.cnf")
    config.write_text(
        "[req]\n"
        "prompt = no\n"
        "distinguished_name = dn\n"
        "x509_extensions = extensions\n"
        "\n[dn]\n"
        f"CN = {name}\n"
        "\n[extensions]\n"
        "basicConstraints = critical,CA:TRUE\n"
        "keyUsage = critical,digitalSignature,keyCertSign\n"
        "extendedKeyUsage = serverAuth,clientAuth\n",
        encoding="utf-8",
    )
    commands = (
        ["openssl", "ecparam", "-genkey", "-name", "prime256v1", "-out", str(key)],
        ["openssl", "req", "-new", "-x509", "-key", str(key), "-sha256", "-days", "3650",
         "-config", str(config), "-out", str(cert)],
    )
    try:
        for command in commands:
            try:
                result = subprocess.run(
                    command, stdin=subprocess.DEVNULL, capture_output=True, timeout=20, check=False,
                )
            except FileNotFoundError:
                raise OSError("OpenSSL not found on PATH; install OpenSSL or LibreSSL") from None
            except subprocess.TimeoutExpired:
                raise OSError("OpenSSL timed out generating a TLS identity") from None
            if result.returncode:
                raise OSError("OpenSSL could not generate a TLS identity (requires P-256 support)")
    except BaseException:
        for file in (cert, key):
            file.unlink(missing_ok=True)
        raise
    finally:
        config.unlink(missing_ok=True)
    for file in (cert, key):
        file.chmod(0o600)
        with file.open("rb") as stream:
            os.fsync(stream.fileno())


def _setup(args, path):
    if not _valid_name(args.name) or len(args.name) > 64:
        raise ValueError("invalid local host name (maximum 64 ASCII characters)")
    listen = _ip(args.listen)
    if args.discovery and (ipaddress.IPv4Address(listen).is_loopback or len(args.name) > 63):
        raise ValueError("discovery requires an explicit RFC 1918 listen address and a host name of at most 63 characters")
    devices = {}
    for entry in args.device:
        name, _, address = entry.partition("=")
        _add_device(devices, name, address)
    cfg = {"local_host": args.name, "listen": listen, "port": _port(args.port),
           "discovery": args.discovery, "devices": devices, "peers": {}}
    cert_path, key_path = cert_paths(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with _config_lock(path):
        for file in (path, cert_path, key_path):
            if os.path.lexists(file):
                raise FileExistsError(f"refusing to replace existing file: {file}")
        with tempfile.TemporaryDirectory(prefix=f".{path.name}.identity.", dir=path.parent) as staging:
            cert, key = Path(staging) / "cert.pem", Path(staging) / "key.pem"
            _generate_identity(args.name, cert, key)
            installed = []
            try:
                for source, dest in ((key, key_path), (cert, cert_path)):
                    os.link(source, dest)
                    installed.append(dest)
                _write_config(path, cfg, create=True)
            except BaseException:
                for file in installed:
                    file.unlink()
                raise
    print(f"Created {path}; use fingerprint to show this host's public certificate SHA-256.")


def _fingerprint(der):
    return hashlib.sha256(der).hexdigest()


def _unique_fields(items):
    record = {}
    for key, value in items:
        if key in record:
            raise ValueError("duplicate config key")
        record[key] = value
    return record


def _read_config(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, encoding="utf-8") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("config must be a regular file")
        try:
            cfg = json.load(stream, object_pairs_hook=_unique_fields)
        except (ValueError, RecursionError):
            raise ValueError("config is not valid UTF-8 JSON") from None
    if not isinstance(cfg, dict) or set(cfg) != {"local_host", "listen", "port", "discovery", "devices", "peers"}:
        raise ValueError("expected a BTSwitch agent config; setup does not migrate older configs")
    if not _valid_name(cfg["local_host"]) or type(cfg["discovery"]) is not bool:
        raise ValueError("invalid local host or discovery in config")
    _ip(cfg["listen"])
    _port(cfg["port"])
    devices, peers = cfg["devices"], cfg["peers"]
    if not isinstance(devices, dict) or not isinstance(peers, dict):
        raise ValueError("config devices and peers must be objects")
    checked = {}
    for name, address in devices.items():
        _add_device(checked, name, address)
    for name, peer in peers.items():
        if (not _valid_name(name) or name == cfg["local_host"] or not isinstance(peer, dict)
                or set(peer) != {"ip", "port", "cert", "allow"} or not isinstance(peer["cert"], str)
                or not isinstance(peer["allow"], list)):
            raise ValueError("invalid configured peer")
        _ip(peer["ip"])
        _port(peer["port"])
        _cert_der(peer["cert"])
        # Existing peers can have access removed; creating a new grant still requires devices.
        _check_allowed(devices, peer["allow"], required=False)
    return cfg


def _cert_der(pem):
    try:
        return ssl.PEM_cert_to_DER_cert(pem.strip())
    except ValueError:
        raise ValueError("expected a public PEM certificate") from None


def _local_der(path):
    cert, _ = cert_paths(path)
    return _cert_der(cert.read_text(encoding="ascii"))


def _probe_certificate(ip, port):
    # The server uses optional client authentication and rejects this credential-free
    # connection before reading application data. TLS 1.2+ keeps the probe compatible
    # with older macOS LibreSSL builds that do not implement TLS 1.3.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # Trust is established separately by the operator.
    with socket.create_connection((ip, port), timeout=3) as stream:
        with context.wrap_socket(stream) as conn:
            der = conn.getpeercert(binary_form=True)
    if not der:
        raise ValueError("peer did not present a TLS certificate")
    return der


def _check_allowed(devices, allow, required=True):
    if (required and not allow) or any(not _valid_name(name) or name not in devices for name in allow):
        raise ValueError("allow must explicitly name registered devices")
    if len(set(allow)) != len(allow):
        raise ValueError("duplicate allowed device")


def _check_pair(cfg, args):
    if not _valid_name(args.name) or args.name == cfg["local_host"]:
        raise ValueError("peer name must be valid and different from the local host")
    if args.name in cfg["peers"]:
        raise ValueError(f"peer {args.name} already registered; revoke it before pairing again")
    _check_allowed(cfg["devices"], args.allow)
    return cfg["local_host"], [cfg["devices"][name] for name in args.allow]


def _discovered(cfg):
    from bt_platform import discover

    endpoints = set()
    for record in discover(cfg):
        if not isinstance(record, dict):
            continue
        name = record.get("name")
        if not _valid_name(name) or len(name) > 63 or name.lower() == cfg["local_host"].lower():
            continue
        try:
            ip, port = _ip(record.get("ip")), _port(record.get("port"))
        except ValueError:
            continue
        if ipaddress.IPv4Address(ip).is_loopback or ip == cfg["listen"]:
            continue
        endpoints.add((name, ip, port))
    return sorted(endpoints)


def _discover(path):
    cfg = _read_config(path)
    if not cfg["discovery"]:
        print("Discovery is disabled for this config; use pair with --ip to specify a peer manually.")
        return
    endpoints = _discovered(cfg)
    if not endpoints:
        print("No peers discovered; use pair with --ip to specify a peer manually.")
    for name, ip, port in endpoints:
        print(f"{name} {ip}:{port} (unverified)")


def _pair_endpoint(args, cfg):
    if args.ip is not None:
        return _ip(args.ip), _port(DEFAULT_PORT if args.port is None else args.port)
    if args.port is not None or not cfg["discovery"]:
        raise ValueError("specify --ip for manual pairing (--port requires --ip); discovery must be enabled to omit it")
    matches = [(ip, port) for name, ip, port in _discovered(cfg) if name == args.name]
    if not matches:
        raise ValueError("peer not discovered; specify its address with --ip")
    if len(matches) != 1:
        raise ValueError("ambiguous discovery result; specify the verified peer address with --ip")
    return matches[0]


def _pair(args, path):
    cfg = _read_config(path)
    approved = _check_pair(cfg, args)
    ip, port = _pair_endpoint(args, cfg)
    local = _local_der(path)
    der = _probe_certificate(ip, port)
    if der == local:
        raise ValueError("peer presented the local certificate")
    if any(_cert_der(peer["cert"]) == der for peer in cfg["peers"].values()):
        raise ValueError("peer certificate already registered under a different name")
    fingerprint = _fingerprint(der)
    print(f"Unverified {args.name} at {ip}:{port} SHA-256: {fingerprint}")
    print(f"On {args.name}, run fingerprint and verify it independently (e.g. at its console).")
    try:
        confirmed = input("Enter the independently obtained SHA-256 fingerprint: ")
    except EOFError:
        raise ValueError("no fingerprint confirmation received; nothing saved") from None
    if confirmed != fingerprint:
        raise ValueError("fingerprint did not match; nothing saved")
    with _config_lock(path):
        current = _read_config(path)
        if _check_pair(current, args) != approved or _local_der(path) != local:
            raise ValueError("local identity or allowed devices changed; re-run pair")
        if any(_cert_der(peer["cert"]) == der for peer in current["peers"].values()):
            raise ValueError("peer certificate already registered under a different name")
        current["peers"][args.name] = {"ip": ip, "port": port, "cert": ssl.DER_cert_to_PEM_cert(der),
                                      "allow": args.allow}
        _write_config(path, current)
    print(f"Pinned {args.name} locally; repeat pairing and fingerprint verification on the other host.")


def run(args: argparse.Namespace, path: Path) -> int:
    if args.command == "setup":
        _setup(args, path)
    elif args.command == "fingerprint":
        print(f"SHA-256: {_fingerprint(_local_der(path))}")
    elif args.command == "pair":
        _pair(args, path)
    elif args.command == "discover":
        _discover(path)
    elif args.command == "service":
        from bt_platform import service

        service(args.action, path.absolute())
    elif args.command in ("register", "revoke"):
        with _config_lock(path):
            cfg = _read_config(path)
            if args.command == "register":
                _add_device(cfg["devices"], args.name, args.address)
            else:
                if args.name not in cfg["peers"]:
                    raise ValueError(f"unknown peer {args.name!r}")
                del cfg["peers"][args.name]
            _write_config(path, cfg)
        if args.command == "register":
            print(f"Registered {args.name} locally; pair the Bluetooth device in the OS first.")
        else:
            print(f"Revoked {args.name} locally; revoke this host on the peer separately.")
    else:
        raise ValueError(f"unknown onboarding command: {args.command}")
    return 0
