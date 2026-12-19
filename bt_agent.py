"""Private IPv4, certificate-pinned transport for a user's BTSwitch agent."""
from __future__ import annotations

from contextlib import contextmanager, nullcontext
import fcntl
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import stat
import sys
import threading
import time


NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
ADDRESS = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")
PEM = re.compile(r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----")
NETWORKS = tuple(map(ipaddress.IPv4Network, ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
MAX_MESSAGE = 1024
TLS_TIMEOUT = 3
REQUEST_TIMEOUT = 28  # Remote connect may check readiness, then run an 8s mutation.
MUTATIONS = ("connect", "disconnect")
OPERATIONS = ("status", "ready", *MUTATIONS)


class Error(Exception):
    pass


class Unconfirmed(Error):
    pass


class Busy(Error):
    pass


@contextmanager
def handoff_guard(path):
    path = path.resolve()
    lock = path.with_name(path.name + ".handoff.lock")
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(lock, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Error("handoff lock must be a regular file")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Busy("another handoff is using this config; try again after it finishes") from None
        yield
    finally:
        os.close(fd)


def named(value):
    return isinstance(value, str) and NAME.fullmatch(value) is not None


def private_ip(value):
    if not isinstance(value, str):
        return False
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        return False
    return any(address in network and address not in (network.network_address, network.broadcast_address)
               for network in NETWORKS)


def valid_port(value):
    return type(value) is int and 1 <= value <= 65535


def unique_fields(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError("duplicate JSON field")
        fields[key] = value
    return fields


def certificate_pem(value):
    if not isinstance(value, str) or not PEM.fullmatch(value.strip()):
        raise Error("peer cert must contain one PEM certificate")
    return value.strip()


def validate_config(cfg):
    if not isinstance(cfg, dict) or set(cfg) != {"local_host", "listen", "port", "discovery", "devices", "peers"}:
        raise Error("agent config requires local_host, listen, port, discovery, devices and peers")
    if not named(cfg["local_host"]) or type(cfg["discovery"]) is not bool:
        raise Error("invalid local_host or discovery flag")
    if not private_ip(cfg["listen"]) or not valid_port(cfg["port"]):
        raise Error("listen and port must specify a loopback or private IPv4 endpoint")
    devices, peers = cfg["devices"], cfg["peers"]
    if not isinstance(devices, dict) or any(not named(name) or not isinstance(address, str)
            or not ADDRESS.fullmatch(address) for name, address in devices.items()):
        raise Error("devices must map registered names to Bluetooth addresses")
    if len({address.upper() for address in devices.values()}) != len(devices):
        raise Error("duplicate Bluetooth address")
    if not isinstance(peers, dict) or cfg["local_host"] in peers:
        raise Error("peers must be a map and cannot include local_host")
    pins = set()
    trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    for name, peer in peers.items():
        if not named(name) or not isinstance(peer, dict) or set(peer) != {"ip", "port", "cert", "allow"}:
            raise Error("peer requires a registered name and ip, port, cert and allow fields")
        if not private_ip(peer["ip"]) or not valid_port(peer["port"]):
            raise Error(f"{name}: peer must specify a loopback or private IPv4 endpoint")
        allowed = peer["allow"]
        if (not isinstance(allowed, list) or any(not named(device) or device not in devices for device in allowed)
                or len(set(allowed)) != len(allowed)):
            raise Error(f"{name}: allow must list distinct registered devices")
        pem = certificate_pem(peer["cert"])
        try:
            trust.load_verify_locations(cadata=pem)
            pin = ssl.PEM_cert_to_DER_cert(pem)
        except (ValueError, ssl.SSLError):
            raise Error(f"{name}: invalid peer certificate") from None
        if pin in pins:
            raise Error("duplicate peer certificate")
        pins.add(pin)
    return cfg


def load_config(path):
    try:
        with path.open(encoding="utf-8") as stream:
            cfg = json.load(stream, object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        raise Error("agent config is not valid UTF-8 JSON") from None
    return validate_config(cfg)


def context(paths, peers, *, server):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    if not server:
        ctx.check_hostname = False  # the exact certificate, not DNS/CN, identifies the peer
    # Request a client certificate for mutual TLS, but allow the credential-free
    # pairing certificate probe to complete on TLS 1.2 (including macOS LibreSSL).
    # The handler rejects an absent or unpinned certificate before reading any request.
    ctx.verify_mode = ssl.CERT_OPTIONAL if server else ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    # Permit an explicitly trusted non-root leaf; the DER check still rejects its descendants.
    ctx.verify_flags |= getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
    ctx.load_cert_chain(*paths)
    for peer in peers:
        ctx.load_verify_locations(cadata=certificate_pem(peer["cert"]))
    return ctx


def pin(peer):
    return ssl.PEM_cert_to_DER_cert(peer["cert"].strip())


def receive(sock, timeout):
    deadline = time.monotonic() + timeout
    data = bytearray()
    while len(data) < MAX_MESSAGE:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("agent message timed out")
        sock.settimeout(remaining)
        chunk = sock.recv(MAX_MESSAGE - len(data))
        if not chunk:
            break
        data.extend(chunk)
        if b"\n" in chunk:
            if data.count(b"\n") != 1 or not data.endswith(b"\n"):
                break
            try:
                value = json.loads(data[:-1].decode("utf-8"), object_pairs_hook=unique_fields)
            except (ValueError, RecursionError):
                break
            if isinstance(value, dict):
                return value
            break
    raise Error("invalid agent message")


def send(sock, value):
    sock.settimeout(TLS_TIMEOUT)
    sock.sendall(json.dumps(value, separators=(",", ":")).encode("utf-8") + b"\n")


def request(path, paths, ident, device, address, op):
    try:
        cfg = load_config(path)
        peer = cfg["peers"].get(ident)
        if peer is None or cfg["devices"].get(device, "").upper() != address:
            raise Error("peer or device registration changed; run status")
        ctx = context(paths, [peer], server=False)
        with socket.create_connection((peer["ip"], peer["port"]), TLS_TIMEOUT) as raw:
            with ctx.wrap_socket(raw) as sock:
                if sock.getpeercert(binary_form=True) != pin(peer):
                    raise Error("agent server certificate does not match its pin")
                try:
                    send(sock, {"op": op, "device": device})
                    return receive(sock, REQUEST_TIMEOUT)
                except (Error, OSError):
                    if op in MUTATIONS:
                        raise Unconfirmed("agent did not confirm the command") from None
                    raise
    except OSError as exc:
        detail = "TLS authentication failed" if isinstance(exc, ssl.SSLError) else "agent unreachable or timed out"
        raise Error(detail) from None


def handle(path, cfg, paths, raw, operate):
    raw.settimeout(TLS_TIMEOUT)
    current = load_config(path)
    ctx = context(paths, current["peers"].values(), server=True)
    with ctx.wrap_socket(raw, server_side=True) as sock:
        presented = sock.getpeercert(binary_form=True)
        # The CA handshake may admit certificates presented by an unknown issuer chain.
        # Reject anything outside the current exact pin set before waiting for application data.
        if presented is None or not any(pin(peer) == presented for peer in current["peers"].values()):
            raise Error("client certificate is not pinned")
        request_data = receive(sock, TLS_TIMEOUT)
        try:
            with handoff_guard(path):
                response = dispatch(path, cfg, presented, request_data, operate)
        except Busy:
            response = {"result": "busy"}
        send(sock, response)


def dispatch(path, cfg, presented, request_data, operate):
    # A live TLS session does not carry forward permissions after a config change.
    current = load_config(path)
    if any(current[key] != cfg[key] for key in ("local_host", "listen", "port", "discovery")):
        raise Error("agent identity, listen or discovery changed; restart the agent")
    peer = next((peer for peer in current["peers"].values() if pin(peer) == presented), None)
    if (set(request_data) != {"op", "device"} or not isinstance(request_data["op"], str)
            or request_data["op"] not in OPERATIONS or not named(request_data["device"])):
        return {"result": "invalid"}
    if peer is None or request_data["device"] not in peer["allow"]:
        return {"result": "denied"}
    return operate(current, request_data["op"], request_data["device"])


def serve(path, paths, cfg, operate):
    if threading.current_thread() is not threading.main_thread():
        return _serve(path, paths, cfg, operate)
    previous = signal.getsignal(signal.SIGTERM)

    def stop(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    try:
        _serve(path, paths, cfg, operate)
    except KeyboardInterrupt:
        return
    finally:
        signal.signal(signal.SIGTERM, previous)


def _serve(path, paths, cfg, operate):
    context(paths, cfg["peers"].values(), server=True)  # fail before binding if the identity cannot load
    advertising = nullcontext()
    if cfg["discovery"]:
        try:
            from bt_platform import advertise
        except ModuleNotFoundError as exc:
            if exc.name != "bt_platform":
                raise
            raise Error("discovery requires bt_platform.py next to btswitch") from None
        advertising = advertise(cfg)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((cfg["listen"], cfg["port"]))
        listener.listen(8)
        with advertising:
            print(f"agent listening on {cfg['listen']}:{cfg['port']}", file=sys.stderr, flush=True)
            while True:
                raw, source = listener.accept()
                with raw:
                    if not private_ip(source[0]):
                        continue
                    try:
                        handle(path, cfg, paths, raw, operate)
                    except Error as exc:
                        print(f"agent: request rejected: {exc}", file=sys.stderr, flush=True)
                    except OSError:
                        print("agent: request rejected (TLS, connection or config I/O error)",
                              file=sys.stderr, flush=True)
