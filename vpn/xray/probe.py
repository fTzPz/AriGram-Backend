"""Measure a real AriVPN node's HTTPS reachability through pinned Xray.

This is a Linux operator health/latency probe, not a throughput measurement,
system VPN client, or kill switch. Credentials are read only from a private
AriGram subscription file, never from command-line arguments or diagnostics.
"""

from __future__ import annotations

import argparse
import base64
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit
import uuid

try:
    from .config import ConfigurationError, MAX_BODY_BYTES, strict_json
    from .engine_binary import EngineBinaryError, verify_binary
except ImportError:
    from config import ConfigurationError, MAX_BODY_BYTES, strict_json  # type: ignore[no-redef]
    from engine_binary import EngineBinaryError, verify_binary  # type: ignore[no-redef]


MAX_RESPONSE_BYTES = 64 * 1024
MAX_WIRE_BYTES = MAX_RESPONSE_BYTES + 16 * 1024
_NODE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,31}\Z")
_DNS = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


class ProbeError(RuntimeError):
    """A fixed error code; never wrap raw network/configuration exceptions."""


@dataclass(frozen=True)
class NodeProfile:
    node_id: str
    expires_at: int
    host: str
    port: int
    user_id: str = field(repr=False)
    public_key: str = field(repr=False)
    server_name: str
    short_id: str = field(repr=False)


def _text(value: object, limit: int) -> bool:
    return isinstance(value, str) and 0 < len(value) <= limit and all(ord(c) >= 32 and ord(c) != 127 for c in value)


def _host(value: str) -> str:
    if not isinstance(value, str) or not value.isascii() or len(value) > 253 or "%" in value:
        raise ProbeError("invalid_profile")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if not _DNS.fullmatch(value.lower()):
            raise ProbeError("invalid_profile") from None
        return value.lower()


def _parse_node(server: object, expires_at: int) -> NodeProfile:
    fields = {"id", "name", "country", "tier", "transport", "uri"}
    if (not isinstance(server, dict) or set(server) != fields
            or not isinstance(server["id"], str) or not _NODE_ID.fullmatch(server["id"])
            or not _text(server["name"], 80)
            or not isinstance(server["country"], str) or not re.fullmatch(r"[A-Z]{2}", server["country"])
            or server["tier"] not in ("FREE", "PREMIUM") or server["transport"] != "vless_reality"
            or not isinstance(server["uri"], str) or len(server["uri"]) > 4096
            or not server["uri"].isascii() or any(ord(c) <= 32 or ord(c) >= 127 for c in server["uri"])):
        raise ProbeError("invalid_profile")
    try:
        uri = urlsplit(server["uri"])
        if (uri.scheme != "vless" or uri.path or uri.password is not None or uri.netloc.count("@") != 1
                or not uri.hostname or uri.port is None or not 1 <= uri.port <= 65535):
            raise ValueError
        identity = uuid.UUID(uri.username or "")
        if identity.version != 4 or str(identity) != uri.username:
            raise ValueError
        pairs = parse_qsl(uri.query, keep_blank_values=True, strict_parsing=True, max_num_fields=8)
        query = dict(pairs)
        required = {"type", "security", "pbk", "sni", "sid", "fp", "flow", "encryption"}
        if len(pairs) != len(query) or set(query) != required:
            raise ValueError
        if ({key: query[key] for key in ("type", "security", "fp", "flow", "encryption")} != {
                "type": "tcp", "security": "reality", "fp": "chrome",
                "flow": "xtls-rprx-vision", "encryption": "none"}):
            raise ValueError
        public = query["pbk"]
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", public):
            raise ValueError
        decoded = base64.urlsafe_b64decode(public + "=")
        if decoded == bytes(32) or base64.urlsafe_b64encode(decoded).decode().rstrip("=") != public:
            raise ValueError
        sni = query["sni"]
        if len(sni) > 253 or not _DNS.fullmatch(sni):
            raise ValueError
        try:
            ipaddress.ip_address(sni)
        except ValueError:
            pass
        else:
            raise ValueError
        if not re.fullmatch(r"(?:[0-9a-f]{2}){1,8}", query["sid"]):
            raise ValueError
        if unquote(uri.fragment, errors="strict") != server["name"]:
            raise ValueError
        return NodeProfile(server["id"], expires_at, _host(uri.hostname), uri.port,
                           str(identity), public, sni, query["sid"])
    except (ValueError, UnicodeError):
        raise ProbeError("invalid_profile") from None


def load_profile(path: str | Path, node_id: str, now: float | None = None) -> NodeProfile:
    if not isinstance(node_id, str) or not _NODE_ID.fullmatch(node_id):
        raise ProbeError("invalid_node_id")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            info = os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_uid != os.geteuid() or info.st_size > MAX_BODY_BYTES):
                raise ProbeError("unsafe_profile_permissions")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                document = strict_json(stream.read(MAX_BODY_BYTES + 1))
        finally:
            os.close(descriptor)
    except OSError:
        raise ProbeError("profile_unreadable") from None
    except ConfigurationError:
        raise ProbeError("invalid_profile") from None
    if (not isinstance(document, dict) or set(document) != {"version", "title", "expires_at", "servers"}
            or type(document["version"]) is not int or document["version"] != 1
            or not _text(document["title"], 80) or type(document["expires_at"]) is not int
            or not 0 < document["expires_at"] <= 253402300799
            or not isinstance(document["servers"], list) or not 1 <= len(document["servers"]) <= 512):
        raise ProbeError("invalid_profile")
    if document["expires_at"] <= (time.time() if now is None else now):
        raise ProbeError("profile_expired")
    found = None
    seen = set()
    for server in document["servers"]:
        profile = _parse_node(server, document["expires_at"])
        if profile.node_id in seen:
            raise ProbeError("duplicate_node_id")
        seen.add(profile.node_id)
        if profile.node_id == node_id:
            found = profile
    if found is None:
        raise ProbeError("node_not_found")
    return found


def client_config(profile: NodeProfile, port: int) -> dict:
    """Compile an allowlisted URI, never execute downloaded Xray JSON."""
    return {
        "log": {"loglevel": "none", "access": "none", "error": "none"},
        "inbounds": [{"tag": "probe-socks", "listen": "127.0.0.1", "port": port,
                      "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}],
        "outbounds": [{
            "tag": "probe-vless", "protocol": "vless",
            "settings": {"address": profile.host, "port": profile.port, "id": profile.user_id,
                         "encryption": "none", "flow": "xtls-rprx-vision"},
            "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {
                "serverName": profile.server_name, "fingerprint": "chrome",
                "password": profile.public_key, "shortId": profile.short_id,
            }},
        }],
    }


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ProbeError("probe_timed_out")
    return remaining


def _receive(stream: socket.socket, size: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < size:
        stream.settimeout(_remaining(deadline))
        block = stream.recv(size - len(data))
        if not block:
            raise ProbeError("proxy_closed_connection")
        data.extend(block)
    return bytes(data)


class _DeadlineReader(io.RawIOBase):
    def __init__(self, stream: socket.socket, deadline: float):
        self.stream, self.deadline, self.total = stream, deadline, 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        if self.total >= MAX_WIRE_BYTES:
            raise ProbeError("response_too_large")
        self.stream.settimeout(_remaining(self.deadline))
        count = self.stream.recv_into(buffer, min(len(buffer), MAX_WIRE_BYTES - self.total))
        self.total += count
        return count


class _HttpSocket:
    def __init__(self, stream: socket.socket, deadline: float):
        self.stream, self.deadline = stream, deadline

    def makefile(self, mode: str):
        return io.BufferedReader(_DeadlineReader(self.stream, self.deadline))


def _target(url: str):
    if not isinstance(url, str) or not 1 <= len(url) <= 2048 or any(not 33 <= ord(c) <= 126 for c in url):
        raise ProbeError("invalid_probe_url")
    try:
        target = urlsplit(url)
        if (target.scheme != "https" or not target.hostname or target.username is not None
                or target.password is not None or target.query or target.fragment
                or target.netloc.endswith(":")
                or not 1 <= (443 if target.port is None else target.port) <= 65535
                or len(target.hostname) > 253 or "%" in target.hostname):
            raise ValueError
        host = target.hostname
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if host != "localhost" and not _DNS.fullmatch(host):
                raise ValueError
        return target
    except ValueError:
        raise ProbeError("invalid_probe_url") from None


def _https(port: int, target, expected_status: int, context: ssl.SSLContext, deadline: float) -> None:
    with socket.create_connection(("127.0.0.1", port), timeout=_remaining(deadline)) as stream:
        stream.sendall(b"\x05\x01\x00")
        if _receive(stream, 2, deadline) != b"\x05\x00":
            raise ProbeError("proxy_authentication_failed")
        host = target.hostname
        try:
            address = ipaddress.ip_address(host)
            destination = (b"\x01" if address.version == 4 else b"\x04") + address.packed
        except ValueError:
            # SOCKS ATYP=3 preserves the hostname for resolution by the node.
            encoded = host.encode("ascii")
            destination = b"\x03" + bytes([len(encoded)]) + encoded
        stream.sendall(b"\x05\x01\x00" + destination + struct.pack("!H", target.port or 443))
        reply = _receive(stream, 4, deadline)
        if reply[:3] != b"\x05\x00\x00":
            raise ProbeError("proxy_connection_rejected")
        size = _receive(stream, 1, deadline)[0] if reply[3] == 3 else {1: 4, 4: 16}.get(reply[3])
        if size is None:
            raise ProbeError("invalid_proxy_response")
        _receive(stream, size + 2, deadline)
        stream.settimeout(_remaining(deadline))
        with context.wrap_socket(stream, server_hostname=host) as secured:
            authority = f"[{host}]" if ":" in host else host
            if target.port is not None:
                authority += f":{target.port}"
            request = (f"GET {target.path or '/'} HTTP/1.1\r\nHost: {authority}\r\n"
                       "User-Agent: AriVPN-Probe/1\r\nAccept: */*\r\n"
                       "Accept-Encoding: identity\r\nConnection: close\r\n\r\n")
            secured.settimeout(_remaining(deadline))
            secured.sendall(request.encode("ascii"))
            with http.client.HTTPResponse(_HttpSocket(secured, deadline)) as response:
                response.begin()
                if response.status != expected_status:
                    raise ProbeError("unexpected_http_status")
                if response.getheader("Content-Encoding", "identity").lower() != "identity":
                    raise ProbeError("unsupported_response_encoding")
                if response.length is not None and response.length > MAX_RESPONSE_BYTES:
                    raise ProbeError("response_too_large")
                if len(response.read(MAX_RESPONSE_BYTES + 1)) > MAX_RESPONSE_BYTES:
                    raise ProbeError("response_too_large")
                if response.length not in (None, 0):
                    raise ProbeError("incomplete_http_response")


def _stop(process: subprocess.Popen | None) -> None:
    if process is not None:
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        process.wait(timeout=2)


def probe(profile_path: str | Path, node_id: str, binary: str | Path, expected_sha256: str,
          url: str, expected_status: int = 204, timeout: float = 10,
          *, tls_context: ssl.SSLContext | None = None) -> dict:
    report = {"node_id": node_id if isinstance(node_id, str) and _NODE_ID.fullmatch(node_id) else None,
              "ok": False, "latency_ms": None, "error_code": None}
    started = None
    process = None
    try:
        if sys.platform != "linux":
            raise ProbeError("linux_required")
        if type(expected_status) is not int or expected_status not in (200, 204) or not 1 <= timeout <= 30:
            raise ProbeError("invalid_probe_options")
        profile = load_profile(profile_path, node_id)
        target = _target(url)
        context = tls_context if tls_context is not None else ssl.create_default_context()
        if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
            raise ProbeError("tls_verification_required")
        context.keylog_filename = None
        context.set_alpn_protocols(["http/1.1"])
        executable = verify_binary(binary, expected_sha256)
        with tempfile.TemporaryDirectory(prefix="arivpn-probe-") as directory:
            path = Path(directory) / "client.json"
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]
            with open(path, "x", opener=lambda p, flags: os.open(p, flags, 0o600)) as output:
                json.dump(client_config(profile, port), output, separators=(",", ":"))
            environment = {key: value for key, value in os.environ.items()
                           if not key.startswith("XRAY_") and key != "SSLKEYLOGFILE"}
            result = subprocess.run([executable, "run", "-test", "-config", str(path)],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, cwd=directory, env=environment, timeout=3)
            if result.returncode:
                raise ProbeError("engine_config_rejected")
            wrapper = str(Path(__file__).with_name("child.py"))
            process = subprocess.Popen(
                [sys.executable, wrapper, str(os.getpid()), executable, "run", "-config", str(path)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                cwd=directory, env=environment, close_fds=True, start_new_session=True,
            )
            try:
                ready_by = time.monotonic() + 3
                while True:
                    if process.poll() is not None:
                        raise ProbeError("engine_exited")
                    if time.monotonic() >= ready_by:
                        raise ProbeError("engine_not_ready")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=.1):
                            break
                    except OSError:
                        time.sleep(.02)
                if time.time() >= profile.expires_at:
                    raise ProbeError("profile_expired")
                started = time.monotonic()
                _https(port, target, expected_status, context, started + timeout)
                report["latency_ms"] = round((time.monotonic() - started) * 1000)
                if process.poll() is not None:
                    raise ProbeError("engine_exited")
            finally:
                _stop(process)
                process = None
        # Success includes stopping the child and removing credential files.
        report["ok"] = True
    except (ProbeError, EngineBinaryError) as error:
        report["error_code"] = str(error)
    except ssl.SSLCertVerificationError:
        report["error_code"] = "tls_certificate_rejected"
    except (TimeoutError, subprocess.TimeoutExpired):
        report["error_code"] = "probe_timed_out"
    except (OSError, ssl.SSLError, http.client.HTTPException):
        report["error_code"] = "probe_connection_failed"
    except Exception:
        report["error_code"] = "probe_failed"
    finally:
        if started is not None and report["latency_ms"] is None:
            report["latency_ms"] = round((time.monotonic() - started) * 1000)
    return report


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ProbeError("invalid_arguments")


def main() -> int:
    parser = _Parser(description=__doc__)
    parser.add_argument("--profile", required=True, help="Owner-only 0600 AriGram JSON subscription file")
    parser.add_argument("--node-id", required=True)
    parser.add_argument("--xray", required=True)
    parser.add_argument("--xray-sha256", required=True, help="SHA-256 of the independently verified Xray executable")
    parser.add_argument("--url", required=True, help="Operator's HTTPS health URL, without credentials/query/fragment")
    parser.add_argument("--expected-status", type=int, choices=(200, 204), default=204)
    parser.add_argument("--timeout", type=float, default=10, help="Overall HTTPS/SOCKS deadline, 1-30 seconds")
    try:
        args = parser.parse_args()
        report = probe(args.profile, args.node_id, args.xray, args.xray_sha256, args.url,
                       args.expected_status, args.timeout)
    except ProbeError:
        report = {"node_id": None, "ok": False, "latency_ms": None, "error_code": "invalid_arguments"}
    print(json.dumps(report, separators=(",", ":"), allow_nan=False))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
