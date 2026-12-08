"""Optional, real Xray VLESS/REALITY data-path checks confined to loopback.

Run from the repository root with ARIGRAM_XRAY_BINARY pointing to the pinned
official Xray 26.11.9 executable. No external VPN account or root access is used.
The test overrides allow only the exact loopback origin/port in routing and
freedom's final rules. Production private-address denial remains unchanged.
TLS certificate verification stays on.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import http.server
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import quote, urlencode
import uuid

from vpn.xray.config import NodeSettings, compile_server_config
from vpn.xray.measure_network import measure
from vpn.xray.probe import NodeProfile, client_config, probe


XRAY_BINARY = os.environ.get("ARIGRAM_XRAY_BINARY")
PINNED_VERSION = "26.11.9"


def _recv_exact(stream: socket.socket, count: int) -> bytes:
    value = bytearray()
    while len(value) < count:
        block = stream.recv(count - len(value))
        if not block:
            raise ConnectionError("The proxy closed the connection")
        value.extend(block)
    return bytes(value)


def _free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


class _TlsEndpoint:
    def __init__(self, certificate: Path, private_key: Path, ipv6: bool = False) -> None:
        self.payload = secrets.token_hex(24).encode("ascii")
        self.requests = 0
        endpoint = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                endpoint.requests += 1
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(endpoint.payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(endpoint.payload)

            def log_message(self, *args: object) -> None:
                pass

        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.maximum_version = ssl.TLSVersion.TLSv1_3
        tls.set_ecdh_curve("X25519")
        tls.set_alpn_protocols(["h2", "http/1.1"])
        tls.load_cert_chain(certificate, private_key)

        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True

            def process_request_thread(self, request: socket.socket, address: tuple) -> None:
                # An incomplete camouflage connection must not block acceptance
                # of the next connection and manufacture a handshake timeout.
                try:
                    request.settimeout(5)
                    secured = tls.wrap_socket(request, server_side=True)
                except OSError:
                    request.close()
                    return
                super().process_request_thread(secured, address)

            def handle_error(self, request: socket.socket, address: tuple) -> None:
                pass

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.servers = [self.server]
        if ipv6:
            class Server6(Server):
                address_family = socket.AF_INET6

            self.servers.append(Server6(("::1", self.port), Handler))
        self.threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in self.servers]
        for thread in self.threads:
            thread.start()

    def close(self) -> None:
        for server in self.servers:
            server.shutdown()
            server.server_close()
        for thread in self.threads:
            thread.join(timeout=5)


@unittest.skipUnless(
    XRAY_BINARY and shutil.which("openssl"),
    "Set ARIGRAM_XRAY_BINARY to Xray 26.11.9 and install OpenSSL for local smoke checks",
)
class RealitySmokeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.resources = contextlib.ExitStack()
        cls.addClassCleanup(cls.resources.close)
        cls.work = Path(cls.resources.enter_context(tempfile.TemporaryDirectory(prefix="arivpn-reality-")))
        cls.binary = str(Path(XRAY_BINARY).resolve())
        cls.binary_digest = hashlib.sha256(Path(cls.binary).read_bytes()).hexdigest()
        version = subprocess.check_output([cls.binary, "version"], text=True, timeout=10)
        if not version.startswith("Xray " + PINNED_VERSION + " "):
            raise AssertionError("The real smoke check requires the pinned Xray version")

        cls.certificate = cls.work / "local-ca.pem"
        private_key = cls.work / "local-ca-key.pem"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256",
                "-nodes", "-days", "1", "-keyout", str(private_key),
                "-out", str(cls.certificate), "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                "-addext", "basicConstraints=critical,CA:TRUE",
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
        )
        private_key.chmod(0o600)
        cls.target = _TlsEndpoint(cls.certificate, private_key)
        cls.resources.callback(cls.target.close)
        # localhost resolves to IPv4 and IPv6; both stay strictly on loopback.
        cls.origin = _TlsEndpoint(cls.certificate, private_key, ipv6=True)
        cls.resources.callback(cls.origin.close)
        cls.user_id = str(uuid.uuid4())
        cls.short_id = secrets.token_hex(8)
        reality_private, cls.reality_public = cls._key_pair()
        cls.server_port = _free_port()
        settings = NodeSettings(
            backend_origin="https://backend.example.invalid",
            node_id="smoke-node",
            node_token=secrets.token_urlsafe(32),
            catalog_digest="0" * 64,
            reality_private_key=reality_private,
            reality_server_name="cover.arivpn.test",
            reality_short_id=cls.short_id,
            reality_target=f"127.0.0.1:{cls.target.port}",
            listen_port=cls.server_port,
            listen_address="127.0.0.1",
        )
        production = compile_server_config(
            settings, [{"id": cls.user_id, "flow": "xtls-rprx-vision"}]
        )
        cls.production = copy.deepcopy(production)
        rules = production["routing"]["rules"]
        if not any(
            rule.get("outboundTag") == "block"
            and any(
                ipaddress.ip_address("127.0.0.1") in ipaddress.ip_network(cidr)
                for cidr in rule.get("ip", [])
                if not cidr.startswith("geoip:")
            )
            for rule in rules
        ):
            raise AssertionError("The production builder must block private egress")
        # Local test origin only. The production builder/export has no such rule.
        rules.insert(0, {
            "type": "field", "ip": ["127.0.0.1/32", "::1/128"],
            "port": str(cls.origin.port), "outboundTag": "direct",
        })
        # Xray 26.11.9 also rejects private egress in freedom's built-in final
        # rule, after routing. Limit this test exception to the same endpoint.
        direct = next(item for item in production["outbounds"] if item["tag"] == "direct")
        direct["settings"]["finalRules"] = [{
            "action": "allow", "network": "tcp", "ip": ["127.0.0.1/32", "::1/128"],
            "port": str(cls.origin.port),
        }]
        cls._spawn(production, cls.server_port, "server")

    @classmethod
    def _key_pair(cls) -> tuple[str, str]:
        output = subprocess.check_output([cls.binary, "x25519"], text=True, timeout=10)
        fields = dict(line.split(": ", 1) for line in output.splitlines() if ": " in line)
        private = fields.get("PrivateKey")
        public = fields.get("Password (PublicKey)") or fields.get("Password") or fields.get("PublicKey")
        if not private or not public:
            raise AssertionError("Unexpected pinned Xray key generator output")
        return private, public

    @classmethod
    def _spawn(cls, config: dict, port: int, label: str) -> subprocess.Popen:
        config = copy.deepcopy(config)
        config["log"] = {"access": "none", "error": "none", "loglevel": "none"}
        path = cls.work / f"{label}-{secrets.token_hex(4)}.json"
        with open(path, "x", opener=lambda p, flags: os.open(p, flags, 0o600)) as output:
            json.dump(config, output)
        environment = {k: v for k, v in os.environ.items() if not k.startswith("XRAY_")}
        checked = subprocess.run(
            [cls.binary, "run", "-test", "-config", str(path)],
            env=environment, cwd=cls.work,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10,
        )
        if checked.returncode:
            raise AssertionError(f"The {label} config was rejected (exit {checked.returncode})")
        process = subprocess.Popen(
            [cls.binary, "run", "-config", str(path)],
            env=environment, cwd=cls.work, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        cls.resources.callback(cls._stop, process)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise AssertionError(f"The {label} process exited before listening")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.2):
                    return process
            except OSError:
                time.sleep(.05)
        raise AssertionError(f"The {label} process did not start listening")

    @staticmethod
    def _stop(process: subprocess.Popen) -> None:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    def _client(self, user_id: str, reality_public: str, server_port: int | None = None) -> int:
        port = _free_port()
        profile = NodeProfile("smoke-node", int(time.time()) + 60, "127.0.0.1",
                              server_port or self.server_port, user_id, reality_public,
                              "cover.arivpn.test", self.short_id)
        config = client_config(profile, port)
        process = self._spawn(config, port, "client")
        self.addCleanup(self._stop, process)
        return port

    def _https_through_socks(self, port: int, origin_address: str = "127.0.0.1") -> bytes:
        with socket.create_connection(("127.0.0.1", port), timeout=4) as stream:
            stream.sendall(b"\x05\x01\x00")
            if _recv_exact(stream, 2) != b"\x05\x00":
                raise ConnectionError("SOCKS authentication negotiation failed")
            try:
                address = ipaddress.ip_address(origin_address)
                destination = (b"\x01" if address.version == 4 else b"\x04") + address.packed
            except ValueError:
                encoded = origin_address.encode("ascii")
                destination = b"\x03" + bytes([len(encoded)]) + encoded
            stream.sendall(b"\x05\x01\x00" + destination
                           + struct.pack("!H", self.origin.port))
            reply = _recv_exact(stream, 4)
            if reply[:2] != b"\x05\x00":
                raise ConnectionError("The proxy rejected the connection")
            lengths = {1: 4, 4: 16}
            address_length = _recv_exact(stream, 1)[0] if reply[3] == 3 else lengths.get(reply[3])
            if address_length is None:
                raise ConnectionError("Unexpected SOCKS response address type")
            _recv_exact(stream, address_length + 2)
            tls = ssl.create_default_context(cafile=str(self.certificate))
            tls.minimum_version = ssl.TLSVersion.TLSv1_3
            tls.set_alpn_protocols(["http/1.1"])
            with tls.wrap_socket(stream, server_hostname="localhost") as secured:
                secured.sendall(b"GET /smoke HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                response = bytearray()
                while len(response) <= 16384:
                    data = secured.recv(4096)
                    if not data:
                        return bytes(response)
                    response.extend(data)
                raise AssertionError("Unexpectedly large local HTTPS response")

    def test_valid_credentials_reach_https_origin(self) -> None:
        before = self.origin.requests
        port = self._client(self.user_id, self.reality_public)
        response = self._https_through_socks(port)
        self.assertTrue(response.startswith(b"HTTP/1.1 200 "))
        self.assertEqual(response.split(b"\r\n\r\n", 1)[1], self.origin.payload)
        self.assertEqual(self.origin.requests, before + 1)

    def _subscription_file(self) -> Path:
        query = urlencode({
            "type": "tcp", "security": "reality", "pbk": self.reality_public,
            "sni": "cover.arivpn.test", "sid": self.short_id, "fp": "chrome",
            "flow": "xtls-rprx-vision", "encryption": "none",
        })
        name = "Loopback smoke node"
        document = {
            "version": 1, "title": "AriVPN", "expires_at": int(time.time()) + 60,
            "servers": [{"id": "smoke-node", "name": name, "country": "DE", "tier": "FREE",
                         "transport": "vless_reality",
                         "uri": f"vless://{self.user_id}@127.0.0.1:{self.server_port}?{query}#{quote(name, safe='')}"}],
        }
        path = self.work / f"subscription-{secrets.token_hex(4)}.json"
        with open(path, "x", opener=lambda p, flags: os.open(p, flags, 0o600)) as output:
            json.dump(document, output)
        return path

    def test_operator_probe_checks_https_and_resolves_origin_through_node(self) -> None:
        before = self.origin.requests
        local_dns = socket.getaddrinfo

        def reject_local_origin_lookup(host, *args, **kwargs):
            if host == "localhost":
                raise AssertionError("The probe must send the origin hostname through SOCKS")
            return local_dns(host, *args, **kwargs)

        with patch("socket.getaddrinfo", side_effect=reject_local_origin_lookup):
            report = probe(self._subscription_file(), "smoke-node", self.binary, self.binary_digest,
                           f"https://localhost:{self.origin.port}/smoke", 200,
                           tls_context=ssl.create_default_context(cafile=str(self.certificate)))
        self.assertTrue(report["ok"], report)
        self.assertEqual(set(report), {"node_id", "ok", "latency_ms", "error_code"})
        self.assertEqual(report["node_id"], "smoke-node")
        self.assertIsNone(report["error_code"])
        self.assertGreaterEqual(report["latency_ms"], 0)
        self.assertEqual(self.origin.requests, before + 1)
        self.assertNotIn(self.user_id, json.dumps(report))

    def test_operator_probe_rejects_untrusted_origin_certificate(self) -> None:
        before = self.origin.requests
        report = probe(self._subscription_file(), "smoke-node", self.binary, self.binary_digest,
                       f"https://localhost:{self.origin.port}/smoke", 200)
        self.assertFalse(report["ok"])
        self.assertEqual(report["error_code"], "tls_certificate_rejected")
        self.assertEqual(self.origin.requests, before)

    def test_network_batch_runs_three_real_probes_on_loopback_fixture(self) -> None:
        before = self.origin.requests

        def actual_probe_with_test_ca(**arguments):
            return probe(**arguments, tls_context=ssl.create_default_context(cafile=str(self.certificate)))

        report = measure(self._subscription_file(), ["smoke-node"], self.binary, self.binary_digest,
                         f"https://localhost:{self.origin.port}/smoke", "wifi", "loopback-fixture",
                         attempts=3, timeout=3, expected_status=200, probe_runner=actual_probe_with_test_ca)
        self.assertTrue(report["labels_declared"])
        self.assertEqual(report["planned_attempts"], 3)
        self.assertEqual(report["nodes"][0]["samples"], 3)
        self.assertEqual(report["nodes"][0]["successes"], 3)
        self.assertEqual(report["status"], "provisional_probe_candidate")
        self.assertEqual(report["recommendation"]["node_id"], "smoke-node")
        self.assertEqual(self.origin.requests, before + 3)
        self.assertNotIn(self.user_id, json.dumps(report))

    def test_wrong_uuid_is_rejected(self) -> None:
        before = self.origin.requests
        port = self._client(str(uuid.uuid4()), self.reality_public)
        with self.assertRaises(OSError):
            self._https_through_socks(port)
        self.assertEqual(self.origin.requests, before)

    def test_wrong_reality_key_is_rejected(self) -> None:
        before = self.origin.requests
        _, wrong_public = self._key_pair()
        port = self._client(self.user_id, wrong_public)
        with self.assertRaises(OSError):
            self._https_through_socks(port)
        self.assertEqual(self.origin.requests, before)

    def test_production_private_egress_is_blocked(self) -> None:
        before = self.origin.requests
        config = copy.deepcopy(self.production)
        port = _free_port()
        config["inbounds"][0]["port"] = port
        process = self._spawn(config, port, "production-server")
        self.addCleanup(self._stop, process)
        client_port = self._client(self.user_id, self.reality_public, port)
        for address in ("127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost"):
            with self.subTest(address=address), self.assertRaises(OSError):
                self._https_through_socks(client_port, address)
            self.assertEqual(self.origin.requests, before)


if __name__ == "__main__":
    unittest.main()
