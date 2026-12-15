import base64
import io
import json
import os
from pathlib import Path
import tempfile
import time
import unittest

from vpn.xray.check_subscription import SubscriptionCheckError, download, parse_link, validate_manifest, write_private

LINK = "https://vpn.example/v1/vpn/sub/" + "a" * 43
KEY = base64.urlsafe_b64encode(bytes(range(1, 33))).decode().rstrip("=")


def manifest(expiry=None):
    return {"version": 1, "title": "AriVPN", "expires_at": int(time.time()) + 3600 if expiry is None else expiry,
            "servers": [{"id": "test-node", "name": "Test", "country": "DE", "tier": "FREE",
                         "transport": "vless_reality",
                         "uri": "vless://de305d54-75b4-431b-adb2-eb6b9e546014@vpn.example:443"
                                "?type=tcp&security=reality&pbk=" + KEY + "&sni=cover.example&sid=aabbccdd"
                                "&fp=chrome&flow=xtls-rprx-vision&encryption=none#Test"}]}


class Response:
    def __init__(self, status, body, headers=None):
        self.status, self.body, self.headers = status, io.BytesIO(body), headers or {}

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def read1(self, size):
        return self.body.read(size)


class CheckSubscriptionTests(unittest.TestCase):
    def test_source_policy(self):
        for suffix in ("", "?format=plain", "?format=vless", "?format=arigram"):
            self.assertEqual(parse_link(LINK + suffix), ("vpn.example", LINK.split("vpn.example")[1] + "?format=arigram"))
        for bad in (LINK + "#fragment", LINK + "?format=other", LINK.replace("https:", "http:"),
                    LINK.replace("vpn.example", "user@vpn.example"), LINK.replace("vpn.example", "127.0.0.1"),
                    LINK.replace("vpn.example", "vpn.example:443"), LINK + "/"):
            with self.assertRaisesRegex(SubscriptionCheckError, "^INVALID_MANAGED_LINK$"):
                parse_link(bad)

    def test_validated_manifest_and_rejections(self):
        doc = manifest()
        self.assertEqual(validate_manifest(json.dumps(doc).encode(), int(time.time()))["node_count"], 1)
        for bad in (manifest(1), doc | {"servers": []}, doc | {"version": 2}, doc | {"outbounds": []}):
            with self.assertRaises(SubscriptionCheckError):
                validate_manifest(json.dumps(bad).encode(), int(time.time()))
        with self.assertRaisesRegex(SubscriptionCheckError, "^DUPLICATE_NODE$"):
            validate_manifest(json.dumps(doc | {"servers": doc["servers"] * 2}).encode(), int(time.time()))

    def test_fetch_and_safe_failures(self):
        body = json.dumps(manifest()).encode()
        for status, data, headers, expected in (
                (200, body, {}, None), (302, b"", {}, "HTTP_REJECTED"),
                (401, b"", {}, "LINK_UNAVAILABLE"), (503, b"", {}, "NODES_NOT_READY"),
                (200, body, {"Content-Length": str(len(body) + 1)}, "TRUNCATED_RESPONSE"),
                (200, body, {"Content-Encoding": "gzip"}, "UNSUPPORTED_CONTENT_ENCODING"),
                (200, b"x" * 1048577, {}, "RESPONSE_TOO_LARGE")):
            calls = []
            class Connection:
                def request(self, method, path, headers):
                    calls.append((method, path, headers))
                def getresponse(self):
                    return Response(status, data, headers)
                def close(self):
                    calls.append("closed")
            if expected:
                with self.assertRaisesRegex(SubscriptionCheckError, "^" + expected + "$"):
                    download(LINK, connect=lambda *args, **kwargs: Connection())
            else:
                self.assertEqual(download(LINK, connect=lambda *args, **kwargs: Connection())[0], body)
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[-1], "closed")

    def test_owner_only_no_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            os.chmod(directory, 0o755)
            with self.assertRaisesRegex(SubscriptionCheckError, "^PRIVATE_DIRECTORY_REQUIRED$"):
                write_private(path, b"secret")
            os.chmod(directory, 0o700)
            write_private(path, b"secret")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(SubscriptionCheckError):
                write_private(path, b"replacement")
            self.assertEqual(path.read_bytes(), b"secret")
            alias = Path(directory) / "alias"
            alias.symlink_to(path)
            with self.assertRaises(SubscriptionCheckError):
                write_private(alias, b"replacement")
