"""Download an authorized AriVPN manifest for first-node acceptance, without logging its link."""
from __future__ import annotations

import argparse
import getpass
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
import time
from urllib.parse import urlsplit

from vpn.xray.config import ConfigurationError, MAX_BODY_BYTES, strict_json
from vpn.xray.probe import ProbeError, _parse_node

_TOKEN_PATH = re.compile(r"/v1/vpn/sub/[A-Za-z0-9_-]{43}\Z")
_DNS = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


class SubscriptionCheckError(RuntimeError):
    """Fixed diagnostic codes only; never includes a URL or profile."""


def parse_link(value: str) -> tuple[str, str]:
    try:
        if not isinstance(value, str) or not 1 <= len(value) <= 2048 or any(not 33 <= ord(c) <= 126 for c in value):
            raise ValueError
        url = urlsplit(value)
        if (url.scheme != "https" or not url.hostname or not _DNS.fullmatch(url.hostname)
                or re.fullmatch(r"[0-9.]+", url.hostname) or url.netloc != url.hostname
                or url.fragment or not _TOKEN_PATH.fullmatch(url.path)
                or url.query not in ("", "format=vless", "format=plain", "format=arigram")):
            raise ValueError
        return url.hostname, url.path + "?format=arigram"
    except (ValueError, UnicodeError):
        raise SubscriptionCheckError("INVALID_MANAGED_LINK") from None


def validate_manifest(body: bytes, now: int) -> dict:
    try:
        document = strict_json(body)
        if (not isinstance(document, dict) or set(document) != {"version", "title", "expires_at", "servers"}
                or type(document["version"]) is not int or document["version"] != 1
                or document["title"] != "AriVPN" or type(document["expires_at"]) is not int
                or not now < document["expires_at"] <= 253402300799
                or not isinstance(document["servers"], list) or not 1 <= len(document["servers"]) <= 512):
            raise SubscriptionCheckError("INVALID_OR_EXPIRED_MANIFEST")
        ids = set()
        for entry in document["servers"]:
            profile = _parse_node(entry, document["expires_at"])
            if profile.node_id in ids:
                raise SubscriptionCheckError("DUPLICATE_NODE")
            ids.add(profile.node_id)
        return {"expires_at": document["expires_at"], "node_count": len(ids)}
    except (ConfigurationError, ProbeError, ValueError, TypeError, KeyError):
        raise SubscriptionCheckError("INVALID_OR_EXPIRED_MANIFEST") from None


def download(value: str, *, connect=http.client.HTTPSConnection) -> tuple[bytes, dict]:
    host, path = parse_link(value)
    connection = None
    try:
        deadline = time.monotonic() + 25
        connection = connect(host, 443, timeout=10, context=ssl.create_default_context())
        connection.request("GET", path, headers={"Accept": "application/json", "Accept-Encoding": "identity",
                                                  "Cache-Control": "no-store", "Connection": "close"})
        response = connection.getresponse()
        if response.status in (401, 403, 404, 410):
            raise SubscriptionCheckError("LINK_UNAVAILABLE")
        if response.status == 503:
            raise SubscriptionCheckError("NODES_NOT_READY")
        if response.status != 200:  # no redirect handling
            raise SubscriptionCheckError("HTTP_REJECTED")
        if response.getheader("Content-Encoding", "identity").lower() != "identity":
            raise SubscriptionCheckError("UNSUPPORTED_CONTENT_ENCODING")
        length = response.getheader("Content-Length")
        if length is not None and (not length.isdecimal() or int(length) > MAX_BODY_BYTES):
            raise SubscriptionCheckError("RESPONSE_TOO_LARGE")
        body = bytearray()
        while True:
            if time.monotonic() >= deadline:
                raise SubscriptionCheckError("TIMEOUT")
            block = response.read1(min(8192, MAX_BODY_BYTES + 1 - len(body)))
            if not block:
                break
            body.extend(block)
            if len(body) > MAX_BODY_BYTES:
                raise SubscriptionCheckError("RESPONSE_TOO_LARGE")
        if length is not None and len(body) != int(length):
            raise SubscriptionCheckError("TRUNCATED_RESPONSE")
        data = bytes(body)
        return data, validate_manifest(data, int(time.time()))
    except SubscriptionCheckError:
        raise
    except (OSError, ValueError, http.client.HTTPException):
        raise SubscriptionCheckError("HTTPS_FAILED") from None
    finally:
        if connection is not None:
            connection.close()


def write_private(path: Path, data: bytes) -> None:
    # Do not overwrite any previous manifest or follow a destination symlink.
    try:
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(directory)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise SubscriptionCheckError("PRIVATE_DIRECTORY_REQUIRED")
            descriptor = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 0o600, dir_fd=directory)
            try:
                with os.fdopen(descriptor, "wb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.fsync(directory)
            except BaseException:
                os.unlink(path.name, dir_fd=directory)
                raise
        finally:
            os.close(directory)
    except OSError:
        raise SubscriptionCheckError("PRIVATE_OUTPUT_FAILED") from None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="New manifest path inside an owner-only 0700 directory")
    args = parser.parse_args()
    try:
        if not sys.stdin.isatty() or not sys.stderr.isatty():
            raise SubscriptionCheckError("INTERACTIVE_PRIVATE_INPUT_REQUIRED")
        link = getpass.getpass("Personal AriVPN subscription URL (hidden): ").strip()
        body, report = download(link)
        write_private(args.output, body)
        print(json.dumps({"status": "MANIFEST_VALIDATED", **report,
                          "tunnel_verified": False, "device_verified": False}))
        return 0
    except (SubscriptionCheckError, EOFError, KeyboardInterrupt) as error:
        print(json.dumps({"status": "BLOCKED", "code": str(error) if isinstance(error, SubscriptionCheckError)
                          else "CANCELED"}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
