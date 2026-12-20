"""Probe a prospective messenger origin without sending any identity or creating a link."""

import json
import os
import re
import ssl
import sys

import httpx

from arigram.config import https_origin


class CheckFailed(Exception):
    """Only locally generated diagnostics, never the remote response or URL."""


def client_origin(value):
    if not re.fullmatch(r"https://[A-Za-z0-9][A-Za-z0-9.-]*", value):
        raise CheckFailed("Set ARIGRAM_SERVICE_ORIGIN to an HTTPS host without a path or port.")
    return https_origin(value)


def check_routes(client):
    checks = (
        ("/health", 200, {"ok": True}),
        ("/v1/native/account", 401, {"detail": "AriGram device access required"}),
    )
    for path, status, expected in checks:
        # A previous response may have set cookies. This must remain an anonymous probe.
        client.cookies.clear()
        with client.stream("GET", path, follow_redirects=False,
                           headers={"Accept-Encoding": "identity"}) as response:
            if response.status_code != status:
                raise CheckFailed(f"{path} returned HTTP {response.status_code}, expected {status}.")
            mime = response.headers.get("content-type", "").split(";")[0].strip().lower()
            if mime != "application/json" or response.headers.get("content-encoding", "identity") != "identity":
                raise CheckFailed(f"{path} did not return plain JSON.")
            if path == "/v1/native/account" and "no-store" not in {
                directive.strip().lower() for directive in response.headers.get("cache-control", "").split(",")
            }:
                raise CheckFailed(f"{path} lacks Cache-Control: no-store.")
            body = bytearray()
            for block in response.iter_bytes(chunk_size=2048):
                if len(body) + len(block) > 2048:
                    raise CheckFailed(f"{path} response too large.")
                body.extend(block)
            try:
                result = json.loads(body)
            except (ValueError, RecursionError):
                raise CheckFailed(f"{path} returned invalid JSON.") from None
            if result != expected or (path == "/health" and result["ok"] is not True):
                raise CheckFailed(f"{path} response does not match the AriGram contract.")


def main():
    try:
        origin = client_origin(os.getenv("ARIGRAM_SERVICE_ORIGIN", ""))
        with httpx.Client(base_url=origin, trust_env=False, verify=ssl.create_default_context(),
                          timeout=30) as client:
            check_routes(client)
    except CheckFailed as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    except (httpx.HTTPError, httpx.InvalidURL, ValueError, OSError):
        print("FAIL: invalid origin, TLS or network error.", file=sys.stderr)
        return 1
    print("PASS: /health 200 and anonymous /v1/native/account 401. Login and pairing still require testing.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
