"""Create an offline AriVPN node enrollment; never upload or print secrets."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
from dataclasses import asdict
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from arigram.vpn_profiles import VlessNode, configuration_digest
from vpn.xray.config import NodeSettings


def _encoded(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def create_enrollment(*, node_id: str, name: str, country: str, tier: str,
                      host: str, port: int, backend_origin: str,
                      server_name: str, target: str,
                      listen_address: str = "0.0.0.0") -> tuple[NodeSettings, VlessNode]:
    """Return a matching node secret and control-plane catalog entry in memory."""
    private = X25519PrivateKey.generate()
    private_key = _encoded(private.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption(),
    ))
    public_key = _encoded(private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    ))
    token = secrets.token_urlsafe(32)
    short_id = secrets.token_hex(8)
    node = VlessNode(
        id=node_id, name=name, country=country, tier=tier, host=host, port=port,
        server_name=server_name, public_key=public_key, short_id=short_id,
        token_digest=hashlib.sha256(token.encode("ascii")).hexdigest(),
    )
    settings = NodeSettings(
        backend_origin=backend_origin, node_id=node.id, node_token=token,
        reality_private_key=private_key, reality_server_name=node.server_name,
        reality_short_id=node.short_id, reality_target=target,
        catalog_digest=configuration_digest(node), listen_port=node.port,
        listen_address=listen_address,
    )
    return settings, node


def write_enrollment(directory: Path, settings: NodeSettings, node: VlessNode) -> tuple[Path, Path]:
    """Create a new owner-only directory; refuse existing destinations and links."""
    derived_public = X25519PrivateKey.from_private_bytes(
        base64.urlsafe_b64decode(settings.reality_private_key + "="),
    ).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if (settings.node_id != node.id or settings.catalog_digest != configuration_digest(node)
            or settings.listen_port != node.port
            or settings.reality_server_name != node.server_name
            or settings.reality_short_id != node.short_id
            or _encoded(derived_public) != node.public_key
            or hashlib.sha256(settings.node_token.encode("ascii")).hexdigest() != node.token_digest):
        raise ValueError("enrollment_configuration_mismatch")
    # mkdir is intentionally exclusive. Re-enrolling must never silently replace
    # a running node's key or invalidate existing client subscriptions.
    directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    created = []
    try:
        os.fchmod(directory_fd, 0o700)
        documents = (("node.json", asdict(settings)), ("catalog-entry.json", node.model_dump()))
        for filename, document in documents:
            descriptor = os.open(
                filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600, dir_fd=directory_fd,
            )
            created.append(filename)
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                os.fchmod(stream.fileno(), 0o600)
                json.dump(document, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
        os.fsync(directory_fd)
    except BaseException:
        for filename in created:
            os.unlink(filename, dir_fd=directory_fd)
        try:
            directory.rmdir()
        except OSError:
            pass
        raise
    finally:
        os.close(directory_fd)
    return directory / "node.json", directory / "catalog-entry.json"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node-id", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--country", required=True, help="Two-letter uppercase country code")
    parser.add_argument("--tier", required=True, choices=("FREE", "PREMIUM"))
    parser.add_argument("--host", required=True, help="Public address clients will connect to")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--backend-origin", required=True, help="Control-plane HTTPS origin")
    parser.add_argument("--server-name", required=True, help="Verified TLS 1.3 REALITY target name")
    parser.add_argument("--target", required=True, help="Verified REALITY target host:port")
    parser.add_argument("--listen-address", default="0.0.0.0")
    parser.add_argument("--output", required=True, type=Path, help="New directory; existing paths are refused")
    args = parser.parse_args()
    try:
        settings, node = create_enrollment(
            node_id=args.node_id, name=args.name, country=args.country, tier=args.tier,
            host=args.host, port=args.port, backend_origin=args.backend_origin,
            server_name=args.server_name, target=args.target, listen_address=args.listen_address,
        )
        paths = write_enrollment(args.output, settings, node)
    except (ValueError, OSError):
        # Validation errors from third-party libraries may include input values.
        # The CLI always emits a fixed message rather than a configuration dump.
        parser.exit(2, "Enrollment failed: check arguments, permissions, and a new output directory.\n")
    for path in paths:
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
