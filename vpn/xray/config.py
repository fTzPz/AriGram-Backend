"""Strict, dependency-free AriVPN -> Xray 26.11.9 server configuration.

This module never contacts a service. The REALITY private key stays on the node.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import stat
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit


XRAY_VERSION = "26.11.9"
FLOW = "xtls-rprx-vision"
MAX_BODY_BYTES = 1024 * 1024
MAX_CLIENTS = 10000
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
_NODE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,31}\Z")
_HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")


class ConfigurationError(ValueError):
    """Errors contain fixed codes only, never credentials or configuration data."""


def _object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ConfigurationError("duplicate_json_key")
        result[key] = value
    return result


def strict_json(data: bytes) -> object:
    if not isinstance(data, bytes) or len(data) > MAX_BODY_BYTES:
        raise ConfigurationError("invalid_json_size")
    try:
        return json.loads(
            data.decode("utf-8"), object_pairs_hook=_object,
            parse_constant=lambda value: (_ for _ in ()).throw(ConfigurationError("invalid_json_number")),
        )
    except (UnicodeError, ValueError, RecursionError):
        raise ConfigurationError("invalid_json") from None


def _key(value: object) -> bool:
    if not isinstance(value, str) or not _TOKEN.fullmatch(value):
        return False
    try:
        raw = base64.urlsafe_b64decode(value + "=")
        return len(raw) == 32 and base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") == value
    except (ValueError, UnicodeError):
        return False


def _hostname(value: object) -> bool:
    return (
        isinstance(value, str) and 1 <= len(value) <= 253 and value.isascii()
        and all(_HOST_LABEL.fullmatch(label) for label in value.split("."))
    )


def _target(value: object) -> bool:
    if not isinstance(value, str) or len(value) > 300:
        return False
    try:
        parsed = urlsplit("//" + value)
        if parsed.username is not None or parsed.password is not None or parsed.path or parsed.query or parsed.fragment:
            return False
        if parsed.port is None or not 1 <= parsed.port <= 65535 or not parsed.hostname:
            return False
        try:
            ipaddress.ip_address(parsed.hostname)
        except ValueError:
            if not _hostname(parsed.hostname):
                return False
        return not any(character.isspace() for character in value)
    except ValueError:
        return False


@dataclass(frozen=True)
class NodeSettings:
    backend_origin: str
    node_id: str
    node_token: str = field(repr=False)
    reality_private_key: str = field(repr=False)
    reality_server_name: str
    reality_short_id: str
    reality_target: str
    catalog_digest: str
    listen_port: int = 443
    listen_address: str = "0.0.0.0"

    def __post_init__(self) -> None:
        try:
            parsed = urlsplit(self.backend_origin)
            valid_origin = (
                isinstance(self.backend_origin, str) and self.backend_origin.isascii()
                and self.backend_origin.startswith("https://")
                and parsed.scheme == "https" and bool(parsed.hostname)
                and parsed.username is None and parsed.password is None
                and parsed.path in ("", "/") and not parsed.query and not parsed.fragment
                and all(33 <= ord(character) <= 126 for character in self.backend_origin)
                and not parsed.netloc.endswith(":")
                and (parsed.port is None or 1 <= parsed.port <= 65535)
            )
            if valid_origin:
                try:
                    ipaddress.ip_address(parsed.hostname)
                except ValueError:
                    valid_origin = bool(_hostname(parsed.hostname))
        except (TypeError, AttributeError, ValueError):
            valid_origin = False
        if not valid_origin:
            raise ConfigurationError("invalid_backend_origin")
        if not isinstance(self.node_id, str) or not _NODE_ID.fullmatch(self.node_id):
            raise ConfigurationError("invalid_node_id")
        if not _key(self.node_token):
            raise ConfigurationError("invalid_node_token")
        if not _key(self.reality_private_key):
            raise ConfigurationError("invalid_reality_key")
        if not _hostname(self.reality_server_name):
            raise ConfigurationError("invalid_reality_server_name")
        if not isinstance(self.reality_short_id, str) or not re.fullmatch(r"(?:[0-9a-f]{2}){1,8}", self.reality_short_id):
            raise ConfigurationError("invalid_reality_short_id")
        if not _target(self.reality_target):
            raise ConfigurationError("invalid_reality_target")
        if not isinstance(self.catalog_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", self.catalog_digest):
            raise ConfigurationError("invalid_catalog_digest")
        if type(self.listen_port) is not int or not 1 <= self.listen_port <= 65535:
            raise ConfigurationError("invalid_listen_port")
        try:
            if not isinstance(self.listen_address, str) or "%" in self.listen_address:
                raise ValueError
            ipaddress.ip_address(self.listen_address)
        except ValueError:
            raise ConfigurationError("invalid_listen_address") from None


def load_settings(path: str | Path) -> NodeSettings:
    """Read a regular, non-symlink, owner-only 0600 JSON configuration."""
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.geteuid():
            raise ConfigurationError("unsafe_settings_permissions")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            document = strict_json(stream.read(MAX_BODY_BYTES + 1))
    finally:
        os.close(descriptor)
    fields = {
        "backend_origin", "node_id", "node_token", "reality_private_key",
        "reality_server_name", "reality_short_id", "reality_target",
        "catalog_digest",
    }
    if not isinstance(document, dict) or not fields <= document.keys() or document.keys() - fields - {"listen_port", "listen_address"}:
        raise ConfigurationError("invalid_settings_fields")
    return NodeSettings(**document)


def validate_clients(clients: object) -> list[dict[str, str]]:
    if not isinstance(clients, list) or len(clients) > MAX_CLIENTS:
        raise ConfigurationError("invalid_clients")
    result = []
    seen = set()
    for client in clients:
        if not isinstance(client, dict) or set(client) != {"id", "flow"} or client["flow"] != FLOW:
            raise ConfigurationError("invalid_client_fields")
        identity = client["id"]
        try:
            parsed = uuid.UUID(identity) if isinstance(identity, str) else None
        except ValueError:
            parsed = None
        if parsed is None or parsed.version != 4 or str(parsed) != identity or identity in seen:
            raise ConfigurationError("invalid_client_id")
        seen.add(identity)
        result.append({"id": identity, "flow": FLOW})
    return sorted(result, key=lambda client: client["id"])


# Explicit CIDRs keep startup independent of geoip.dat downloads. Both literal
# private IPs and names resolving to these ranges must be rejected by routing.
PRIVATE_NETWORKS = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128",
    "64:ff9b:1::/48", "100::/64", "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8",
]


def compile_server_config(settings: NodeSettings, clients: object) -> dict:
    """Compile VLESS + REALITY + Vision, without an unauthenticated fallback."""
    validated = validate_clients(clients)
    return {
        "log": {"loglevel": "warning", "access": "none", "error": "none"},
        "inbounds": [{
            "tag": "arivpn-vless", "listen": settings.listen_address,
            "port": settings.listen_port, "protocol": "vless",
            "settings": {"clients": validated, "decryption": "none"},
            "streamSettings": {
                "network": "raw", "security": "reality",
                "realitySettings": {
                    "show": False, "target": settings.reality_target, "xver": 0,
                    "serverNames": [settings.reality_server_name],
                    "privateKey": settings.reality_private_key,
                    "shortIds": [settings.reality_short_id],
                },
            },
        }],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {}, "streamSettings": {"sockopt": {"domainStrategy": "UseIP"}}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "routing": {
            "domainStrategy": "IPOnDemand",
            "rules": [{"type": "field", "ruleTag": "block-private", "ip": PRIVATE_NETWORKS.copy(), "outboundTag": "block"}],
        },
    }
