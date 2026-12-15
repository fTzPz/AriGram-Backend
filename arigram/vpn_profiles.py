"""Validated public node settings and user-authorized subscription formats."""

import base64
import hashlib
import ipaddress
import json
import unicodedata
from typing import Annotated, Literal
from urllib.parse import quote, urlencode

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StringConstraints, field_validator

from arigram.catalog import DOMAIN_PATTERN, NodeId, SecretDigest


class VlessNode(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    id: NodeId
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
    country: Annotated[str, StringConstraints(pattern=r"^[A-Z]{2}$")]
    tier: Literal["FREE", "PREMIUM"]
    host: Annotated[str, StringConstraints(min_length=1, max_length=253)]
    port: Annotated[StrictInt, Field(ge=1, le=65535)]
    server_name: Annotated[str, StringConstraints(min_length=1, max_length=253)]
    public_key: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{43}$")]
    short_id: Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{2,16}$")]
    token_digest: SecretDigest

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        # Match native clients: an 80-unit UTF-16 label and no invisible format controls.
        if (len(value.encode("utf-16-le", errors="surrogatepass")) // 2 > 80
                or any(ord(character) < 32 or ord(character) == 127
                       or unicodedata.category(character) in ("Cf", "Cs") for character in value)):
            raise ValueError("Node name contains unsupported characters or exceeds client length")
        return value

    @field_validator("host")
    @classmethod
    def valid_host(cls, value: str) -> str:
        if "%" in value:
            raise ValueError("Scoped addresses are unsupported")
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            value = value.lower()
            if not DOMAIN_PATTERN.fullmatch(value):
                raise ValueError("Expected an IP address or DNS hostname") from None
            return value

    @field_validator("server_name")
    @classmethod
    def valid_server_name(cls, value: str) -> str:
        value = value.lower()
        if not DOMAIN_PATTERN.fullmatch(value):
            raise ValueError("Expected a DNS server name")
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return value
        raise ValueError("The server name must be a DNS name")

    @field_validator("public_key")
    @classmethod
    def valid_public_key(cls, value: str) -> str:
        decoded = base64.urlsafe_b64decode(value + "=")
        if (len(decoded) != 32 or decoded == bytes(32)
                or base64.urlsafe_b64encode(decoded).decode().rstrip("=") != value):
            raise ValueError("Expected a canonical X25519 public key")
        return value

    @field_validator("short_id")
    @classmethod
    def valid_short_id(cls, value: str) -> str:
        if len(value) % 2:
            raise ValueError("The short ID must encode whole bytes")
        return value

    def public_settings(self) -> dict:
        return self.model_dump(exclude={"token_digest"})


def configuration_digest(node: VlessNode) -> str:
    settings = node.model_dump(include={"id", "host", "port", "server_name", "public_key", "short_id"})
    return hashlib.sha256(json.dumps(settings, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def vless_uri(node: VlessNode, credential: str) -> str:
    host = f"[{node.host}]" if ":" in node.host else node.host
    query = urlencode({
        "type": "tcp", "security": "reality", "pbk": node.public_key,
        "sni": node.server_name, "sid": node.short_id, "fp": "chrome",
        "flow": "xtls-rprx-vision", "encryption": "none",
    })
    return f"vless://{credential}@{host}:{node.port}?{query}#{quote(node.name, safe='')}"


def subscription_text(servers: list[dict], *, plain: bool = False) -> str:
    # Common VLESS subscription form: Base64-encoded UTF-8 URI lines. This is
    # encoding, not encryption; callers must treat the result as a credential.
    lines = "".join(server["uri"] + "\n" for server in servers)
    return lines if plain else base64.b64encode(lines.encode()).decode()
