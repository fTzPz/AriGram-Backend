import hmac
import ipaddress
import re
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StringConstraints, TypeAdapter, field_validator

from arigram.store import Store, digest

NodeId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,31}$")]
SecretDigest = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]
Pool = Literal["EUROPE", "MOBILE", "AMERICAS", "ASIA_PACIFIC"]
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")
DOMAIN_PATTERN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
HEALTH_TTL_SECONDS = 120


class Node(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: NodeId
    pool: Pool
    country: Annotated[str, StringConstraints(pattern=r"^[A-Z]{2}$")]
    host: Annotated[str, StringConstraints(min_length=1, max_length=253)]
    port: Annotated[StrictInt, Field(ge=1, le=65535)]
    tier: Literal["FREE", "PREMIUM"]
    token_digest: SecretDigest

    @field_validator("host")
    @classmethod
    def validate_host(cls, value: str) -> str:
        if "%" in value:
            raise ValueError("Scoped IP addresses are not valid server endpoints")
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            value = value.lower()
            if not DOMAIN_PATTERN.fullmatch(value):
                raise ValueError("Expected an IP address or DNS name") from None
            return value

    @property
    def generation(self) -> str:
        return digest(f"{self.host}|{self.port}|{self.token_digest}")


class Report(BaseModel):
    model_config = ConfigDict(extra="forbid")

    observed_at: Annotated[StrictInt, Field(ge=0, le=2**63 - 1)]
    ready: StrictBool
    load_percent: Annotated[StrictInt, Field(ge=0, le=100)]


class Catalog:
    def __init__(self, path: str | None):
        if path:
            with Path(path).open("rb") as file:
                data = file.read(1_048_577)
            if len(data) > 1_048_576:
                raise ValueError("AriVPN catalog exceeds 1 MiB")
            nodes = TypeAdapter(Annotated[list[Node], Field(max_length=1000)]).validate_json(data)
        else:
            nodes = []
        self.nodes = {node.id: node for node in nodes}
        if len(self.nodes) != len(nodes):
            raise ValueError("AriVPN node IDs must be unique")

    def authenticate(self, node_id: NodeId, authorization: str) -> Node | None:
        node = self.nodes.get(node_id)
        scheme, _, secret = authorization.partition(" ")
        if not node or scheme.lower() != "bearer" or not TOKEN_PATTERN.fullmatch(secret):
            return None
        return node if hmac.compare_digest(digest(secret), node.token_digest) else None

    def record(self, store: Store, node: Node, report: Report, now: int) -> bool:
        if not now - HEALTH_TTL_SECONDS < report.observed_at <= now + 10:
            return False
        with store.transaction(write=True) as db:
            change = db.execute(
                """INSERT INTO vpn_health VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT (node_id) DO UPDATE SET
                       generation = excluded.generation,
                       observed_at = excluded.observed_at,
                       ready = excluded.ready,
                       load_percent = excluded.load_percent
                   WHERE excluded.generation <> vpn_health.generation
                      OR excluded.observed_at > vpn_health.observed_at""",
                (node.id, node.generation, report.observed_at, int(report.ready), report.load_percent),
            )
            return bool(change.rowcount)

    def list(self, store: Store, now: int, *, pool: Pool | None = None, premium: bool = False, control: bool = False):
        with store.transaction() as db:
            checks = {row["node_id"]: row for row in db.execute("SELECT * FROM vpn_health")}
        result = []
        for node in self.nodes.values():
            if (pool and node.pool != pool) or (not premium and not control and node.tier != "FREE"):
                continue
            check = checks.get(node.id)
            fresh = check and check["generation"] == node.generation and check["observed_at"] > now - HEALTH_TTL_SECONDS
            state = ("READY" if check["ready"] else "DOWN") if fresh else "UNKNOWN"
            if state == "READY" or control:
                result.append({
                    **node.model_dump(exclude={"token_digest"}),
                    "state": state,
                    "observed_at": check["observed_at"] if fresh else None,
                    "load_percent": check["load_percent"] if fresh else None,
                })
        return result
