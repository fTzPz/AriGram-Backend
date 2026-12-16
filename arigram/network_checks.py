"""Publish recent operator-verified checks for the exact deployed node revision."""

from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, TypeAdapter

from arigram.catalog import NodeId, SecretDigest
from arigram.vpn_profiles import VlessNode, configuration_digest

ORBIT_ACCEPT = "application/vnd.arivpn.orbit+json"
SERVICES_ACCEPT = "application/vnd.arivpn.orbit.services+json"
STREAM_ACCEPT = "application/vnd.arivpn.orbit.streaming+json"
GAMES_ACCEPT = "application/vnd.arivpn.orbit.games+json"
GAME_SCENARIOS = frozenset({"minecraft", "microsoft"})
SERVICE_SCENARIOS = frozenset({"chatgpt", "tiktok", "discord", "telegram"})
MAX_AGE = 7 * 86400
MAX_FILE_BYTES = 2 * 1024 * 1024
Network = Literal["wifi", "t2_mobile", "mts_mobile", "beeline_mobile", "megafon_mobile", "yota_mobile", "other_mobile"]
Scenario = Literal["access", "youtube", "messengers", "fast", "gaming", "chatgpt", "tiktok", "discord", "telegram", "minecraft", "microsoft", "streaming"]


class Observation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    node_id: NodeId
    revision: SecretDigest
    network: Network
    scenario: Scenario
    observed_at: Annotated[StrictInt, Field(ge=1)]
    passed: StrictBool


def wants_orbit(accept: str) -> bool:
    return bool({ORBIT_ACCEPT, SERVICES_ACCEPT, GAMES_ACCEPT, STREAM_ACCEPT} & {part.strip().lower() for part in accept.split(",")})


def wants_services(accept: str) -> bool:
    return bool({SERVICES_ACCEPT, GAMES_ACCEPT, STREAM_ACCEPT} & {part.strip().lower() for part in accept.split(",")})


def wants_games(accept: str) -> bool:
    return bool({GAMES_ACCEPT, STREAM_ACCEPT} & {part.strip().lower() for part in accept.split(",")})


def wants_streaming(accept: str) -> bool:
    return STREAM_ACCEPT in {part.strip().lower() for part in accept.split(",")}


class NetworkChecks:
    def __init__(self, path: str | None):
        self.observations: dict[tuple[str, str], dict[tuple[Network, Scenario], Observation]] = {}
        if not path:
            return
        try:
            with Path(path).open("rb") as stream:
                body = stream.read(MAX_FILE_BYTES + 1)
            if len(body) > MAX_FILE_BYTES:
                raise ValueError
            records = TypeAdapter(Annotated[list[Observation], Field(max_length=8192)]).validate_json(body)
        except (OSError, ValueError):
            raise ValueError("Invalid AriVPN network checks file") from None
        for record in records:
            node = self.observations.setdefault((record.node_id, record.revision), {})
            key = (record.network, record.scenario)
            previous = node.get(key)
            # At the same timestamp prefer a failure over a passing report.
            if previous is None or record.observed_at > previous.observed_at or (
                    record.observed_at == previous.observed_at and not record.passed):
                node[key] = record

    def for_node(self, node: VlessNode, now: int, *, services: bool = False, games: bool = False, streaming: bool = False) -> tuple[dict[str, list[str]], int]:
        report: dict[str, list[str]] = {}
        expires_at = 0
        latest = self.observations.get((node.id, configuration_digest(node)), {})
        for (network, scenario), record in sorted(latest.items()):
            if scenario == "streaming" and not streaming:
                continue
            if scenario in GAME_SCENARIOS and not (games or streaming):
                continue
            if scenario in SERVICE_SCENARIOS and not (services or games or streaming):
                continue
            if record.passed and now - MAX_AGE < record.observed_at <= now:
                report.setdefault(network, []).append(scenario)
                deadline = record.observed_at + MAX_AGE
                expires_at = min(expires_at, deadline) if expires_at else deadline
        return report, expires_at

    def manifest(self, manifest: dict, nodes: dict[str, VlessNode], now: int, *, services: bool = False, games: bool = False, streaming: bool = False) -> dict:
        servers = []
        for entry in manifest["servers"]:
            checks, checks_until = self.for_node(nodes[entry["id"]], now, services=services, games=games, streaming=streaming)
            servers.append({**entry, "checks": checks, "checks_until": checks_until})
        return {**manifest, "version": 5 if streaming else 4 if games else 3 if services else 2, "servers": servers}
