"""Prepare private enrollment and Ansible inventory for explicitly authorized own hosts."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import shutil

from vpn.xray.config import strict_json
from vpn.xray.enroll import create_enrollment, write_enrollment
from arigram.config import https_origin

LOCATIONS = {
    "DE": "Frankfurt", "NL": "Amsterdam", "FI": "Helsinki",
    "PL": "Warsaw", "GB": "London", "JP": "Tokyo", "SG": "Singapore",
    "FR": "Paris", "SE": "Stockholm", "MK": "Skopje", "US": "New York",
}
FIELDS = {"country", "host", "ssh_host", "server_name", "target", "tier"}


def public_host(value: str) -> str:
    if not isinstance(value, str) or not value.isascii() or not 1 <= len(value) <= 253:
        raise ValueError("invalid_host")
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        if not re.fullmatch(r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", value):
            raise ValueError("invalid_host") from None
        if value.lower().endswith((".example", ".test", ".invalid", ".localhost", ".local")):
            raise ValueError("placeholder_host")
        return value.lower()
    if not addr.is_global or addr.is_multicast or addr.is_reserved or "%" in value:
        raise ValueError("nonpublic_host")
    return str(addr)


def prepare(document: dict, output: Path, *, authorized: bool) -> int:
    if not authorized:
        raise ValueError("authorization_required")
    if not isinstance(document, dict) or set(document) != {"backend_origin", "nodes"}:
        raise ValueError("invalid_input")
    origin = https_origin(document["backend_origin"])
    public_host(origin.removeprefix("https://").split(":")[0])
    rows = document["nodes"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= len(LOCATIONS):
        raise ValueError("invalid_node_count")
    planned = []
    countries, endpoints, ssh_hosts = set(), set(), set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != FIELDS:
            raise ValueError("invalid_node_fields")
        country = row["country"]
        if country not in LOCATIONS or country in countries:
            raise ValueError("unknown_or_duplicate_location")
        host, ssh_host = public_host(row["host"]), public_host(row["ssh_host"])
        if host in endpoints or ssh_host in ssh_hosts:
            raise ValueError("duplicate_host")
        countries.add(country); endpoints.add(host); ssh_hosts.add(ssh_host)
        node_id = "arinode-" + country.lower() + "-001"
        settings, node = create_enrollment(node_id=node_id, name="AriVPN " + country + " / " + LOCATIONS[country],
                                           country=country, tier=row["tier"], host=host, port=443,
                                           backend_origin=origin, server_name=row["server_name"], target=row["target"])
        planned.append((settings, node, ssh_host))
    output = output.absolute()
    parent = output.parent
    info = parent.stat()
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700 or parent.is_symlink():
        raise ValueError("private_parent_required")
    # Exclusive directory creation prevents replacement of a previous enrollment.
    output.mkdir(mode=0o700, exist_ok=False)
    try:
        hosts, catalog = {}, []
        for settings, node, ssh_host in planned:
            write_enrollment(output / node.id, settings, node)
            catalog.append(node.model_dump())
            hosts[node.id] = {"ansible_host": ssh_host, "arivpn_xray_node_id": node.id,
                              "arivpn_xray_node_config_src": str(output / node.id / "node.json")}
        documents = {
            "catalog.json": catalog,
            "inventory.json": {"all": {"children": {"arivpn_xray": {"hosts": hosts}}}},
        }
        for name, value in documents.items():
            fd = os.open(output / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                os.fchmod(stream.fileno(), 0o600)
                json.dump(value, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
        return len(planned)
    except BaseException:
        shutil.rmtree(output)
        raise


def check_first_node(document, current):
    """Stop before generating keys where an existing endpoint needs recovery."""
    from pydantic import TypeAdapter
    from arigram.vpn_profiles import VlessNode
    rows = document["nodes"]
    if not isinstance(rows, list) or len(rows) != 1 or rows[0]["tier"] != "FREE":
        raise ValueError("one_free_node_required")
    row = rows[0]
    address = public_host(row["host"])
    label = "arinode-" + row["country"].lower() + "-001"
    for node in TypeAdapter(list[VlessNode]).validate_python(current):
        if node.id == label or node.host.lower() == address or node.country == row["country"]:
            raise ValueError("check_existing_node_first")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="Private JSON with real authorized hosts")
    parser.add_argument("--output", type=Path, required=True, help="New directory under an owner-only directory")
    parser.add_argument("--authorized-hosts", action="store_true")
    parser.add_argument("--first-node", action="store_true", help="Require a single free node and check the existing catalog")
    parser.add_argument("--current-catalog", type=Path, help="Local copy of ARIGRAM_VPN_ACCESS_NODES")
    args = parser.parse_args()
    try:
        fd = os.open(args.input, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
                raise ValueError("private_input_required")
            document = strict_json(stream.read(1048577))
        if args.first_node or args.current_catalog:
            if not (args.current_catalog and args.first_node):
                raise ValueError("Both --first-node and --current-catalog are required")
            with os.fdopen(os.open(args.current_catalog, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
                info = os.fstat(f.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o600):
                    raise ValueError("private_catalog_required")
                current = strict_json(f.read(1048577))
            check_first_node(document, current)
        count = prepare(document, args.output, authorized=args.authorized_hosts)
        print(json.dumps({"status": "ENROLLMENT_PREPARED", "nodes": count, "deployed": False, "subscription_ready": False}))
        return 0
    except (OSError, ValueError, TypeError, KeyError):
        print(json.dumps({"status": "BLOCKED", "code": "CHECK_PRIVATE_INPUT_AND_AUTHORIZED_HOSTS"}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
