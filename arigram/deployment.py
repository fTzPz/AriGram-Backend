"""Local deployment checks. Reports contain status codes, never secret values."""

import argparse
from contextlib import closing
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
import uuid

from cryptography.fernet import Fernet, InvalidToken

from arigram import releases, rub_offers, vpn_billing
from arigram.bot import TestBot
from arigram.catalog import Catalog
from arigram.config import https_origin
from arigram.identity import TelegramIdentity, telegram_id
from arigram.maintenance import open_read_only, verify
from arigram.rub_payments import YooKassa
from arigram.schema import SCHEMA_VERSION, verify_schema
from arigram.vpn_access import ACK_SECONDS, ManagedVPN

CAPABILITIES = {"login", "control", "vpn", "stars_test", "rub_test", "ai"}


def configuration(environ=None) -> dict:
    env = os.environ if environ is None else environ
    errors = []
    available = dict.fromkeys(sorted(CAPABILITIES), False)
    mode = env.get("ARIGRAM_DEPLOYMENT_MODE", "development")
    if mode not in {"development", "pilot"}:
        errors.append("deployment_mode_invalid")
    proxies = env.get("FORWARDED_ALLOW_IPS", "127.0.0.1")
    try:
        networks = [ipaddress.ip_network(item.strip()) for item in proxies.split(",")]
        for version in (4, 6):
            # /0 is the IP-family equivalent of '*'. Collapse first so splitting
            # it into two /1 ranges does not accidentally trust every client.
            ranges = ipaddress.collapse_addresses(network for network in networks if network.version == version)
            if any(network.prefixlen == 0 for network in ranges):
                raise ValueError
    except ValueError:
        errors.append("trusted_proxy_ips_invalid")
    required = sorted(set(filter(None, (item.strip() for item in env.get(
        "ARIGRAM_REQUIRED_CAPABILITIES", "login,control" if mode == "pilot" else ""
    ).split(",")))))
    if set(required) - CAPABILITIES:
        errors.append("required_capability_unknown")
    origin = env.get("ARIGRAM_PUBLIC_ORIGIN")
    if origin:
        try:
            https_origin(origin)
        except ValueError:
            errors.append("public_origin_invalid")
    elif mode == "pilot":
        errors.append("public_origin_required")
    database = Path(env.get("ARIGRAM_DB", "data/arigram.sqlite3"))
    if mode == "pilot" and not database.is_absolute():
        errors.append("database_absolute_path_required")
    client_id = env.get("ARIGRAM_TELEGRAM_CLIENT_ID")
    if client_id:
        try:
            TelegramIdentity(client_id)
            available["login"] = True
        except ValueError:
            errors.append("telegram_client_id_invalid")
    if env.get("ARIGRAM_TELEGRAM_OIDC_CLIENT_SECRET") and not (client_id and origin):
        errors.append("oidc_configuration_incomplete")
    founder = env.get("ARIGRAM_FOUNDER_TELEGRAM_ID")
    if founder:
        try:
            telegram_id(int(founder))
        except (ValueError, TypeError):
            errors.append("founder_id_invalid")
    totp = env.get("ARIGRAM_CONTROL_TOTP_SECRET")
    if totp and not re.fullmatch(r"[A-Z2-7]{32}", totp):
        errors.append("control_secret_invalid")
    available["control"] = bool(founder and totp and not {
        "founder_id_invalid", "control_secret_invalid"
    }.intersection(errors))
    if env.get("ARIGRAM_TEST_BOT_TOKEN"):
        try:
            TestBot(env["ARIGRAM_TEST_BOT_TOKEN"], env.get("ARIGRAM_TEST_WEBHOOK_SECRET", ""),
                    int(env.get("ARIGRAM_TEST_30_DAY_PRICE_XTR", "")), None)
            available["stars_test"] = True
        except (ValueError, TypeError):
            errors.append("stars_test_configuration_invalid")
    elif any(env.get(name) for name in ("ARIGRAM_TEST_WEBHOOK_SECRET", "ARIGRAM_TEST_30_DAY_PRICE_XTR")):
        errors.append("stars_test_configuration_incomplete")
    vpn_test_offer_count = 0
    try:
        offers = vpn_billing.load_offers(env.get("ARIVPN_TEST_OFFERS_JSON"))
        vpn_test_offer_count = len(offers)
        if offers and not available["stars_test"]:
            errors.append("vpn_stars_test_configuration_incomplete")
    except ValueError:
        errors.append("vpn_stars_test_offers_invalid")
    if env.get("ARIGRAM_YOOKASSA_TEST_SHOP_ID"):
        try:
            YooKassa(env["ARIGRAM_YOOKASSA_TEST_SHOP_ID"], env.get("ARIGRAM_YOOKASSA_TEST_SECRET", ""),
                     env.get("ARIGRAM_YOOKASSA_TEST_WEBHOOK_TOKEN", ""),
                     int(env.get("ARIGRAM_YOOKASSA_TEST_30_DAY_PRICE_KOPECKS")
                         or rub_offers.DEFAULT_30_DAY_PRICE_KOPECKS), origin or "")
            available["rub_test"] = True
        except (ValueError, TypeError):
            errors.append("rub_test_configuration_invalid")
    elif any(env.get(name) for name in ("ARIGRAM_YOOKASSA_TEST_SECRET", "ARIGRAM_YOOKASSA_TEST_WEBHOOK_TOKEN")):
        errors.append("rub_test_configuration_incomplete")
    configured_nodes = 0
    try:
        vpn = ManagedVPN(None, env.get("ARIGRAM_VPN_ACCESS_NODES"), env.get("ARIGRAM_VPN_CREDENTIAL_KEY"),
                         origin, None)
        configured_nodes = len(vpn.nodes)
        available["vpn"] = bool(configured_nodes)
        Catalog(env.get("ARIGRAM_VPN_CATALOG"))
    except (ValueError, OSError):
        errors.append("vpn_configuration_invalid")
    available["ai"] = bool(env.get("ARIGRAM_OPENAI_API_KEY"))
    try:
        if int(env.get("ARIGRAM_AI_DAILY_LIMIT", "100")) < 1:
            raise ValueError
    except ValueError:
        errors.append("ai_daily_limit_invalid")
    try:
        releases.load(env.get("ARIGRAM_RELEASES_JSON"))
    except ValueError:
        errors.append("release_manifest_invalid")
    bot_name = env.get("ARIGRAM_PAY_TEST_BOT_USERNAME")
    if bot_name and not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{1,28}[Bb][Oo][Tt]", bot_name):
        errors.append("test_bot_username_invalid")
    if mode == "pilot":
        # A required login/control gate cannot be removed by editing only the
        # optional readiness list. Real payment mode is deliberately unsupported.
        required = sorted(set(required) | {"login", "control"})
        secrets = [env.get(name) for name in (
            "ARIGRAM_CONTROL_TOTP_SECRET", "ARIGRAM_TELEGRAM_OIDC_CLIENT_SECRET", "ARIGRAM_TEST_BOT_TOKEN",
            "ARIGRAM_TEST_WEBHOOK_SECRET", "ARIGRAM_YOOKASSA_TEST_SECRET", "ARIGRAM_YOOKASSA_TEST_WEBHOOK_TOKEN",
            "ARIGRAM_VPN_CREDENTIAL_KEY", "ARIGRAM_OPENAI_API_KEY",
        ) if env.get(name)]
        if len(set(secrets)) != len(secrets):
            errors.append("separate_secrets_required")
    errors.extend(f"required_{name}_unconfigured" for name in required if name in available and not available[name])
    return {"mode": mode, "configuration_valid": not errors, "errors": sorted(set(errors)),
            "required_capabilities": required, "configured_capabilities": available,
            "configured_vpn_nodes": configured_nodes, "configured_vpn_test_offers": vpn_test_offer_count,
            "payments_mode": "test_only"}


def require_startup_configuration(environ=None) -> dict:
    report = configuration(environ)
    if report["mode"] != "development" and not report["configuration_valid"]:
        raise ValueError("AriGram deployment configuration: " + ", ".join(report["errors"]))
    return report


def verify_credentials(db: sqlite3.Connection, credential_key: str | None) -> None:
    rows = db.execute("SELECT device_id, node_id, ciphertext FROM vpn_access_credentials")
    cipher = None
    for device_id, node_id, ciphertext in rows:
        try:
            if cipher is None:
                cipher = Fernet((credential_key or "").encode("ascii"))
            data = json.loads(cipher.decrypt(ciphertext))
            if not isinstance(data, dict) or not isinstance(data.get("id"), str):
                raise ValueError
            if data["device_id"] != device_id or data["node_id"] != node_id or uuid.UUID(data["id"]).version != 4:
                raise ValueError
        except (ValueError, TypeError, KeyError, UnicodeError, InvalidToken):
            raise ValueError("vpn_credentials_unreadable") from None


def database_permissions(path: Path) -> bool:
    info = path.lstat()
    return (stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
            and not path.parent.stat().st_mode & 0o022)


def ready_nodes(db: sqlite3.Connection, node_ids, now: int) -> int:
    ids = set(node_ids)
    return sum(row["node_id"] in ids for row in db.execute(
        """SELECT node_id FROM vpn_access_leases WHERE revision = ack_revision AND expires_at > ?
           AND ack_expires_at > ? AND ack_ready = 1 AND ack_at > ? AND ack_at <= ?""",
        (now, now, now - ACK_SECONDS, now),
    ))


def inspect_database(path: Path, credential_key: str | None, node_ids=(), *, private=False) -> dict:
    try:
        if private and not database_permissions(path):
            return {"database_ready": False, "error": "database_permissions_unsafe"}
        with closing(open_read_only(path)) as db:
            db.row_factory = sqlite3.Row
            verify(db)
            verify_schema(db)
            verify_credentials(db, credential_key)
            count = ready_nodes(db, node_ids, int(time.time()))
        return {"database_ready": True, "schema_version": SCHEMA_VERSION,
                "acknowledged_vpn_nodes": count, "stored_credentials_readable": True}
    except (OSError, sqlite3.Error, ValueError):
        return {"database_ready": False, "error": "database_or_credentials_unavailable"}


def live_readiness(store, configuration_report, node_ids) -> bool:
    if not configuration_report["configuration_valid"]:
        return False
    try:
        if configuration_report["mode"] == "pilot" and not database_permissions(store.path):
            return False
        with store.transaction(write=True) as db:
            verify_schema(db)
            # Confirm write readiness, including the WAL directory, without
            # inserting user records or publishing a probe row.
            db.execute("UPDATE users SET created_at = created_at WHERE 0")
            if "vpn" in configuration_report["required_capabilities"]:
                return ready_nodes(db, node_ids, int(time.time())) > 0
        return True
    except (OSError, sqlite3.Error, ValueError):
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--configuration-only", action="store_true", help="No database is read or created")
    parser.add_argument("--database", type=Path, help="Inspect an existing candidate instead of ARIGRAM_DB")
    args = parser.parse_args()
    report = configuration()
    if not args.configuration_only:
        nodes = []
        if report["configured_capabilities"]["vpn"]:
            nodes = json.loads(os.environ["ARIGRAM_VPN_ACCESS_NODES"])
        report["database"] = inspect_database(
            args.database or Path(os.getenv("ARIGRAM_DB", "data/arigram.sqlite3")),
            os.getenv("ARIGRAM_VPN_CREDENTIAL_KEY"), [node["id"] for node in nodes],
            private=report["mode"] == "pilot",
        )
    report["ready"] = report["configuration_valid"] and (args.configuration_only or report["database"]["database_ready"])
    if not args.configuration_only and "vpn" in report["required_capabilities"]:
        report["ready"] = report["ready"] and report["database"].get("acknowledged_vpn_nodes", 0) > 0
    report["scope"] = "configuration_only" if args.configuration_only else "local_configuration_and_database"
    report["external_services_verified"] = False
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    raise SystemExit(0 if report["ready"] else 1)


if __name__ == "__main__":
    main()
