"""Device-scoped managed VPN grants, expiring subscriptions and node leases."""

import hashlib
import hmac
import json
import re
import secrets
import uuid
from typing import Annotated, Literal

from cryptography.fernet import Fernet, InvalidToken
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StringConstraints, TypeAdapter, ValidationError

from arigram.config import https_origin
from arigram.store import Store, digest
from arigram.subscriptions import status_in_transaction
from arigram import vpn_billing
from arigram.vpn_profiles import VlessNode, configuration_digest, vless_uri

GRANT_SECONDS = 30 * 86400
LEASE_SECONDS = 90
ACK_SECONDS = 120
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")
DeviceId = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{32}$")]


class DeviceName(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64,
                                         pattern=r"^[^\x00-\x1f\x7f]+$")]


class DeviceInput(DeviceName):
    platform: Literal["android", "windows", "other"]


class NodeAck(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    revision: Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]
    lease_id: Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{32}$")]
    expires_at: Annotated[StrictInt, Field(ge=0, le=253402300799)]
    ready: StrictBool


class Unavailable(ValueError):
    pass


class DeviceNotFound(ValueError):
    pass


class LinkExists(ValueError):
    pass


class DeviceLimit(ValueError):
    pass


class InvalidSubscription(ValueError):
    pass


def device_limit(account: dict) -> int | None:
    """Tariff quota, independent of expiring credentials and node leases."""
    if account["role"] == "FOUNDER":
        return None
    return max(3 if account["plan"] == "PREMIUM" else 1, account.get("vpn_profile_limit", 0))


class ManagedVPN:
    def __init__(self, store: Store, nodes_json: str | None, credential_key: str | None,
                 origin: str | None, founder_id: int | None):
        self.store = store
        self.founder_id = founder_id
        try:
            if nodes_json and len(nodes_json.encode()) > 1_048_576:
                raise ValueError
            nodes = TypeAdapter(Annotated[list[VlessNode], Field(max_length=512)]).validate_json(nodes_json or "[]")
            self.nodes = {node.id: node for node in nodes}
            if len(self.nodes) != len(nodes):
                raise ValueError
        except (ValueError, ValidationError):
            raise ValueError("Invalid managed VPN node configuration") from None
        self.cipher = None
        self.origin = None
        if self.nodes:
            try:
                if not credential_key:
                    raise ValueError
                self.cipher = Fernet(credential_key.encode("ascii"))
                self.origin = https_origin(origin or "")
            except (ValueError, UnicodeError):
                raise ValueError("Managed VPN requires a valid credential key and public HTTPS origin") from None

    def require_configured(self):
        if not self.nodes or self.cipher is None or self.origin is None:
            raise Unavailable("Managed VPN nodes are not configured")

    def authenticate(self, node_id: str, authorization: str) -> VlessNode | None:
        node = self.nodes.get(node_id)
        scheme, _, token = authorization.partition(" ")
        if node is None or scheme.lower() != "bearer" or not TOKEN_PATTERN.fullmatch(token):
            return None
        return node if hmac.compare_digest(digest(token), node.token_digest) else None

    def _account(self, user_id: int, now: int, db=None) -> dict:
        if db is None:
            with self.store.transaction() as connection:
                return self._account(user_id, now, connection)
        account = status_in_transaction(db, user_id, self.founder_id, now, include_trial=False)
        purchased = vpn_billing.entitlement(db, user_id, now)
        return {**account, "vpn_active": purchased["active"],
                "vpn_profile_limit": purchased["profile_limit"], "vpn_transition_at": purchased["transition_at"]}

    @staticmethod
    def _allowed(node: VlessNode, account: dict) -> bool:
        return node.tier == "FREE" or account["plan"] in ("PREMIUM", "LIFETIME_PREMIUM") or account.get("vpn_active", False)

    @staticmethod
    def _owned(db, user_id: int, device_id: str):
        row = db.execute("SELECT * FROM vpn_access_devices WHERE id = ? AND telegram_id = ?",
                         (device_id, user_id)).fetchone()
        if row is None:
            raise DeviceNotFound
        return row

    @staticmethod
    def _eligible_device_ids(db, user_id: int, account: dict) -> set[str]:
        limit = device_limit(account)
        # SQLite LIMIT -1 returns every matching, non-revoked profile.
        return {row["id"] for row in db.execute(
            """SELECT id FROM vpn_access_devices WHERE telegram_id = ? AND revoked_at IS NULL
               ORDER BY created_at, id LIMIT ?""", (user_id, -1 if limit is None else limit),
        )}

    def _credential(self, db, device_id: str, node_id: str) -> str:
        row = db.execute("SELECT ciphertext FROM vpn_access_credentials WHERE device_id = ? AND node_id = ?",
                         (device_id, node_id)).fetchone()
        if row is None:
            credential = str(uuid.uuid4())
            payload = json.dumps({"device_id": device_id, "node_id": node_id, "id": credential}).encode()
            db.execute("INSERT INTO vpn_access_credentials (device_id, node_id, ciphertext) VALUES (?, ?, ?)",
                       (device_id, node_id, self.cipher.encrypt(payload)))
            return credential
        try:
            data = json.loads(self.cipher.decrypt(row["ciphertext"]))
            credential = str(uuid.UUID(data["id"]))
            if (data["device_id"] != device_id or data["node_id"] != node_id
                    or uuid.UUID(credential).version != 4):
                raise ValueError
            return credential
        except (InvalidToken, ValueError, KeyError, TypeError):
            raise Unavailable("Managed VPN credentials could not be read") from None

    def _desired(self, db, node: VlessNode, now: int, check_budget=None):
        rows = db.execute(
            """SELECT d.*, s.expires_at AS grant_expires_at FROM vpn_access_devices d
               LEFT JOIN vpn_access_subscriptions s ON s.device_id = d.id
               WHERE d.revoked_at IS NULL ORDER BY d.telegram_id, d.created_at, d.id""",
        ).fetchall()
        accounts = {}
        positions = {}
        members = []
        expires_at = now + LEASE_SECONDS
        for row in rows:
            if check_budget is not None:
                check_budget()
            user_id = row["telegram_id"]
            if user_id not in accounts:
                accounts[user_id] = self._account(user_id, now, db)
                positions[user_id] = 0
            positions[user_id] += 1
            account = accounts[user_id]
            limit = device_limit(account)
            if ((limit is not None and positions[user_id] > limit) or not row["grant_expires_at"]
                    or row["grant_expires_at"] <= now or not self._allowed(node, account)):
                continue
            members.append((row["id"], self._credential(db, row["id"], node.id)))
            expires_at = min(expires_at, row["grant_expires_at"])
            # A Premium expiry can remove devices even from a Free node when
            # the account's three-device quota drops to one.
            if account["plan"] == "PREMIUM":
                expires_at = min(expires_at, account["expires_at"])
            if account.get("vpn_active"):
                expires_at = min(expires_at, account["vpn_transition_at"])
        if check_budget is not None:
            check_budget()
        clients = sorted(({"id": credential, "flow": "xtls-rprx-vision"} for _, credential in members),
                         key=lambda client: client["id"])
        canonical = {"configuration_digest": configuration_digest(node), "clients": clients}
        revision = hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        return revision, clients, dict(members), expires_at

    @staticmethod
    def _ready(db, node_id: str, revision: str, now: int) -> bool:
        row = db.execute("SELECT * FROM vpn_access_leases WHERE node_id = ?", (node_id,)).fetchone()
        return bool(row and row["revision"] == revision and row["ack_revision"] == revision
                    and row["expires_at"] > now and row["ack_expires_at"] is not None
                    and row["ack_expires_at"] > now and row["ack_ready"] and row["ack_at"] is not None
                    and now - ACK_SECONDS < row["ack_at"] <= now)

    def _metadata(self, db, row, now: int, desired: dict, access=None) -> dict:
        grant = db.execute(
            """SELECT s.expires_at, s.token_digest, n.expires_at AS native_expires_at, n.has_subscription_link
               FROM vpn_access_subscriptions s LEFT JOIN vpn_native_subscriptions n ON n.device_id = s.device_id
               WHERE s.device_id = ?""",
            (row["id"],),
        ).fetchone()
        if access is None:
            account = self._account(row["telegram_id"], now, db)
            access = (self._eligible_device_ids(db, row["telegram_id"], account),
                      any(self._allowed(node, account) for node in self.nodes.values()))
        eligible_devices, plan_available = access
        can_issue_link = row["revoked_at"] is None and row["id"] in eligible_devices and plan_available
        ready_nodes = sum(row["id"] in members and self._ready(db, node_id, revision, now)
                          for node_id, (revision, _, members, _) in desired.items())
        if row["revoked_at"] is not None:
            pending = False
            for credential in db.execute("SELECT node_id, last_lease_expires_at FROM vpn_access_credentials WHERE device_id = ?",
                                         (row["id"],)):
                if credential["last_lease_expires_at"] <= now:
                    continue
                target = desired.get(credential["node_id"])
                if not target or not self._ready(db, credential["node_id"], target[0], now):
                    pending = True
            state = "revocation_pending" if pending else "revoked"
        elif grant and grant["expires_at"] <= now:
            state = "expired"
        elif row["id"] not in eligible_devices:
            state = "quota_limited"
        elif not plan_available:
            state = "plan_unavailable"
        else:
            state = "ready" if ready_nodes else "pending"
        return {"id": row["id"], "name": row["name"], "platform": row["platform"],
                "created_at": row["created_at"], "state": state, "ready_nodes": ready_nodes,
                "subscription_expires_at": grant["expires_at"] if grant else None,
                "native_subscription_expires_at": grant["native_expires_at"] if grant else None,
                "has_subscription_link": bool(grant and not grant["token_digest"].startswith("pending:") and (grant["native_expires_at"] is None or grant["has_subscription_link"])),
                "can_issue_link": can_issue_link}

    def list_devices(self, user_id: int, now: int) -> dict:
        self.require_configured()
        with self.store.transaction(write=True) as db:
            desired = {node.id: self._desired(db, node, now) for node in self.nodes.values()}
            account = self._account(user_id, now, db)
            access = (self._eligible_device_ids(db, user_id, account),
                      any(self._allowed(node, account) for node in self.nodes.values()))
            rows = db.execute("SELECT * FROM vpn_access_devices WHERE telegram_id = ? ORDER BY created_at, id",
                              (user_id,)).fetchall()
            return {"configured": True, "limit": device_limit(account),
                    "purchase_entitlement": vpn_billing.entitlement(db, user_id, now),
                    "devices": [self._metadata(db, row, now, desired, access) for row in rows]}

    def purchase_ready(self, db, now: int, check_budget=None) -> bool:
        """Only a configured node with an ACK of the current membership can sell access."""
        if not self.nodes or self.cipher is None or self.origin is None:
            return False
        for node in self.nodes.values():
            if check_budget is not None:
                check_budget()
            revision = self._desired(db, node, now, check_budget)[0]
            if self._ready(db, node.id, revision, now):
                return True
        return False

    def purchase_state(self, db, user_id: int, now: int) -> str:
        """Report application separately from the durable provider payment."""
        purchased = vpn_billing.entitlement(db, user_id, now)
        if not purchased["active"]:
            return "scheduled" if purchased["next_starts_at"] else "inactive"
        if not self.nodes or self.cipher is None or self.origin is None:
            return "unconfigured"
        rows = db.execute("SELECT * FROM vpn_access_devices WHERE telegram_id = ? AND revoked_at IS NULL",
                          (user_id,)).fetchall()
        if not rows:
            return "awaiting_device"
        try:
            desired = {node.id: self._desired(db, node, now) for node in self.nodes.values()}
            states = [self._metadata(db, row, now, desired) for row in rows]
        except Unavailable:
            return "failed"
        if any(state["state"] == "ready" for state in states):
            return "ready"
        if not any(state["subscription_expires_at"] and state["subscription_expires_at"] > now
                   for state in states):
            return "awaiting_link"
        for node_id, (revision, _, _, _) in desired.items():
            if db.execute(
                """SELECT 1 FROM vpn_access_leases WHERE node_id = ? AND revision = ? AND ack_revision = ?
                   AND ack_ready = 0 AND ack_at > ? AND ack_expires_at > ?""",
                (node_id, revision, revision, now - ACK_SECONDS, now),
            ).fetchone():
                return "failed"
        return "pending"

    def create_device(self, user_id: int, body: DeviceInput, now: int) -> dict:
        self.require_configured()
        with self.store.transaction(write=True) as db:
            account = self._account(user_id, now, db)
            device_id = self._insert_device(db, user_id, body.name, body.platform, now, account)
            row = self._owned(db, user_id, device_id)
            return self._metadata(db, row, now, {})

    def rename_device(self, user_id: int, device_id: str, body: DeviceName) -> dict:
        self.require_configured()
        with self.store.transaction(write=True) as db:
            row = db.execute(
                """UPDATE vpn_access_devices SET name = ?
                   WHERE id = ? AND telegram_id = ? AND revoked_at IS NULL
                   RETURNING id, name""", (body.name, device_id, user_id),
            ).fetchone()
            if row is None:
                raise DeviceNotFound
            return dict(row)

    @staticmethod
    def _insert_device(db, user_id: int, name: str, platform: str, now: int, account: dict) -> str:
        count = db.execute("SELECT COUNT(*) FROM vpn_access_devices WHERE telegram_id = ? AND revoked_at IS NULL",
                           (user_id,)).fetchone()[0]
        limit = device_limit(account)
        if limit is not None and count >= limit:
            raise DeviceLimit
        device_id = uuid.uuid4().hex
        db.execute("INSERT INTO vpn_access_devices VALUES (?, ?, ?, ?, ?, NULL)",
                   (device_id, user_id, name, platform, now))
        return device_id

    @staticmethod
    def _issue_grant(db, device_id: str, now: int) -> tuple[str, int]:
        token = secrets.token_urlsafe(32)
        expires_at = now + GRANT_SECONDS
        db.execute(
            """INSERT INTO vpn_access_subscriptions VALUES (?, ?, ?, ?)
               ON CONFLICT(device_id) DO UPDATE SET token_digest = excluded.token_digest,
               created_at = excluded.created_at, expires_at = excluded.expires_at""",
            (device_id, digest(token), now, expires_at),
        )
        return token, expires_at

    def register_native(self, db, user_id: int, name: str, platform: str, token_digest: str, now: int) -> dict:
        """Register a native credential in the same transaction that consumes its pairing."""
        self.require_configured()
        account = self._account(user_id, now, db)
        if not any(self._allowed(node, account) for node in self.nodes.values()):
            raise Unavailable("No VPN node is available for this plan")
        device_id = self._insert_device(db, user_id, name, platform, now, account)
        _, expires_at = self._issue_grant(db, device_id, now)
        db.execute("INSERT INTO vpn_native_subscriptions (device_id, token_digest, expires_at) VALUES (?, ?, ?)",
                   (device_id, token_digest, expires_at))
        return {"device_id": device_id, "expires_at": expires_at, "state": "pending"}

    def node_status(self, now: int) -> list[dict]:
        """Diagnostic for Control only. Never persist credentials created by the projection."""
        result = []
        with self.store.transaction(write=True) as db:
            db.execute("SAVEPOINT projection")
            for node in self.nodes.values():
                lease = db.execute("SELECT * FROM vpn_access_leases WHERE node_id=?", (node.id,)).fetchone()
                if not lease:
                    phase = "awaiting_lease"
                elif lease["expires_at"] <= now:
                    phase = "expired"
                elif self._desired(db, node, now)[0] != lease["revision"]:
                    phase = "revision_changed"
                elif self._ready(db, node.id, lease["revision"], now):
                    phase = "confirmed"
                elif lease["ack_at"] is None:
                    phase = "awaiting_ack"
                elif not lease["ack_ready"]:
                    phase = "negative_ack"
                else:
                    phase = "stale_ack"
                result.append({"id": node.id, "country": node.country, "tier": node.tier, "phase": phase})
            db.execute("ROLLBACK TO projection")
            db.execute("RELEASE projection")
        return result

    def activate_link(self, user_id: int, device_id: str, now: int) -> dict:
        """Two-phase first activation. A reserved grant has no possible bearer token."""
        self.require_configured()
        with self.store.transaction(write=True) as db:
            row = self._owned(db, user_id, device_id)
            if row["revoked_at"] is not None:
                raise DeviceNotFound
            account = self._account(user_id, now, db)
            if device_id not in self._eligible_device_ids(db, user_id, account):
                raise DeviceLimit
            grant = db.execute("SELECT token_digest, expires_at FROM vpn_access_subscriptions WHERE device_id=?",
                               (device_id,)).fetchone()
            if grant and not grant["token_digest"].startswith("pending:"):
                raise LinkExists
            allowed = [node for node in self.nodes.values() if self._allowed(node, account)]
            if not allowed:
                raise Unavailable("No eligible node")
            if not grant or grant["expires_at"] <= now:
                if not any(self._ready(db, n.id, self._desired(db, n, now)[0], now) for n in allowed):
                    raise Unavailable("Waiting for a confirmed node")
                db.execute("""INSERT INTO vpn_access_subscriptions VALUES (?,?,?,?)
                              ON CONFLICT(device_id) DO UPDATE SET token_digest=excluded.token_digest,
                              created_at=excluded.created_at, expires_at=excluded.expires_at""",
                           (device_id, "pending:" + secrets.token_hex(32), now, now + 600))
                return {"state": "pending", "retry_after": 15}
            desired = {n.id: self._desired(db, n, now) for n in allowed}
            if not self._metadata(db, row, now, desired)["ready_nodes"]:
                return {"state": "pending", "retry_after": 15}
            token, expires_at = self._issue_grant(db, device_id, now)
            return {"url": f"{self.origin}/v1/vpn/sub/{token}", "expires_at": expires_at, "state": "ready"}

    def issue_link(self, user_id: int, device_id: str, now: int, *, reset_profiles: bool = False) -> dict:
        self.require_configured()
        with self.store.transaction(write=True) as db:
            row = self._owned(db, user_id, device_id)
            if row["revoked_at"] is not None:
                raise DeviceNotFound
            account = self._account(user_id, now, db)
            allowed = [node for node in self.nodes.values() if self._allowed(node, account)]
            if not allowed:
                raise Unavailable("No VPN node is available for this plan")
            eligible_ids = self._eligible_device_ids(db, user_id, account)
            if device_id not in eligible_ids:
                raise DeviceLimit
            if reset_profiles:
                # A URL renewal alone leaves downloaded profiles valid. Rotate every
                # node credential, including temporarily offline or removed nodes.
                # Preserve last_lease_expires_at so an immediate revoke still waits
                # for the longest outstanding lease. All writes are atomic.
                ids = db.execute("SELECT node_id FROM vpn_access_credentials WHERE device_id = ?",
                                 (device_id,)).fetchall()
                for item in ids:
                    payload = json.dumps({"device_id": device_id, "node_id": item["node_id"],
                                          "id": str(uuid.uuid4())}).encode()
                    db.execute("UPDATE vpn_access_credentials SET ciphertext = ? WHERE device_id = ? AND node_id = ?",
                               (self.cipher.encrypt(payload), device_id, item["node_id"]))
            token, expires_at = self._issue_grant(db, device_id, now)
            db.execute("UPDATE vpn_native_subscriptions SET has_subscription_link = 1 WHERE device_id = ?", (device_id,))
            desired = {node.id: self._desired(db, node, now) for node in allowed}
            state = self._metadata(db, row, now, desired)["state"]
            return {"url": f"{self.origin}/v1/vpn/sub/{token}", "expires_at": expires_at, "state": state}

    def revoke_device(self, user_id: int, device_id: str, now: int) -> dict:
        self.require_configured()
        with self.store.transaction(write=True) as db:
            self._owned(db, user_id, device_id)
            self._revoke(db, device_id, now)
        return {"state": "revocation_pending"}

    @staticmethod
    def _revoke(db, device_id: str, now: int) -> None:
        db.execute("UPDATE vpn_access_devices SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?", (now, device_id))
        db.execute("DELETE FROM vpn_access_subscriptions WHERE device_id = ?", (device_id,))

    def revoke_native(self, token: str, now: int) -> dict:
        with self.store.transaction(write=True) as db:
            row = self._native_grant(db, token, now)
            self._revoke(db, row["id"], now)
        return {"state": "revocation_pending"}

    def lease(self, node: VlessNode, now: int) -> dict:
        with self.store.transaction(write=True) as db:
            revision, clients, members, expires_at = self._desired(db, node, now)
            lease_id = secrets.token_hex(16)
            db.execute(
                """INSERT INTO vpn_access_leases (node_id, lease_id, revision, expires_at) VALUES (?, ?, ?, ?)
                   ON CONFLICT(node_id) DO UPDATE SET
                   ack_revision = CASE WHEN vpn_access_leases.revision = excluded.revision THEN ack_revision ELSE NULL END,
                   ack_at = CASE WHEN vpn_access_leases.revision = excluded.revision THEN ack_at ELSE NULL END,
                   ack_ready = CASE WHEN vpn_access_leases.revision = excluded.revision THEN ack_ready ELSE 0 END,
                   ack_expires_at = CASE WHEN vpn_access_leases.revision = excluded.revision THEN ack_expires_at ELSE NULL END,
                   lease_id = excluded.lease_id, revision = excluded.revision, expires_at = excluded.expires_at""",
                (node.id, lease_id, revision, expires_at),
            )
            for device_id in members:
                db.execute("UPDATE vpn_access_credentials SET last_lease_expires_at = MAX(last_lease_expires_at, ?) WHERE device_id = ? AND node_id = ?",
                           (expires_at, device_id, node.id))
            return {"version": 1, "node_id": node.id, "configuration_digest": configuration_digest(node),
                    "lease_id": lease_id, "revision": revision, "issued_at": now,
                    "expires_at": expires_at, "clients": clients}

    def acknowledge(self, node: VlessNode, body: NodeAck, now: int) -> bool:
        with self.store.transaction(write=True) as db:
            revision, _, _, _ = self._desired(db, node, now)
            if revision != body.revision:
                return False
            changed = db.execute(
                """UPDATE vpn_access_leases SET ack_revision = ?, ack_at = ?, ack_ready = ?, ack_expires_at = ?
                   WHERE node_id = ? AND lease_id = ? AND revision = ? AND expires_at = ? AND expires_at > ?""",
                (body.revision, now, int(body.ready), body.expires_at,
                 node.id, body.lease_id, body.revision, body.expires_at, now),
            )
            return changed.rowcount == 1

    def subscription(self, token: str, now: int) -> dict:
        self.require_configured()
        if not TOKEN_PATTERN.fullmatch(token):
            raise InvalidSubscription
        with self.store.transaction(write=True) as db:
            row = db.execute(
                """SELECT d.*, s.expires_at AS grant_expires_at FROM vpn_access_subscriptions s
                   JOIN vpn_access_devices d ON d.id = s.device_id
                   WHERE s.token_digest = ? AND s.expires_at > ? AND d.revoked_at IS NULL""",
                (digest(token), now),
            ).fetchone()
            if row is None:
                raise InvalidSubscription
            return self._manifest(db, row, now)

    @staticmethod
    def _native_grant(db, token: str, now: int):
        if not TOKEN_PATTERN.fullmatch(token):
            raise InvalidSubscription
        row = db.execute(
            """SELECT d.id, MIN(s.expires_at, n.expires_at) AS grant_expires_at FROM vpn_native_subscriptions n
               JOIN vpn_access_subscriptions s ON s.device_id = n.device_id
               JOIN vpn_access_devices d ON d.id = n.device_id
               WHERE n.token_digest = ? AND n.expires_at > ? AND s.expires_at > ? AND d.revoked_at IS NULL""",
            (digest(token), now, now),
        ).fetchone()
        if row is None:
            raise InvalidSubscription
        return row

    def native_subscription(self, token: str, now: int) -> dict:
        self.require_configured()
        with self.store.transaction(write=True) as db:
            row = self._native_grant(db, token, now)
            return self._manifest(db, row, now, native=True)

    def _manifest(self, db, row, now: int, *, native: bool = False) -> dict:
        servers = []
        for node in self.nodes.values():
            revision, _, members, _ = self._desired(db, node, now)
            credential = members.get(row["id"])
            if credential and self._ready(db, node.id, revision, now):
                if native:
                    servers.append({**node.public_settings(), "transport": "vless_reality", "uuid": credential,
                                    "fingerprint": "chrome", "flow": "xtls-rprx-vision"})
                else:
                    servers.append({"id": node.id, "name": node.name, "country": node.country,
                                    "tier": node.tier, "transport": "vless_reality", "uri": vless_uri(node, credential)})
        if not servers:
            raise Unavailable("Waiting for confirmed VPN nodes")
        return {"version": 1, "title": "AriVPN", "expires_at": row["grant_expires_at"], "servers": servers}
