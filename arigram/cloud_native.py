"""Explicit, device-bound Cloud consent. VPN and Cloud bearers are separate."""

import hashlib
import secrets
from typing import Annotated

from pydantic import BaseModel, ConfigDict, StrictBool, StringConstraints

from arigram import cloud
from arigram.store import Store, digest
from arigram.vpn_access import TOKEN_PATTERN
from arigram.vpn_pairing import ProofDigest, UserCode, peer_digest

REQUEST_TTL = 300
GRANT_TTL = 30 * 24 * 3600
POLL_INTERVAL = 3
MAX_RECENT = 512
MAX_RECENT_PER_PEER = 8
SCOPES = ("settings:read", "settings:write")
GrantId = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{32}$")]


class Start(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    token_digest: ProofDigest


class Inspect(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    code: UserCode


class Approval(Inspect):
    consent: StrictBool


class InvalidAccess(ValueError):
    pass


class InvalidRequest(ValueError):
    pass


class LimitReached(ValueError):
    pass


class DuplicateToken(ValueError):
    pass


def bearer(header: str) -> str:
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not TOKEN_PATTERN.fullmatch(token):
        raise InvalidAccess
    return token


def _native(db, key: str, now: int):
    row = db.execute(
        """SELECT d.id AS device_id, d.telegram_id, d.name, d.platform,
                  MIN(s.expires_at, n.expires_at) AS native_expires_at
           FROM vpn_native_subscriptions n
           JOIN vpn_access_subscriptions s ON s.device_id = n.device_id
           JOIN vpn_access_devices d ON d.id = n.device_id
           WHERE n.token_digest = ? AND n.expires_at > ? AND s.expires_at > ?
             AND d.revoked_at IS NULL""", (key, now, now),
    ).fetchone()
    if row is None:
        raise InvalidAccess
    return row


def _prune(db, now: int) -> None:
    db.execute("DELETE FROM cloud_native_access WHERE expires_at <= ?", (now,))


def _capacity(db, peer: str) -> None:
    counts = db.execute(
        """SELECT COUNT(*), COUNT(CASE WHEN peer_digest = ? THEN 1 END)
           FROM cloud_native_access WHERE state != 'active'""", (peer,),
    ).fetchone()
    if counts[0] >= MAX_RECENT or counts[1] >= MAX_RECENT_PER_PEER:
        raise LimitReached


def _code(key: str) -> str:
    # Derive a repeatable, domain-separated 60-bit user code from the digest of
    # the client's random 256-bit capability. A retry never extends its expiry.
    # Code alone never authorizes: browser owner must match the VPN identity.
    data = hashlib.sha256(("AriGram Cloud consent v1:" + key).encode("ascii")).digest()
    alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    number = int.from_bytes(data[:8], "big") >> 4
    value = "".join(alphabet[(number >> shift) & 31] for shift in range(55, -1, -5))
    return "-".join(value[i:i + 4] for i in range(0, 12, 4))


def _view(row, native) -> dict:
    return {"state": row["state"], "account_id": native["telegram_id"],
            "device_name": native["name"], "platform": native["platform"],
            "expires_at": min(row["expires_at"], native["native_expires_at"]),
            "scopes": list(SCOPES)}


def start(store: Store, vpn_token: str, body: Start, peer: str, now: int, origin: str) -> dict:
    native_key = digest(vpn_token)
    if secrets.compare_digest(native_key, body.token_digest):
        raise DuplicateToken
    with store.transaction(write=True) as db:
        _prune(db, now)
        native = _native(db, native_key, now)
        row = db.execute("SELECT * FROM cloud_native_access WHERE token_digest = ?",
                         (body.token_digest,)).fetchone()
        if row is not None:
            if (row["state"] == "canceled" or row["native_token_digest"] != native_key
                    or row["device_id"] != native["device_id"]):
                raise DuplicateToken
            if row["state"] == "active":
                return _view(row, native)
            expiration = row["expires_at"]
        else:
            # Never reinterpret another existing VPN credential as a Cloud key.
            if db.execute("SELECT 1 FROM vpn_native_subscriptions WHERE token_digest = ?",
                          (body.token_digest,)).fetchone():
                raise DuplicateToken
            peer_key = peer_digest(peer)
            _capacity(db, peer_key)
            expiration = min(now + REQUEST_TTL, native["native_expires_at"])
            db.execute(
                """INSERT INTO cloud_native_access
                   (id, token_digest, device_id, native_token_digest, code_digest, peer_digest,
                    state, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?)""",
                (secrets.token_hex(16), body.token_digest, native["device_id"], native_key,
                 digest(_code(body.token_digest)), peer_key, now, expiration),
            )
        return {"state": "awaiting_approval", "code": _code(body.token_digest),
                "verification_url": origin + "/#cloud-native", "expires_in": expiration - now,
                "interval": POLL_INTERVAL}


def _request(db, code: str, owner: int, now: int):
    row = db.execute(
        "SELECT * FROM cloud_native_access WHERE code_digest = ? AND state = 'pending' AND expires_at > ?",
        (digest(code), now),
    ).fetchone()
    if row is None:
        raise InvalidRequest
    try:
        native = _native(db, row["native_token_digest"], now)
    except InvalidAccess:
        raise InvalidRequest from None
    if native["telegram_id"] != owner or native["device_id"] != row["device_id"]:
        raise InvalidRequest
    return row, native


def inspect(store: Store, code: str, owner: int, now: int) -> dict:
    with store.transaction() as db:
        row, native = _request(db, code, owner, now)
        return _view(row, native)


def approve(store: Store, body: Approval, owner: int, now: int) -> None:
    if not body.consent:
        raise cloud.ConsentRequired
    with store.transaction(write=True) as db:
        row, native = _request(db, body.code, owner, now)
        # Consent UI explicitly describes replacing this profile's prior grant.
        db.execute("UPDATE cloud_native_access SET state = 'canceled', code_digest = NULL, expires_at = ? "
                   "WHERE device_id = ? AND state = 'active'", (now + REQUEST_TTL, native["device_id"]))
        db.execute("UPDATE cloud_native_access SET state = 'active', code_digest = NULL, "
                   "approved_at = ?, expires_at = ? WHERE id = ?",
                   (now, min(now + GRANT_TTL, native["native_expires_at"]), row["id"]))
        # Granting an app does not enable/resume global Cloud preferences.


def _access(db, token: str, now: int, active: bool = True):
    row = db.execute("SELECT * FROM cloud_native_access WHERE token_digest = ? AND expires_at > ?",
                     (digest(token), now)).fetchone()
    if row is None or row["state"] == "canceled" or (active and row["state"] != "active"):
        raise InvalidAccess
    native = _native(db, row["native_token_digest"], now)
    if native["device_id"] != row["device_id"]:
        raise InvalidAccess
    return row, native


def status(store: Store, token: str, now: int) -> dict:
    with store.transaction() as db:
        row, native = _access(db, token, now, active=False)
        result = _view(row, native)
        if result["state"] == "pending":
            result["state"] = "awaiting_approval"
        return result


def read(store: Store, token: str, now: int) -> dict:
    with store.transaction() as db:
        _, native = _access(db, token, now)
        return cloud.read(db, native["telegram_id"])


def save(store: Store, token: str, body: cloud.Save, now: int) -> dict:
    # Permission check and mutation share the write transaction, so a revoke
    # cannot be raced between authorization and preference persistence.
    with store.transaction(write=True) as db:
        _, native = _access(db, token, now)
        return cloud.save_in(db, native["telegram_id"], body, now)


def revoke(store: Store, token: str, peer: str, now: int) -> None:
    key = digest(token)
    with store.transaction(write=True) as db:
        _prune(db, now)
        row = db.execute("SELECT state FROM cloud_native_access WHERE token_digest = ?", (key,)).fetchone()
        if row is None:
            peer_key = peer_digest(peer)
            _capacity(db, peer_key)
            # A durable client journal may cancel before its first POST arrives.
            db.execute("INSERT INTO cloud_native_access (id, token_digest, peer_digest, state, created_at, expires_at) "
                       "VALUES (?, ?, ?, 'canceled', ?, ?)",
                       (secrets.token_hex(16), key, peer_key, now, now + REQUEST_TTL))
        elif row["state"] != "canceled":
            db.execute("UPDATE cloud_native_access SET state = 'canceled', code_digest = NULL, expires_at = ? "
                       "WHERE token_digest = ?", (now + REQUEST_TTL, key))


def list_grants(store: Store, owner: int, now: int) -> dict:
    with store.transaction() as db:
        rows = db.execute(
            """SELECT a.*, d.name, d.platform, MIN(a.expires_at, n.expires_at, s.expires_at) AS live_expiry
               FROM cloud_native_access a
               JOIN vpn_access_devices d ON d.id = a.device_id
               JOIN vpn_native_subscriptions n ON n.device_id = d.id AND n.token_digest = a.native_token_digest
               JOIN vpn_access_subscriptions s ON s.device_id = d.id
               WHERE d.telegram_id = ? AND d.revoked_at IS NULL AND a.state = 'active'
                 AND a.expires_at > ? AND n.expires_at > ? AND s.expires_at > ?
               ORDER BY a.approved_at, a.id""", (owner, now, now, now),
        ).fetchall()
        return {"grants": [{"id": row["id"], "device_name": row["name"], "platform": row["platform"],
                            "approved_at": row["approved_at"], "expires_at": row["live_expiry"],
                            "scopes": list(SCOPES)} for row in rows]}


def revoke_owned(store: Store, grant_id: str, owner: int, now: int) -> None:
    with store.transaction(write=True) as db:
        row = db.execute("SELECT a.id FROM cloud_native_access a JOIN vpn_access_devices d ON d.id = a.device_id "
                         "WHERE a.id = ? AND d.telegram_id = ?", (grant_id, owner)).fetchone()
        if row is None:
            raise InvalidRequest
        db.execute("UPDATE cloud_native_access SET state = 'canceled', code_digest = NULL, expires_at = ? "
                   "WHERE id = ? AND state != 'canceled'", (now + REQUEST_TTL, grant_id))
