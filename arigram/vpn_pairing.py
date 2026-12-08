"""Browser-approved, one-use registration for the first-party AriVPN clients."""

import ipaddress
import secrets
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, StringConstraints

from arigram.store import Store, digest
from arigram.vpn_access import DeviceInput, ManagedVPN

PAIRING_TTL = 300
CANCEL_RECOVERY_TTL = 300
POLL_INTERVAL = 3
MAX_PENDING_PER_PEER = 8
MAX_PENDING = 512
CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

ProofDigest = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]
Proof = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{43}$")]
UserCode = Annotated[str, StringConstraints(
    strip_whitespace=True, to_upper=True,
    pattern=r"^[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{4}(?:-[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{4}){2}$",
)]


class Start(DeviceInput):
    platform: Literal["android", "windows"]
    proof_digest: ProofDigest
    token_digest: ProofDigest


class Approval(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    code: UserCode


class Exchange(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    proof: Proof


class LimitReached(ValueError):
    pass


class DuplicateRequest(ValueError):
    pass


class InvalidPairing(ValueError):
    pass


def peer_digest(host: str) -> str:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return digest("unknown")
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return digest(str(ip.ipv4_mapped))
        return digest(str(ipaddress.ip_network((ip, 64), strict=False)))
    return digest(str(ip))


def _prune(db, now: int) -> None:
    db.execute("DELETE FROM vpn_pairings WHERE expires_at <= ?", (now,))
    db.execute("DELETE FROM vpn_pairing_outcomes WHERE expires_at <= ?", (now,))


def _check_capacity(db, peer_key: str) -> None:
    # Completed and canceled requests retain their slot briefly. Otherwise rapid
    # start/cancel cycles could grow the receipts table without the pending limit.
    recent = db.execute(
        """SELECT COUNT(*), COUNT(CASE WHEN peer_digest = ? THEN 1 END)
           FROM (SELECT peer_digest FROM vpn_pairings
                 UNION ALL SELECT peer_digest FROM vpn_pairing_outcomes)""", (peer_key,),
    ).fetchone()
    if recent[0] >= MAX_PENDING or recent[1] >= MAX_PENDING_PER_PEER:
        raise LimitReached


def start(store: Store, body: Start, peer: str, now: int, origin: str) -> dict:
    if secrets.compare_digest(body.proof_digest, body.token_digest):
        raise DuplicateRequest
    peer_key = peer_digest(peer)
    with store.transaction(write=True) as db:
        _prune(db, now)
        if db.execute(
            """SELECT 1 FROM vpn_pairings WHERE proof_digest = ? OR token_digest = ?
               UNION ALL SELECT 1 FROM vpn_pairing_outcomes WHERE proof_digest = ?
               UNION ALL SELECT 1 FROM vpn_native_subscriptions WHERE token_digest = ?""",
            (body.proof_digest, body.token_digest, body.proof_digest, body.token_digest),
        ).fetchone():
            raise DuplicateRequest
        _check_capacity(db, peer_key)
        while True:
            code = "-".join("".join(secrets.choice(CODE_ALPHABET) for _ in range(4)) for _ in range(3))
            inserted = db.execute(
                """INSERT INTO vpn_pairings (proof_digest, code_digest, token_digest, peer_digest,
                   platform, device_name, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(code_digest) DO NOTHING""",
                (body.proof_digest, digest(code), body.token_digest, peer_key, body.platform, body.name, now + PAIRING_TTL),
            )
            if inserted.rowcount == 1:
                break
    return {"code": code, "verification_url": f"{origin}/#vpn-pairing", "expires_in": PAIRING_TTL,
            "interval": POLL_INTERVAL}


def inspect(store: Store, code: str, now: int) -> dict:
    with store.transaction() as db:
        row = db.execute(
            """SELECT device_name AS name, platform FROM vpn_pairings
               WHERE code_digest = ? AND expires_at > ? AND session_digest IS NULL""",
            (digest(code), now),
        ).fetchone()
        if row is None:
            raise InvalidPairing
        return dict(row)


def approve(store: Store, code: str, browser_session: str, now: int) -> None:
    session_key = digest(browser_session)
    with store.transaction(write=True) as db:
        approved = db.execute(
            """UPDATE vpn_pairings SET session_digest = ?
               WHERE code_digest = ? AND expires_at > ? AND session_digest IS NULL
               AND EXISTS (SELECT 1 FROM sessions WHERE digest = ? AND expires_at > ?)""",
            (session_key, digest(code), now, session_key, now),
        )
        if approved.rowcount != 1:
            raise InvalidPairing


def exchange(store: Store, vpn: ManagedVPN, proof: str, now: int) -> dict | None:
    proof_key = digest(proof)
    with store.transaction() as db:
        candidate = db.execute(
            "SELECT session_digest FROM vpn_pairings WHERE proof_digest = ? AND expires_at > ?", (proof_key, now),
        ).fetchone()
    if candidate is None:
        raise InvalidPairing
    if candidate["session_digest"] is None:
        return None
    with store.transaction(write=True) as db:
        row = db.execute(
            """DELETE FROM vpn_pairings WHERE proof_digest = ? AND expires_at > ?
               RETURNING session_digest, device_name, platform, token_digest, peer_digest""",
            (proof_key, now),
        ).fetchone()
        if row is None:
            raise InvalidPairing
        browser = db.execute("SELECT telegram_id FROM sessions WHERE digest = ? AND expires_at > ?",
                             (row["session_digest"], now)).fetchone()
        if browser is None:
            raise InvalidPairing
        registered = vpn.register_native(db, browser["telegram_id"], row["device_name"], row["platform"],
                                         row["token_digest"], now)
        db.execute("INSERT INTO vpn_pairing_outcomes VALUES (?, ?, ?, 0, ?)",
                   (proof_key, row["peer_digest"], registered["device_id"], now + CANCEL_RECOVERY_TTL))
        return registered


def cancel(store: Store, vpn: ManagedVPN, proof: str, peer: str, now: int) -> None:
    """Atomically cancel start/approval/exchange, or revoke its completed device.

    No session is used: the independent 256-bit proof authorizes only this attempt.
    After the receipt expires the client must also revoke with its native token.
    """
    proof_key = digest(proof)
    with store.transaction(write=True) as db:
        _prune(db, now)
        pending = db.execute("DELETE FROM vpn_pairings WHERE proof_digest = ? RETURNING peer_digest",
                             (proof_key,)).fetchone()
        completed = db.execute("SELECT * FROM vpn_pairing_outcomes WHERE proof_digest = ?",
                               (proof_key,)).fetchone()
        if completed is not None:
            if completed["device_id"] is not None:
                vpn._revoke(db, completed["device_id"], now)
            db.execute("UPDATE vpn_pairing_outcomes SET canceled = 1, expires_at = ? WHERE proof_digest = ?",
                       (now + CANCEL_RECOVERY_TTL, proof_key))
            return
        peer_key = pending["peer_digest"] if pending else peer_digest(peer)
        if pending is None:
            _check_capacity(db, peer_key)
        db.execute("INSERT INTO vpn_pairing_outcomes VALUES (?, ?, NULL, 1, ?)",
                   (proof_key, peer_key, now + CANCEL_RECOVERY_TTL))
