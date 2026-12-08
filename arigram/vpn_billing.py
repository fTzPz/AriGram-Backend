"""Independent, config-owned VPN Stars test orders and finite access periods."""

import json
import secrets
import sqlite3
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StringConstraints, TypeAdapter, ValidationError

from arigram.subscriptions import DAY, OrderMismatch


class Offer(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    id: Annotated[str, StringConstraints(pattern=r"^vpn_[a-z0-9_]{1,28}$")]
    title: Annotated[str, StringConstraints(min_length=1, max_length=48, pattern=r"^[^\x00-\x1f\x7f]+$")]
    price_xtr: Annotated[StrictInt, Field(ge=1, le=10000)]
    duration_days: Annotated[StrictInt, Field(ge=1, le=365)]
    profile_limit: Annotated[StrictInt, Field(ge=1, le=32)]
    scope: Literal["managed_vless"]


def load_offers(raw: str | None) -> tuple[Offer, ...]:
    if not raw:
        return ()
    try:
        if len(raw.encode()) > 8192:
            raise ValueError
        def pairs(values):
            result = {}
            for key, value in values:
                if key in result:
                    raise ValueError
                result[key] = value
            return result
        data = json.loads(raw, object_pairs_hook=pairs)
        offers = TypeAdapter(Annotated[list[Offer], Field(max_length=8)]).validate_python(data)
        if len({offer.id for offer in offers}) != len(offers):
            raise ValueError
        return tuple(offers)
    except (ValueError, ValidationError):
        raise ValueError("Invalid VPN Stars test offers") from None


def create_order(db, user_id: int, offer: Offer, now: int) -> str:
    payload = "vpn:" + secrets.token_urlsafe(24)
    db.execute(
        """INSERT INTO vpn_purchase_orders
           (payload, telegram_id, offer_id, title, price_xtr, duration_days, profile_limit, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (payload, user_id, offer.id, offer.title, offer.price_xtr, offer.duration_days,
         offer.profile_limit, now, now + 1800),
    )
    return payload


def match(db, user_id: int, payload: str, price: int, currency: str):
    row = db.execute("SELECT * FROM vpn_purchase_orders WHERE payload = ?", (payload,)).fetchone()
    if not row or currency != "XTR" or type(price) is not int or (
            row["telegram_id"] != user_id or row["price_xtr"] != price):
        raise OrderMismatch("VPN payment does not match the authorized order")
    return row


def authorize(db, user_id: int, payload: str, price: int, currency: str, query_id: str, now: int) -> bool:
    try:
        order = match(db, user_id, payload, price, currency)
    except OrderMismatch:
        return False
    if order["expires_at"] <= now or db.execute(
            "SELECT 1 FROM payments WHERE payload = ? UNION ALL "
            "SELECT 1 FROM vpn_purchase_payments WHERE payload = ?", (payload, payload)).fetchone():
        return False
    if db.execute("SELECT 1 FROM orders WHERE checkout_query = ?", (query_id,)).fetchone():
        return False
    if order["checkout_query"] is not None:
        return order["checkout_query"] == query_id
    try:
        db.execute("UPDATE vpn_purchase_orders SET checkout_query = ?, checkout_at = ? WHERE payload = ?",
                   (query_id, now, payload))
    except sqlite3.IntegrityError:
        return False
    return True


def record(db, user_id: int, payload: str, price: int, currency: str, charge_id: str,
           occurred_at: int, refund: bool = False) -> bool:
    order = match(db, user_id, payload, price, currency)
    if order["checkout_at"] is None or occurred_at < order["checkout_at"] - 30:
        raise OrderMismatch("VPN order has no eligible checkout")
    if db.execute("SELECT 1 FROM payments WHERE charge_id = ?", (charge_id,)).fetchone():
        raise OrderMismatch("Charge belongs to another product")
    existing = db.execute("SELECT * FROM vpn_purchase_payments WHERE charge_id = ? OR payload = ?",
                          (charge_id, payload)).fetchall()
    if existing and (len(existing) != 1 or existing[0]["charge_id"] != charge_id
                     or existing[0]["payload"] != payload):
        raise OrderMismatch("Charge belongs to another VPN order")
    if refund:
        if not existing:
            db.execute("INSERT INTO vpn_purchase_payments VALUES (?, ?, ?, ?, ?, ?)",
                       (charge_id, payload, occurred_at, occurred_at, occurred_at,
                        occurred_at + order["duration_days"] * DAY))
            return True
        return db.execute("UPDATE vpn_purchase_payments SET refunded_at = ? "
                          "WHERE charge_id = ? AND refunded_at IS NULL", (occurred_at, charge_id)).rowcount == 1
    if existing:
        return False
    end = db.execute(
        """SELECT MAX(p.expires_at) FROM vpn_purchase_payments p
           JOIN vpn_purchase_orders o ON o.payload = p.payload
           WHERE o.telegram_id = ? AND p.refunded_at IS NULL""", (user_id,),
    ).fetchone()[0]
    start = max(end or 0, occurred_at)
    db.execute("INSERT INTO vpn_purchase_payments VALUES (?, ?, ?, NULL, ?, ?)",
               (charge_id, payload, occurred_at, start, start + order["duration_days"] * DAY))
    return True


def entitlement(db, user_id: int, now: int) -> dict:
    """Queue finite purchased periods; different profile limits keep their own period.

    A refund excludes its own immutable window; other paid windows keep their
    original dates. This must not shorten another purchase or alter Premium.
    """
    grants = db.execute(
        """SELECT p.starts_at, p.expires_at, o.profile_limit, o.offer_id
           FROM vpn_purchase_payments p JOIN vpn_purchase_orders o ON o.payload = p.payload
           WHERE o.telegram_id = ? AND p.refunded_at IS NULL ORDER BY p.starts_at, p.charge_id""",
        (user_id,),
    )
    expiry, next_start, active = 0, None, None
    for grant in grants:
        expiry = max(expiry, grant["expires_at"])
        if grant["starts_at"] > now:
            next_start = min(next_start or grant["starts_at"], grant["starts_at"])
        if grant["starts_at"] <= now < grant["expires_at"]:
            active = {"active": True, "profile_limit": grant["profile_limit"],
                      "offer_id": grant["offer_id"], "transition_at": grant["expires_at"]}
    return {"active": False, "profile_limit": 0, "offer_id": None, "transition_at": None,
            **(active or {}), "expires_at": expiry or None, "next_starts_at": next_start, "scope": "managed_vless"}


def history(db, user_id: int, now: int, *, limit: int = 20) -> list[dict]:
    records = db.execute(
        """SELECT o.offer_id, o.title, o.price_xtr, o.duration_days, o.profile_limit,
                  o.created_at, o.expires_at, o.checkout_at, p.occurred_at, p.refunded_at, p.charge_id,
                  p.starts_at AS access_starts_at, p.expires_at AS access_expires_at
           FROM vpn_purchase_orders o LEFT JOIN vpn_purchase_payments p ON p.payload = o.payload
           WHERE o.telegram_id = ? ORDER BY o.created_at DESC, o.rowid DESC LIMIT ?""", (user_id, limit),
    )
    result = []
    for row in records:
        state = ("refunded" if row["refunded_at"] is not None else "paid" if row["occurred_at"] is not None
                 else "expired" if row["expires_at"] <= now else "checkout_authorized"
                 if row["checkout_at"] is not None else "awaiting_payment")
        result.append({**dict(row), "state": state})
    return result
