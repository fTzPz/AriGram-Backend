import secrets
import sqlite3

from arigram.store import Store

DAY = 86400
PREMIUM_TERM_DAYS = 30


class OrderMismatch(ValueError):
    """The provider event does not match an authorized order."""


def status(store: Store, user_id: int, founder_id: int | None, now: int) -> dict:
    if user_id == founder_id:
        return {
            "role": "FOUNDER",
            "plan": "LIFETIME_PREMIUM",
            "title": "Founder & Developer",
            "price": 0,
            "expires_at": None,
            "all_arigram_features": True,
        }
    with store.transaction() as db:
        grants = db.execute(
            """SELECT p.occurred_at, o.duration_days
               FROM payments p JOIN orders o ON p.payload = o.payload
               WHERE o.telegram_id = ? AND p.refunded_at IS NULL
               UNION ALL
               SELECT paid_at AS occurred_at, duration_days
               FROM rub_orders
               WHERE telegram_id = ? AND status = 'succeeded' AND refunded_kopecks < price_kopecks
               UNION ALL
               SELECT r.occurred_at, promo.duration_days
               FROM redemptions r JOIN promotions promo ON r.promotion_digest = promo.digest
               WHERE r.telegram_id = ?
               ORDER BY occurred_at, duration_days""",
            (user_id, user_id, user_id),
        )
        expiry = 0
        for grant in grants:
            expiry = max(expiry, grant["occurred_at"]) + grant["duration_days"] * DAY
    active = expiry > now
    return {
        "role": "USER",
        "plan": "PREMIUM" if active else "FREE",
        "expires_at": expiry if expiry else None,
        "all_arigram_features": active,
    }


def create_order(store: Store, user_id: int, price: int, now: int) -> str:
    payload = secrets.token_urlsafe(24)
    with store.transaction(write=True) as db:
        db.execute(
            """INSERT INTO orders (payload, telegram_id, price_xtr, duration_days, expires_at)
               VALUES (?, ?, ?, ?, ?)""",
            (payload, user_id, price, PREMIUM_TERM_DAYS, now + 1800),
        )
    return payload


def match_order(db, user_id: int, payload: str, price: int, currency: str):
    row = db.execute("SELECT * FROM orders WHERE payload = ?", (payload,)).fetchone()
    if not row or currency != "XTR" or (
        type(price) is not int or row["telegram_id"] != user_id or row["price_xtr"] != price
    ):
        raise OrderMismatch("The payment fields do not match the order")
    return row


def authorize_checkout(
    store: Store, user_id: int, payload: str, price: int, currency: str, query_id: str, now: int
) -> bool:
    with store.transaction(write=True) as db:
        try:
            order = match_order(db, user_id, payload, price, currency)
        except OrderMismatch:
            return False
        if order["expires_at"] <= now:
            return False
        if order["checkout_query"] is not None:
            return order["checkout_query"] == query_id
        try:
            db.execute(
                "UPDATE orders SET checkout_query = ?, checkout_at = ? WHERE payload = ?",
                (query_id, now, payload),
            )
        except sqlite3.IntegrityError:
            return False
        return True


def record_payment(
    store: Store, user_id: int, payload: str, price: int, currency: str,
    charge_id: str, occurred_at: int, refund: bool = False,
) -> bool:
    with store.transaction(write=True) as db:
        order = match_order(db, user_id, payload, price, currency)
        if order["checkout_at"] is None or occurred_at < order["checkout_at"] - 30:
            raise OrderMismatch("The order has no eligible checkout")
        existing = db.execute(
            "SELECT * FROM payments WHERE charge_id = ? OR payload = ?",
            (charge_id, payload),
        ).fetchall()
        if existing and (
            len(existing) != 1 or existing[0]["charge_id"] != charge_id
            or existing[0]["payload"] != payload
        ):
            raise OrderMismatch("The charge was assigned to another order")
        if refund:
            if not existing:
                # A verified refund can arrive before the success notification.
                db.execute(
                    "INSERT INTO payments VALUES (?, ?, ?, ?)",
                    (charge_id, payload, occurred_at, occurred_at),
                )
                return True
            return db.execute(
                "UPDATE payments SET refunded_at = ? WHERE charge_id = ? AND refunded_at IS NULL",
                (occurred_at, charge_id),
            ).rowcount == 1
        if existing:
            return False
        db.execute(
            "INSERT INTO payments VALUES (?, ?, ?, NULL)", (charge_id, payload, occurred_at)
        )
        return True
