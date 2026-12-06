import secrets

from arigram.store import Store, digest
from arigram.subscriptions import DAY


class PromotionUnavailable(ValueError):
    pass


def create(
    store: Store, session, duration_days: int, max_uses: int, validity_days: int, now: int,
) -> str:
    code = secrets.token_urlsafe(24)
    with store.transaction(write=True) as db:
        active = db.execute(
            "SELECT 1 FROM sessions WHERE digest = ? AND expires_at > ? AND elevated_until > ?",
            (session["digest"], now, now),
        ).fetchone()
        if active is None:
            raise PromotionUnavailable
        db.execute(
            "INSERT INTO promotions VALUES (?, ?, ?, ?)",
            (digest(code), duration_days, max_uses, now + validity_days * DAY),
        )
        db.execute(
            """INSERT INTO control_audit (telegram_id, action, occurred_at)
               VALUES (?, 'PROMOTION_CREATED', ?)""",
            (session["telegram_id"], now),
        )
    return code


def redeem(store: Store, user_id: int, code: str, now: int):
    code_digest = digest(code)
    with store.transaction(write=True) as db:
        promotion = db.execute(
            """SELECT p.max_uses, COUNT(r.telegram_id) AS used,
                      MAX(CASE WHEN r.telegram_id = ? THEN 1 ELSE 0 END) AS already_redeemed
               FROM promotions p LEFT JOIN redemptions r ON r.promotion_digest = p.digest
               WHERE p.digest = ? AND p.expires_at > ?
               GROUP BY p.digest""",
            (user_id, code_digest, now),
        ).fetchone()
        if not promotion or promotion["already_redeemed"] or promotion["used"] >= promotion["max_uses"]:
            raise PromotionUnavailable
        db.execute("INSERT INTO redemptions VALUES (?, ?, ?)", (code_digest, user_id, now))
