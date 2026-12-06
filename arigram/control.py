import pyotp

from arigram.store import Store


def elevate(store: Store, session, secret: str, code: str, now: int) -> bool:
    window = now // 300
    step = now // 30
    user_id = session["telegram_id"]
    totp = pyotp.TOTP(secret)
    with store.transaction(write=True) as db:
        db.execute(
            """INSERT INTO control_mfa (telegram_id, window) VALUES (?, ?)
               ON CONFLICT(telegram_id) DO NOTHING""",
            (user_id, window),
        )
        mfa = db.execute("SELECT * FROM control_mfa WHERE telegram_id = ?", (user_id,)).fetchone()
        attempts = mfa["attempts"] if mfa["window"] == window else 0
        if attempts >= 5:
            return False
        db.execute(
            "UPDATE control_mfa SET window = ?, attempts = ? WHERE telegram_id = ?",
            (window, attempts + 1, user_id),
        )
        matched = next(
            (
                candidate for candidate in (step - 1, step, step + 1)
                if candidate > mfa["last_used_step"]
                and pyotp.utils.strings_equal(totp.generate_otp(candidate), code)
            ),
            None,
        )
        if matched is None:
            return False
        changed = db.execute(
            "UPDATE sessions SET elevated_until = ? WHERE digest = ? AND expires_at > ?",
            (now + 600, session["digest"], now),
        ).rowcount
        if changed != 1:
            return False
        db.execute(
            "UPDATE control_mfa SET last_used_step = ? WHERE telegram_id = ?",
            (matched, user_id),
        )
        db.execute(
            """INSERT INTO control_audit (telegram_id, action, occurred_at)
               VALUES (?, 'MFA_ELEVATED', ?)""",
            (user_id, now),
        )
        return True
