import hashlib
import secrets
import sqlite3
from contextlib import contextmanager
from pathlib import Path


LOGIN_CHALLENGE_TTL = 300


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = path
        with self.transaction() as db:
            db.executescript(Path(__file__).with_name("schema.sql").read_text())

    @contextmanager
    def transaction(self, *, write: bool = False):
        db = sqlite3.connect(self.path, isolation_level=None, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db
            if db.in_transaction:
                db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def create_nonce(self, now: int) -> str:
        nonce = secrets.token_urlsafe(32)
        with self.transaction(write=True) as db:
            db.execute("DELETE FROM login_challenges WHERE expires_at <= ?", (now,))
            db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
            db.execute("INSERT INTO login_challenges VALUES (?, ?)", (digest(nonce), now + LOGIN_CHALLENGE_TTL))
        return nonce

    def sign_in(self, nonce: str, user_id: int, now: int) -> str | None:
        token = secrets.token_urlsafe(32)
        with self.transaction(write=True) as db:
            challenge = db.execute(
                "DELETE FROM login_challenges WHERE digest = ? AND expires_at > ?",
                (digest(nonce), now),
            )
            if challenge.rowcount != 1:
                return None
            db.execute(
                "INSERT INTO users VALUES (?, ?) ON CONFLICT(telegram_id) DO NOTHING",
                (user_id, now),
            )
            db.execute(
                "INSERT INTO sessions (digest, telegram_id, expires_at) VALUES (?, ?, ?)",
                (digest(token), user_id, now + 86400),
            )
        return token

    def session(self, key: str, now: int):
        with self.transaction() as db:
            return db.execute(
                "SELECT * FROM sessions WHERE digest = ? AND expires_at > ?", (digest(key), now)
            ).fetchone()

    def sign_out(self, key: str):
        with self.transaction(write=True) as db:
            db.execute("DELETE FROM sessions WHERE digest = ?", (digest(key),))

    def session_summary(self, key: str, now: int) -> dict | None:
        current = digest(key)
        with self.transaction() as db:
            row = db.execute(
                "SELECT telegram_id, expires_at, elevated_until FROM sessions WHERE digest = ? AND expires_at > ?",
                (current, now),
            ).fetchone()
            if row is None:
                return None
            others = db.execute(
                "SELECT COUNT(*) FROM sessions WHERE telegram_id = ? AND digest != ? AND expires_at > ?",
                (row["telegram_id"], current, now),
            ).fetchone()[0]
            return {"other_sessions": others, "current_expires_at": row["expires_at"],
                    "control_elevated": row["elevated_until"] > now}

    def revoke_other_sessions(self, key: str, now: int) -> int | None:
        current = digest(key)
        with self.transaction(write=True) as db:
            row = db.execute(
                "SELECT telegram_id FROM sessions WHERE digest = ? AND expires_at > ?",
                (current, now),
            ).fetchone()
            if row is None:
                return None
            return db.execute(
                "DELETE FROM sessions WHERE telegram_id = ? AND digest != ?",
                (row["telegram_id"], current),
            ).rowcount
