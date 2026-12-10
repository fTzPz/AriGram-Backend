"""AriCord's independent, server-side Discord OAuth challenge core.

No user passwords, Discord user tokens, bot tokens or authorization codes are
accepted or stored here. HTTP callback and token exchange are separate layers.
"""
from base64 import urlsafe_b64encode
from dataclasses import dataclass
from hashlib import sha256
import re
import secrets
import sqlite3
import time
from urllib.parse import urlencode, urlsplit

AUTHORIZE_URL = "https://discord.com/oauth2/authorize"
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
CLIENT_ID = re.compile(r"[1-9][0-9]{0,19}")
TTL_SECONDS = 600


def _digest(token: str) -> str:
    return sha256(token.encode("ascii")).hexdigest()


def _valid_token(value):
    return isinstance(value, str) and TOKEN.fullmatch(value) is not None


def _pkce_challenge(verifier: str) -> str:
    return urlsafe_b64encode(sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


@dataclass(frozen=True)
class DiscordConfig:
    client_id: str
    redirect_uri: str

    def __post_init__(self):
        if not isinstance(self.client_id, str) or not CLIENT_ID.fullmatch(self.client_id):
            raise ValueError("Invalid application ID")
        uri = self.redirect_uri
        if not isinstance(uri, str) or not uri.isascii() or any(
            ord(ch) <= 32 or ord(ch) == 127 for ch in uri
        ) or "\\" in uri:
            raise ValueError("Invalid redirect URI")
        try:
            parts = urlsplit(uri)
            valid = (
                parts.scheme == "https" and parts.hostname
                and parts.username is None and parts.password is None
                and parts.port in (None, 443) and parts.path.startswith("/")
                and not parts.query and not parts.fragment
                and "%" not in parts.netloc and "?" not in uri and "#" not in uri
            )
        except ValueError:
            valid = False
        if not valid:
            raise ValueError("Use the registered HTTPS callback without credentials or query")


class OAuthChallenges:
    """One-use challenges bound to an existing, server-generated browser binding.

    Use a dedicated persistent SQLite file with restricted permissions.
    The HTTP layer generates the binding in a secure, HttpOnly cookie and
    uses the configured redirect URI for authorization and token exchange.
    """

    def __init__(self, path, config: DiscordConfig, *, clock=time.time):
        self.path = path
        self.config = config
        self.clock = clock
        with sqlite3.connect(self.path, timeout=5) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""
                CREATE TABLE IF NOT EXISTS aricord_oauth_challenges (
                    state_digest TEXT PRIMARY KEY,
                    binding_digest TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    verifier TEXT
                )
            """)
            columns = {row[1] for row in db.execute("PRAGMA table_info(aricord_oauth_challenges)")}
            if "verifier" not in columns:
                db.execute("ALTER TABLE aricord_oauth_challenges ADD COLUMN verifier TEXT")
            db.execute("""
                CREATE INDEX IF NOT EXISTS aricord_oauth_binding
                ON aricord_oauth_challenges(binding_digest)
            """)

    @staticmethod
    def new_binding() -> str:
        return secrets.token_urlsafe(32)

    def start(self, binding: str) -> str:
        if not _valid_token(binding):
            raise ValueError("Invalid AriCord browser binding")
        now = int(self.clock())
        state = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(32)
        binding_digest = _digest(binding)
        with sqlite3.connect(self.path, timeout=5) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM aricord_oauth_challenges WHERE expires_at <= ?", (now,))
            # A new attempt supersedes the older attempt for this browser.
            db.execute("DELETE FROM aricord_oauth_challenges WHERE binding_digest = ?", (binding_digest,))
            db.execute(
                "INSERT INTO aricord_oauth_challenges VALUES (?, ?, ?, ?)",
                (_digest(state), binding_digest, now + TTL_SECONDS, verifier),
            )
        return AUTHORIZE_URL + "?" + urlencode({
            "client_id": self.config.client_id,
            "redirect_uri": self.config.redirect_uri,
            "response_type": "code",
            "scope": "identify",
            "state": state,
            "code_challenge": _pkce_challenge(verifier),
            "code_challenge_method": "S256",
        })

    def consume(self, state: str, binding: str) -> bool:
        """Atomically consume the challenge once, before any token exchange."""
        return self.consume_verifier(state, binding) is not None

    def consume_verifier(self, state: str, binding: str) -> str | None:
        if not _valid_token(state) or not _valid_token(binding):
            return None
        now = int(self.clock())
        with sqlite3.connect(self.path, timeout=5) as db:
            db.execute("BEGIN IMMEDIATE")
            result = db.execute(
                "DELETE FROM aricord_oauth_challenges "
                "WHERE state_digest = ? AND binding_digest = ? AND expires_at > ? RETURNING verifier",
                (_digest(state), _digest(binding), now),
            ).fetchone()
            return result[0] if result else None
