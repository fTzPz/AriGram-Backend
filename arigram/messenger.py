"""Read-only AriGram account linking. Never creates a Telegram session."""
import re
import secrets
import time
from typing import Annotated, Literal

from fastapi import HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StringConstraints

from arigram import cloud
from arigram.identity import TELEGRAM_ID_MAX
from arigram.store import digest
from arigram.subscriptions import status_in_transaction

PREFIX = "/v1/native"
PENDING = 300
LIFETIME = 86400
CODE = r"^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$"


class Device(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    platform: Literal["android", "windows"]
    expected_id: Annotated[StrictInt, Field(ge=1, le=TELEGRAM_ID_MAX)]


class Confirm(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    code: Annotated[str, StringConstraints(pattern=CODE)]
    platform: Literal["android", "windows"]
    consent: StrictBool


class Link(BaseModel):
    code: str
    token: str
    expires_in: int


class Account(BaseModel):
    account_id: int
    expires_at: int
    plan: Literal["FREE", "PREMIUM", "LIFETIME_PREMIUM"]
    premium_until: int | None
    role: Literal["USER", "FOUNDER"]
    theme: str | None
    open_tickets: int


def token_key(request):
    headers = request.headers.getlist("authorization")
    if len(headers) != 1 or not re.fullmatch(r"Bearer ag1_[a-zA-Z0-9_-]{43}", headers[0]):
        raise HTTPException(401, "AriGram device access required")
    return digest(headers[0][7:])


def register(app, store, session, founder_id, origin):
    @app.post(PREFIX + "/links", status_code=201, response_model=Link,
              responses={429: {"description": "Too many pending requests"}, 503: {"description": "No HTTPS origin"}})
    def create_link(body: Device, request: Request):
        if not origin or request.url.scheme != "https":
            raise HTTPException(503, "Configure HTTPS before linking")
        now = int(time.time())
        peer = digest((request.client.host if request.client else "").encode().hex())
        with store.transaction(write=True) as db:
            db.execute("DELETE FROM messenger_links WHERE expires_at <= ?", (now,))
            count, local, first, first_local = db.execute(
                "SELECT COUNT(*), COUNT(CASE WHEN peer_digest=? THEN 1 END), "
                "MIN(expires_at), MIN(CASE WHEN peer_digest=? THEN expires_at END) "
                "FROM messenger_links WHERE session_digest IS NULL", (peer, peer)
            ).fetchone()
            if count >= 512 or local >= 8:
                # The per-peer limit may remain full after a global slot opens.
                retry = (first_local if local >= 8 else first) - now
                raise HTTPException(429, "Too many pending requests", headers={"Retry-After": str(retry)})
            code = "-".join("".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(4))
                            for _ in range(3))
            token = "ag1_" + secrets.token_urlsafe(32)
            db.execute("INSERT INTO messenger_links VALUES (?,?,?,?,?,NULL,?)",
                       (digest(token), digest(code), body.expected_id, body.platform, peer, now+PENDING))
        return Link(token=token, code=code, expires_in=PENDING)

    @app.post(PREFIX + "/links/confirm", status_code=204)
    def confirm_link(body: Confirm, request: Request):
        parent = session(request)
        if not body.consent:
            raise HTTPException(422, "Explicit consent required")
        now = int(time.time())
        with store.transaction(write=True) as db:
            changed = db.execute(
                """UPDATE messenger_links SET session_digest=?, code_digest=NULL, peer_digest='', expires_at=?
                    WHERE code_digest=? AND platform=? AND expected_id=? AND expires_at>?
                      AND session_digest IS NULL AND EXISTS(
                        SELECT 1 FROM sessions WHERE digest=? AND telegram_id=? AND expires_at>?)""",
                (parent["digest"], min(now+LIFETIME, parent["expires_at"]), digest(body.code), body.platform,
                 parent["telegram_id"], now, parent["digest"], parent["telegram_id"], now))
            if changed.rowcount != 1:
                raise HTTPException(404, "Invalid or expired link")
        return Response(status_code=204)

    @app.get(PREFIX + "/account", response_model=Account,
             responses={202: {"description": "Awaiting consent"}, 401: {"description": "Invalid or expired device"}})
    def account(request: Request):
        now = int(time.time())
        with store.transaction() as db:
            link = db.execute(
                """SELECT m.expected_id, m.session_digest, m.expires_at FROM messenger_links m
                   LEFT JOIN sessions s ON s.digest=m.session_digest AND s.telegram_id=m.expected_id
                   WHERE m.token_digest=? AND m.expires_at>? AND (m.session_digest IS NULL OR s.expires_at>?)""",
                (token_key(request), now, now)).fetchone()
            if link is None:
                raise HTTPException(401, "Device access expired or revoked")
            if link["session_digest"] is None:
                return JSONResponse({"state": "pending"}, status_code=202, headers={"Retry-After": "5"})
            uid = link["expected_id"]
            grant = status_in_transaction(db, uid, founder_id, now)
            settings = cloud.read(db, uid)
            theme = (settings["preferences"] or {}).get("theme") if settings["enabled"] else None
            opened = db.execute("SELECT COUNT(*) FROM support_tickets WHERE telegram_id=? AND status='OPEN'",
                                (uid,)).fetchone()[0]
            return Account(account_id=uid, expires_at=link["expires_at"], plan=grant["plan"],
                           premium_until=grant["expires_at"], role=grant["role"], theme=theme, open_tickets=opened)

    @app.delete(PREFIX + "/account", status_code=204)
    def disconnect(request: Request):
        key = token_key(request)
        with store.transaction(write=True) as db:
            db.execute("DELETE FROM messenger_links WHERE token_digest=?", (key,))
        return Response(status_code=204)

    @app.delete(PREFIX + "/links", status_code=204)
    def disconnect_owned(request: Request):
        owner = session(request)["telegram_id"]
        with store.transaction(write=True) as db:
            db.execute("DELETE FROM messenger_links WHERE expected_id=? AND session_digest IS NOT NULL", (owner,))
        return Response(status_code=204)
