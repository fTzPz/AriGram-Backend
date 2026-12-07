import os
import re
import time
from pathlib import Path
from typing import Annotated, Literal

import jwt
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import request_validation_exception_handler
from pydantic import BaseModel, Field, StrictInt, StringConstraints, ValidationError
from starlette.concurrency import run_in_threadpool

from arigram import control, guard, promotions, support
from arigram.bot import ProviderUnavailable, TestBot, Update
from arigram.catalog import Catalog, NodeId, Pool, Report
from arigram.identity import TelegramIdentity, telegram_id
from arigram.store import Store
from arigram.subscriptions import OrderMismatch, status

SESSION = "__Host-ari_session"
CHALLENGE = "__Host-ari_challenge"
COOKIE_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")
ASSETS = Path(__file__).with_name("assets")


class Login(BaseModel):
    id_token: Annotated[str, StringConstraints(min_length=16, max_length=8192)]


class GuardMessage(BaseModel):
    text: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000)]


class MFA(BaseModel):
    code: Annotated[str, StringConstraints(pattern=r"^[0-9]{6}$")]


class NewPromotion(BaseModel):
    duration_days: Annotated[StrictInt, Field(ge=1, le=365)]
    max_uses: Annotated[StrictInt, Field(ge=1, le=1000)]
    validity_days: Annotated[StrictInt, Field(ge=1, le=365)]


class RedeemPromotion(BaseModel):
    code: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{32}$")]


SupportMessage = Annotated[str, StringConstraints(strip_whitespace=True, min_length=10, max_length=2000)]


class NewTicket(BaseModel):
    category: Literal["VPN", "SUBSCRIPTION", "PAYMENT", "REFUND", "BUG", "SECURITY", "OTHER"]
    description: SupportMessage


class SupportReply(BaseModel):
    message: SupportMessage


def create_app() -> FastAPI:
    store = Store(Path(os.getenv("ARIGRAM_DB", "data/arigram.sqlite3")))
    founder_setting = os.getenv("ARIGRAM_FOUNDER_TELEGRAM_ID")
    founder_id = telegram_id(int(founder_setting)) if founder_setting else None
    client_id = os.getenv("ARIGRAM_TELEGRAM_CLIENT_ID")
    identity = TelegramIdentity(client_id) if client_id else None
    catalog = Catalog(os.getenv("ARIGRAM_VPN_CATALOG"))
    totp = os.getenv("ARIGRAM_CONTROL_TOTP_SECRET")
    if totp and not re.fullmatch(r"[A-Z2-7]{32}", totp):
        raise ValueError("Control requires a random 160-bit base32 TOTP secret")
    test_token = os.getenv("ARIGRAM_TEST_BOT_TOKEN")
    bot = TestBot(
        test_token, os.environ["ARIGRAM_TEST_WEBHOOK_SECRET"],
        int(os.environ["ARIGRAM_TEST_30_DAY_PRICE_XTR"]), founder_id,
    ) if test_token else None

    app = FastAPI(title="AriGram", docs_url=None, redoc_url=None, openapi_url=None)

    @app.exception_handler(RequestValidationError)
    async def validation_errors(request: Request, exc: RequestValidationError):
        if request.url.path == "/v1/guard/message":
            # Never include the submitted message in validation error responses.
            return JSONResponse({"detail": "Provide 1 to 4000 characters"}, status_code=422)
        return await request_validation_exception_handler(request, exc)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin-allow-popups"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self' https://oauth.telegram.org;"
            "connect-src 'self' https://oauth.telegram.org; style-src 'self';"
            "frame-src https://oauth.telegram.org; frame-ancestors 'none'; base-uri 'none'"
        )
        return response

    def cookie(request: Request, name: str) -> str:
        value = request.cookies.get(name, "")
        if not COOKIE_PATTERN.fullmatch(value):
            raise HTTPException(401, "Session or login challenge required")
        return value

    def session(request: Request):
        row = store.session(cookie(request, SESSION), int(time.time()))
        if row is None:
            raise HTTPException(401, "Session expired")
        return row

    def founder(request: Request):
        row = session(request)
        if row["telegram_id"] != founder_id:
            raise HTTPException(403, "Founder access required")
        return row

    def control_session(request: Request):
        row = founder(request)
        if not totp or row["elevated_until"] <= int(time.time()):
            raise HTTPException(403, "MFA required")
        return row

    def set_cookie(response: Response, name: str, value: str, age: int):
        response.set_cookie(name, value, max_age=age, secure=True, httponly=True, samesite="strict")

    @app.get("/")
    def index():
        return FileResponse(ASSETS / "index.html")

    @app.get("/app.js")
    def javascript():
        return FileResponse(ASSETS / "app.js", media_type="text/javascript")

    @app.get("/app.css")
    def stylesheet():
        return FileResponse(ASSETS / "app.css", media_type="text/css")

    @app.get("/health")
    def health():
        with store.transaction() as db:
            db.execute("SELECT 1").fetchone()
        return {"ok": True}

    @app.post("/v1/login/challenge")
    def challenge(response: Response):
        if identity is None:
            raise HTTPException(503, "Telegram Login is unconfigured")
        nonce = store.create_nonce(int(time.time()))
        set_cookie(response, CHALLENGE, nonce, 300)
        return {"client_id": identity.client_id, "nonce": nonce}

    @app.post("/v1/login/telegram")
    def login(payload: Login, request: Request, response: Response):
        if identity is None:
            raise HTTPException(503, "Telegram Login is unconfigured")
        nonce = cookie(request, CHALLENGE)
        try:
            user_id = identity.verify(payload.id_token, nonce)
        except jwt.PyJWKClientConnectionError:
            raise HTTPException(503, "Telegram Login is temporarily unavailable") from None
        except (jwt.PyJWTError, ValueError, TypeError):
            raise HTTPException(401, "Telegram sign-in could not be verified") from None
        now = int(time.time())
        token = store.sign_in(nonce, user_id, now)
        if token is None:
            raise HTTPException(401, "Login challenge expired or already used")
        previous = request.cookies.get(SESSION, "")
        if COOKIE_PATTERN.fullmatch(previous):
            store.sign_out(previous)
        set_cookie(response, SESSION, token, 86400)
        response.delete_cookie(CHALLENGE, secure=True, httponly=True, samesite="strict")
        return status(store, user_id, founder_id, now)

    @app.post("/v1/logout")
    def logout(request: Request, response: Response):
        store.sign_out(cookie(request, SESSION))
        response.delete_cookie(SESSION, secure=True, httponly=True, samesite="strict")
        return {"ok": True}

    @app.get("/v1/subscription")
    def subscription(request: Request):
        row = session(request)
        return status(store, row["telegram_id"], founder_id, int(time.time()))

    @app.post("/v1/guard/message")
    def guard_message(body: GuardMessage, request: Request):
        session(request)
        return guard.inspect_message(body.text)

    @app.get("/v1/vpn/catalog")
    def vpn_catalog(request: Request, pool: Pool | None = None):
        now = int(time.time())
        premium = False
        if SESSION in request.cookies:
            account = status(store, session(request)["telegram_id"], founder_id, now)
            premium = account["plan"] in ("PREMIUM", "LIFETIME_PREMIUM")
        return {"servers": catalog.list(store, now, pool=pool, premium=premium)}

    @app.get("/v1/control/vpn")
    def vpn_control(request: Request):
        control_session(request)
        return {"servers": catalog.list(store, int(time.time()), control=True)}

    @app.post("/v1/vpn/health/{node_id}")
    def vpn_health(node_id: NodeId, report: Report, request: Request):
        node = catalog.authenticate(node_id, request.headers.get("authorization", ""))
        if node is None:
            raise HTTPException(401, "Invalid node authorization")
        if not catalog.record(store, node, report, int(time.time())):
            raise HTTPException(409, "Health report is outside its time window or already recorded")
        return {"ok": True}

    @app.get("/v1/payments")
    def payments(request: Request):
        row = session(request)
        with store.transaction() as db:
            records = db.execute(
                """SELECT p.charge_id, p.occurred_at, p.refunded_at,
                          o.price_xtr, o.duration_days
                   FROM payments p JOIN orders o ON p.payload = o.payload
                   WHERE o.telegram_id = ? ORDER BY p.occurred_at DESC, p.charge_id
                   LIMIT 100""",
                (row["telegram_id"],),
            ).fetchall()
        return {"environment": "TEST", "payments": [dict(item) for item in records]}

    @app.get("/v1/privacy/export")
    def export(request: Request):
        user = session(request)["telegram_id"]
        with store.transaction() as db:
            profile = db.execute("SELECT created_at FROM users WHERE telegram_id = ?", (user,)).fetchone()
            records = db.execute(
                """SELECT p.charge_id, p.occurred_at, p.refunded_at,
                          o.price_xtr, o.duration_days
                   FROM payments p JOIN orders o ON p.payload = o.payload
                   WHERE o.telegram_id = ? ORDER BY p.occurred_at, p.charge_id""",
                (user,),
            ).fetchall()
            tickets = support.list_owned(db, user)
            codes = db.execute(
                """SELECT r.occurred_at, p.duration_days
                   FROM redemptions r JOIN promotions p ON p.digest = r.promotion_digest
                   WHERE r.telegram_id = ? ORDER BY r.occurred_at""",
                (user,),
            ).fetchall()
        return JSONResponse({
            "telegram_id": str(user),
            "account_created_at": profile["created_at"],
            "test_payments": [dict(row) for row in records],
            "promotion_redemptions": [dict(row) for row in codes],
            "support_tickets": tickets,
        }, headers={"Content-Disposition": 'attachment; filename="arigram-data.json"'})

    @app.get("/v1/support/tickets")
    def support_history(request: Request):
        row = session(request)
        with store.transaction() as db:
            return support.list_owned(db, row["telegram_id"])

    @app.post("/v1/support/tickets", status_code=201)
    def submit_ticket(body: NewTicket, request: Request):
        row = session(request)
        ticket_id = support.create(store, row["telegram_id"], body.category, body.description, int(time.time()))
        if ticket_id is None:
            raise HTTPException(429, "Daily support limit reached")
        return {"id": ticket_id, "status": "OPEN"}

    @app.post("/v1/support/tickets/{ticket_id}/close")
    def close_ticket(ticket_id: Annotated[int, Field(ge=1, le=2**63 - 1)], request: Request):
        row = session(request)
        if not support.close(store, row["telegram_id"], ticket_id, int(time.time())):
            raise HTTPException(404, "Support ticket not found")
        return {"status": "CLOSED"}

    @app.get("/v1/control/support")
    def support_queue(request: Request):
        control_session(request)
        return support.queue(store)

    @app.post("/v1/control/support/{ticket_id}/reply")
    def reply_to_ticket(ticket_id: Annotated[int, Field(ge=1, le=2**63 - 1)], body: SupportReply, request: Request):
        row = control_session(request)
        if not support.reply(store, row, ticket_id, body.message, int(time.time())):
            raise HTTPException(409, "Support ticket no longer open")
        return {"status": "ANSWERED"}

    @app.post("/v1/promos/redeem")
    def redeem(body: RedeemPromotion, request: Request):
        row = session(request)
        user_id = row["telegram_id"]
        now = int(time.time())
        if user_id == founder_id:
            raise HTTPException(409, "Founder already has a lifetime subscription")
        try:
            promotions.redeem(store, user_id, body.code, now)
        except promotions.PromotionUnavailable:
            raise HTTPException(409, "Promotion is unavailable") from None
        return status(store, user_id, founder_id, now)

    @app.post("/v1/control/promos")
    def new_promotion(body: NewPromotion, request: Request):
        row = founder(request)
        if not totp:
            raise HTTPException(403, "MFA required")
        try:
            code = promotions.create(store, row, **body.model_dump(), now=int(time.time()))
        except promotions.PromotionUnavailable:
            raise HTTPException(403, "MFA required") from None
        return {"code": code}

    @app.post("/v1/control/elevate")
    def elevate(body: MFA, request: Request):
        row = founder(request)
        if not totp:
            raise HTTPException(503, "Control MFA is unconfigured")
        if not control.elevate(store, row, totp, body.code, int(time.time())):
            raise HTTPException(403, "MFA could not be verified")
        return {"ok": True}

    @app.get("/v1/control/summary")
    def summary(request: Request):
        control_session(request)
        with store.transaction() as db:
            users = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            ledger = db.execute(
                """SELECT COUNT(*) AS payments, COUNT(p.refunded_at) AS refunds,
                          COALESCE(SUM(CASE WHEN p.refunded_at IS NULL THEN o.price_xtr END), 0)
                              AS unrefunded_xtr
                   FROM payments p JOIN orders o ON p.payload = o.payload"""
            ).fetchone()
        return {"verified_accounts": users, "telegram_test_ledger": dict(ledger)}

    @app.post("/v1/bot/test/webhook")
    async def webhook(request: Request):
        if bot is None:
            raise HTTPException(404)
        if not bot.verifies(request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")):
            raise HTTPException(403)
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 65536:
                raise HTTPException(413)
        try:
            event = Update.model_validate_json(body)
        except ValidationError:
            raise HTTPException(400, "Invalid update") from None
        try:
            await run_in_threadpool(bot.handle, event, store, int(time.time()))
        except (OrderMismatch, ValueError):
            raise HTTPException(409, "Unmatched Telegram test event") from None
        except ProviderUnavailable:
            raise HTTPException(503, "Telegram test Bot API is temporarily unavailable") from None
        return {"ok": True}

    return app
