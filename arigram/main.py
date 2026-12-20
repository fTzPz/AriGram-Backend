import logging
import os
import re
import sqlite3
import time
from pathlib import Path
from typing import Annotated, Literal

import jwt
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field, StrictInt, StringConstraints, ValidationError
from starlette.concurrency import run_in_threadpool

from arigram import (
    ari_ai, control, guard, notes, promotions, releases, rub_payments, support, vpn_access, vpn_pairing, vpn_profiles,
)
from arigram.themes import Palette
from arigram import cloud, cloud_native, messenger, deployment, rub_offers, vpn_billing
from arigram.bot import ProviderUnavailable, TestBot, Update
from arigram.catalog import Catalog, NodeId, Pool, Report
from arigram.config import https_origin
from arigram.identity import (
    OIDC_CALLBACK, REQUIRED_CLAIMS, CodeExchangeError, LoginChallengeError,
    TelegramCodeFlow, TelegramIdentity, telegram_id,
)
from arigram.network_checks import NetworkChecks, wants_games, wants_orbit, wants_services, wants_streaming
from arigram.request_security import RequestSecurityMiddleware, origin_key
from arigram.store import LOGIN_CHALLENGE_TTL, Store
from arigram.subscriptions import PREMIUM_TERM_DAYS, OrderMismatch, TrialUnavailable, start_trial, status, trial_window

SESSION = "__Host-ari_session"
CHALLENGE = "__Host-ari_challenge"
OIDC_BROWSER = "__Host-ari_oidc"
COOKIE_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")
ASSETS = Path(__file__).with_name("assets")
LOGIN_LOG = logging.getLogger("uvicorn.error.arigram.login")


def login_failure(status_code: int, detail: str, reason: str, diagnostic: str | None = None) -> HTTPException:
    LOGIN_LOG.warning("Telegram sign-in rejected: %s", diagnostic or reason)
    return HTTPException(status_code, detail, headers={"X-AriGram-Login-Result": reason})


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


async def webhook_body(request: Request) -> bytearray:
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 65536:
            raise HTTPException(413)
        body.extend(chunk)
    return body


def create_app() -> FastAPI:
    deployment_configuration = deployment.require_startup_configuration()
    database_path = Path(os.getenv("ARIGRAM_DB", "data/arigram.sqlite3"))
    if (deployment_configuration["mode"] == "pilot" and database_path.exists()
            and not deployment.database_permissions(database_path)):
        raise ValueError("AriGram deployment database permissions are unsafe")
    store = Store(database_path)
    if deployment_configuration["mode"] == "pilot" and not deployment.database_permissions(store.path):
        raise ValueError("AriGram deployment database permissions are unsafe")
    founder_setting = os.getenv("ARIGRAM_FOUNDER_TELEGRAM_ID")
    founder_id = telegram_id(int(founder_setting)) if founder_setting else None
    client_id = os.getenv("ARIGRAM_TELEGRAM_CLIENT_ID")
    identity = TelegramIdentity(client_id) if client_id else None
    oidc_secret = os.getenv("ARIGRAM_TELEGRAM_OIDC_CLIENT_SECRET")
    oidc = None
    if oidc_secret:
        if identity is None:
            raise ValueError("Telegram OIDC requires a client ID")
        oidc = TelegramCodeFlow(identity.client_id, oidc_secret, os.getenv("ARIGRAM_PUBLIC_ORIGIN", ""))
    catalog = Catalog(os.getenv("ARIGRAM_VPN_CATALOG"))
    managed_vpn = vpn_access.ManagedVPN(
        store, os.getenv("ARIGRAM_VPN_ACCESS_NODES"), os.getenv("ARIGRAM_VPN_CREDENTIAL_KEY"),
        os.getenv("ARIGRAM_PUBLIC_ORIGIN"), founder_id,
    )
    network_checks = NetworkChecks(os.getenv("ARIVPN_NETWORK_CHECKS_FILE"))
    if deployment_configuration["mode"] == "pilot":
        with store.transaction() as db:
            deployment.verify_credentials(db, os.getenv("ARIGRAM_VPN_CREDENTIAL_KEY"))
    totp = os.getenv("ARIGRAM_CONTROL_TOTP_SECRET")
    if totp and not re.fullmatch(r"[A-Z2-7]{32}", totp):
        raise ValueError("Control requires a random 160-bit base32 TOTP secret")
    test_token = os.getenv("ARIGRAM_TEST_BOT_TOKEN")
    vpn_test_offers = vpn_billing.load_offers(os.getenv("ARIVPN_TEST_OFFERS_JSON"))
    if vpn_test_offers and not test_token:
        raise ValueError("VPN Stars test offers require the test bot")
    bot = TestBot(
        test_token, os.environ["ARIGRAM_TEST_WEBHOOK_SECRET"],
        int(os.environ["ARIGRAM_TEST_30_DAY_PRICE_XTR"]), founder_id,
        vpn=managed_vpn, offers=vpn_test_offers, origin=os.getenv("ARIGRAM_PUBLIC_ORIGIN"),
    ) if test_token else None
    shop_id = os.getenv("ARIGRAM_YOOKASSA_TEST_SHOP_ID")
    yookassa = rub_payments.YooKassa(
        shop_id, os.environ["ARIGRAM_YOOKASSA_TEST_SECRET"],
        os.environ["ARIGRAM_YOOKASSA_TEST_WEBHOOK_TOKEN"],
        int(os.getenv("ARIGRAM_YOOKASSA_TEST_30_DAY_PRICE_KOPECKS")
            or rub_offers.DEFAULT_30_DAY_PRICE_KOPECKS),
        os.environ["ARIGRAM_PUBLIC_ORIGIN"],
    ) if shop_id else None
    pay_bot_name = os.getenv("ARIGRAM_PAY_TEST_BOT_USERNAME", "")
    if pay_bot_name and not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{1,28}[Bb][Oo][Tt]", pay_bot_name):
        raise ValueError("Invalid AriGram Pay test bot username")
    release_list = releases.load(os.getenv("ARIGRAM_RELEASES_JSON"))
    ai_key = os.getenv("ARIGRAM_OPENAI_API_KEY")
    ai_model = os.getenv("ARIGRAM_AI_MODEL", "gpt-5.4-mini")
    ai_daily_limit = int(os.getenv("ARIGRAM_AI_DAILY_LIMIT", "100"))
    if ai_daily_limit < 1:
        raise ValueError("AriAI daily limit must be positive")

    app = FastAPI(title="AriGram", version="1.1.0", docs_url=None, redoc_url=None, openapi_url=None)
    public_origin = os.getenv("ARIGRAM_PUBLIC_ORIGIN")
    app.add_middleware(RequestSecurityMiddleware,
                       public_origin=https_origin(public_origin) if public_origin else None)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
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

    def set_cookie(response: Response, name: str, value: str, age: int, *, same_site: Literal["strict", "lax"] = "strict"):
        response.set_cookie(name, value, max_age=age, secure=True, httponly=True, samesite=same_site)

    @app.get("/")
    def index():
        return FileResponse(ASSETS / "index.html")

    @app.get("/app.js")
    def javascript():
        return FileResponse(ASSETS / "app.js", media_type="text/javascript")

    @app.get("/app.css")
    def stylesheet():
        return FileResponse(ASSETS / "app.css", media_type="text/css")

    @app.get("/tools.js")
    def tools_javascript():
        return FileResponse(ASSETS / "tools.js", media_type="text/javascript")

    @app.get("/vpn.js")
    def vpn_javascript():
        return FileResponse(ASSETS / "vpn.js", media_type="text/javascript")

    @app.get("/cloud.js")
    def cloud_javascript():
        return FileResponse(ASSETS / "cloud.js", media_type="text/javascript")

    @app.get("/v1/tools")
    def tool_configuration():
        return {
            "ai_available": bool(ai_key),
            "releases": release_list,
            "test_stars_url": f"https://t.me/{pay_bot_name}" if bot and pay_bot_name else None,
        }

    @app.get("/health")
    def health():
        try:
            with store.transaction() as db:
                db.execute("SELECT 1 FROM users LIMIT 1").fetchone()
        except (OSError, sqlite3.Error):
            return JSONResponse({"ok": False}, status_code=503)
        return {"ok": True}

    @app.get("/ready")
    def readiness():
        ready = deployment.live_readiness(store, deployment_configuration, managed_vpn.nodes)
        return JSONResponse({"ready": ready}, status_code=200 if ready else 503)

    @app.post("/v1/login/challenge")
    def challenge(response: Response):
        if oidc is not None:
            return {"mode": "redirect"}
        if identity is None:
            raise HTTPException(503, "Telegram Login is unconfigured")
        nonce = store.create_nonce(int(time.time()))
        set_cookie(response, CHALLENGE, nonce, LOGIN_CHALLENGE_TTL)
        return {"client_id": identity.client_id, "nonce": nonce, "expires_in": LOGIN_CHALLENGE_TTL}

    @app.post("/v1/login/telegram")
    def login(payload: Login, request: Request, response: Response):
        if oidc is not None:
            raise HTTPException(410, "Restart Telegram sign-in")
        if identity is None:
            raise HTTPException(503, "Telegram Login is unconfigured")
        nonce = request.cookies.get(CHALLENGE, "")
        if not COOKIE_PATTERN.fullmatch(nonce):
            raise login_failure(401, "Session or login challenge required", "challenge-cookie")
        try:
            user_id = identity.verify(payload.id_token, nonce)
        except jwt.PyJWKClientConnectionError:
            raise login_failure(503, "Telegram Login is temporarily unavailable", "provider-keys") from None
        except LoginChallengeError:
            raise login_failure(401, "Telegram sign-in could not be verified", "challenge-mismatch") from None
        except jwt.MissingRequiredClaimError as error:
            reason = f"missing-{error.claim}" if error.claim in REQUIRED_CLAIMS else "missing-claim"
            raise login_failure(401, "Telegram sign-in could not be verified", "token", reason) from None
        except (jwt.PyJWTError, ValueError, TypeError) as error:
            raise login_failure(401, "Telegram sign-in could not be verified", "token", type(error).__name__) from None
        now = int(time.time())
        token = store.sign_in(nonce, user_id, now)
        if token is None:
            raise login_failure(401, "Login challenge expired or already used", "challenge-expired")
        previous = request.cookies.get(SESSION, "")
        if COOKIE_PATTERN.fullmatch(previous):
            store.sign_out(previous)
        set_cookie(response, SESSION, token, 86400)
        response.delete_cookie(CHALLENGE, secure=True, httponly=True, samesite="strict")
        LOGIN_LOG.info("Telegram sign-in confirmed")
        return status(store, user_id, founder_id, now)

    @app.post("/v1/login/oidc/start")
    def start_oidc(request: Request, response: Response):
        if oidc is None:
            raise HTTPException(404)
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
            raise HTTPException(415)
        previous = request.cookies.get(SESSION, "")
        state, browser_key, nonce, verifier = store.create_oidc_challenge(
            previous if COOKIE_PATTERN.fullmatch(previous) else None, int(time.time()),
        )
        set_cookie(response, OIDC_BROWSER, browser_key, LOGIN_CHALLENGE_TTL, same_site="lax")
        return {"authorization_url": oidc.authorization_url(state, nonce, verifier)}

    def finish_oidc(result: str | None = None, *, clear_challenge: bool = True):
        response = RedirectResponse("/" if result is None else f"/?login={result}", status_code=303)
        if clear_challenge:
            response.delete_cookie(OIDC_BROWSER, secure=True, httponly=True, samesite="lax")
        return response

    @app.get(OIDC_CALLBACK)
    def complete_oidc(request: Request):
        if oidc is None or identity is None:
            raise HTTPException(404)
        states = request.query_params.getlist("state")
        browser_key = request.cookies.get(OIDC_BROWSER, "")
        if len(states) != 1 or not COOKIE_PATTERN.fullmatch(states[0]) or not COOKIE_PATTERN.fullmatch(browser_key):
            return finish_oidc("challenge", clear_challenge=False)
        oidc_challenge = store.consume_oidc_challenge(states[0], browser_key, int(time.time()))
        if oidc_challenge is None:
            return finish_oidc("challenge", clear_challenge=False)
        errors = request.query_params.getlist("error")
        codes = request.query_params.getlist("code")
        if errors == ["access_denied"] and not codes:
            return finish_oidc("cancelled")
        if errors or len(codes) != 1 or not re.fullmatch(r"[!-~]{1,2048}", codes[0]):
            return finish_oidc("provider")
        try:
            id_token = oidc.exchange(codes[0], oidc_challenge["verifier"])
            user_id = identity.verify(id_token, oidc_challenge["nonce"])
        except (CodeExchangeError, jwt.PyJWKClientConnectionError) as error:
            LOGIN_LOG.warning("Telegram redirect sign-in could not reach provider: %s", type(error).__name__)
            return finish_oidc("provider")
        except (jwt.PyJWTError, ValueError, TypeError) as error:
            LOGIN_LOG.warning("Telegram redirect sign-in could not verify token: %s", type(error).__name__)
            return finish_oidc("verify")
        token = store.open_session(user_id, int(time.time()), oidc_challenge["previous_session_digest"])
        response = finish_oidc()
        set_cookie(response, SESSION, token, 86400)
        LOGIN_LOG.info("Telegram redirect sign-in confirmed")
        return response

    @app.post("/v1/logout")
    def logout(request: Request, response: Response):
        store.sign_out(cookie(request, SESSION))
        response.delete_cookie(SESSION, secure=True, httponly=True, samesite="strict")
        return {"ok": True}

    @app.get("/v1/subscription")
    def subscription(request: Request):
        row = session(request)
        return status(store, row["telegram_id"], founder_id, int(time.time()))

    @app.post("/v1/subscription/trial")
    def subscription_trial(request: Request):
        user_id = session(request)["telegram_id"]
        now = int(time.time())
        try:
            start_trial(store, user_id, founder_id, now)
        except TrialUnavailable:
            raise HTTPException(409, "AriGram Premium trial is unavailable for this account") from None
        return status(store, user_id, founder_id, now)

    @app.exception_handler(cloud.Conflict)
    async def cloud_conflict(_request: Request, _error: cloud.Conflict):
        return JSONResponse({"detail": "Cloud preferences changed on another device"}, status_code=409)

    @app.get("/v1/cloud/settings")
    def cloud_settings(request: Request):
        user_id = session(request)["telegram_id"]
        with store.transaction() as db:
            result = cloud.read(db, user_id)
        # Node IDs are preferences, never credentials or a grant of VPN access.
        return {**result, "available_node_ids": sorted(set(catalog.nodes) | set(managed_vpn.nodes))}

    @app.put("/v1/cloud/settings")
    def save_cloud(body: cloud.Save, request: Request):
        user_id = session(request)["telegram_id"]
        if set(body.preferences.favorite_node_ids) - (set(catalog.nodes) | set(managed_vpn.nodes)):
            raise HTTPException(422, "Choose favorite nodes from the configured AriVPN catalog")
        try:
            return cloud.save(store, user_id, body, int(time.time()))
        except cloud.ConsentRequired:
            raise HTTPException(422, "Cloud synchronization requires explicit consent") from None

    @app.post("/v1/cloud/settings/pause")
    def pause_cloud(body: cloud.Pause, request: Request):
        return cloud.pause(store, session(request)["telegram_id"], body.revision, int(time.time()))

    @app.delete("/v1/cloud/settings")
    def delete_cloud(revision: Annotated[int, Field(ge=0, le=2**53 - 2)], request: Request):
        return cloud.delete(store, session(request)["telegram_id"], revision, int(time.time()))

    @app.exception_handler(cloud_native.InvalidAccess)
    async def cloud_native_invalid_access(_request: Request, _error: cloud_native.InvalidAccess):
        return JSONResponse({"detail": "Cloud authorization is invalid or expired"}, status_code=401)

    @app.exception_handler(cloud_native.InvalidRequest)
    async def cloud_native_invalid_request(_request: Request, _error: cloud_native.InvalidRequest):
        return JSONResponse({"detail": "Cloud request is invalid, expired or belongs to another account"}, status_code=404)

    @app.exception_handler(cloud_native.LimitReached)
    async def cloud_native_limit(_request: Request, _error: cloud_native.LimitReached):
        return JSONResponse({"detail": "Too many recent Cloud requests"}, status_code=429,
                            headers={"Retry-After": str(cloud_native.REQUEST_TTL)})

    @app.exception_handler(cloud_native.DuplicateToken)
    async def cloud_native_duplicate(_request: Request, _error: cloud_native.DuplicateToken):
        return JSONResponse({"detail": "Generate a fresh Cloud credential"}, status_code=409)

    def cloud_bearer(request: Request) -> str:
        return cloud_native.bearer(request.headers.get("authorization", ""))

    @app.post("/v1/cloud/native/requests")
    def cloud_native_start(body: cloud_native.Start, request: Request):
        managed_vpn.require_configured()
        result = cloud_native.start(store, cloud_bearer(request), body,
                                    request.client.host if request.client else "", int(time.time()), managed_vpn.origin)
        return JSONResponse(result, status_code=200 if result["state"] == "active" else 201)

    @app.post("/v1/cloud/native/requests/inspect")
    def cloud_native_inspect(body: cloud_native.Inspect, request: Request):
        return cloud_native.inspect(store, body.code, session(request)["telegram_id"], int(time.time()))

    @app.post("/v1/cloud/native/requests/approve", status_code=204)
    def cloud_native_approve(body: cloud_native.Approval, request: Request):
        try:
            cloud_native.approve(store, body, session(request)["telegram_id"], int(time.time()))
        except cloud.ConsentRequired:
            raise HTTPException(422, "Explicit consent to this Cloud grant is required") from None
        return Response(status_code=204)

    @app.get("/v1/cloud/native/access")
    def cloud_native_status(request: Request):
        result = cloud_native.status(store, cloud_bearer(request), int(time.time()))
        return JSONResponse(result, status_code=200 if result["state"] == "active" else 202)

    @app.delete("/v1/cloud/native/access", status_code=202)
    def cloud_native_revoke(request: Request):
        cloud_native.revoke(store, cloud_bearer(request), request.client.host if request.client else "", int(time.time()))
        return {"state": "revoked"}

    @app.get("/v1/cloud/native/settings")
    def cloud_native_settings(request: Request):
        result = cloud_native.read(store, cloud_bearer(request), int(time.time()))
        return {**result, "available_node_ids": sorted(set(catalog.nodes) | set(managed_vpn.nodes))}

    @app.put("/v1/cloud/native/settings")
    def cloud_native_save(body: cloud.Save, request: Request):
        if set(body.preferences.favorite_node_ids) - (set(catalog.nodes) | set(managed_vpn.nodes)):
            raise HTTPException(422, "Choose favorite nodes from the configured AriVPN catalog")
        try:
            return cloud_native.save(store, cloud_bearer(request), body, int(time.time()))
        except cloud.ConsentRequired:
            raise HTTPException(422, "Cloud synchronization requires explicit consent") from None

    @app.get("/v1/cloud/native/grants")
    def cloud_native_grants(request: Request):
        return cloud_native.list_grants(store, session(request)["telegram_id"], int(time.time()))

    @app.post("/v1/cloud/native/grants/{grant_id}/revoke", status_code=204)
    def cloud_native_revoke_owned(grant_id: cloud_native.GrantId, request: Request):
        cloud_native.revoke_owned(store, grant_id, session(request)["telegram_id"], int(time.time()))
        return Response(status_code=204)

    @app.post("/v1/themes/export")
    def export_theme(body: Palette, request: Request):
        account = status(store, session(request)["telegram_id"], founder_id, int(time.time()))
        if not account["all_arigram_features"]:
            raise HTTPException(403, "AriGram Premium required")
        return body.export()

    @app.get("/v1/notes")
    def personal_notes(request: Request):
        user_id = session(request)["telegram_id"]
        with store.transaction() as db:
            return {"notes": notes.list_owned(db, user_id)}

    @app.put("/v1/notes/{note_id}")
    def save_note(note_id: notes.NoteId, note: notes.NoteInput, request: Request):
        user_id = session(request)["telegram_id"]
        try:
            return notes.save(store, user_id, note_id, note, int(time.time()))
        except notes.Conflict:
            raise HTTPException(409, "Note changed on another device") from None
        except notes.LimitReached:
            raise HTTPException(422, "Maximum number of personal notes reached") from None
        except notes.NotFound:
            raise HTTPException(404, "Note not found") from None

    @app.delete("/v1/notes/{note_id}", status_code=204)
    def delete_note(
        note_id: notes.NoteId, revision: Annotated[int, Field(ge=1, le=2**53 - 1)], request: Request,
    ):
        user_id = session(request)["telegram_id"]
        try:
            notes.delete(store, user_id, note_id, revision)
        except notes.Conflict:
            raise HTTPException(409, "Note changed on another device") from None

    @app.get("/v1/privacy/sessions")
    def privacy_sessions(request: Request):
        result = store.session_summary(cookie(request, SESSION), int(time.time()))
        if result is None:
            raise HTTPException(401, "Session expired")
        return result

    @app.delete("/v1/privacy/sessions/others")
    def revoke_other_sessions(request: Request):
        result = store.revoke_other_sessions(cookie(request, SESSION), int(time.time()))
        if result is None:
            raise HTTPException(401, "Session expired")
        return {"revoked": result}

    @app.post("/v1/ai/assist")
    def assistant(prompt: ari_ai.AssistantInput, request: Request):
        user_id = session(request)["telegram_id"]
        if not prompt.own_text:
            raise HTTPException(422, "Consent to process your own text is required")
        if not ai_key:
            raise HTTPException(503, "AriAI is unconfigured")
        now = int(time.time())
        account = status(store, user_id, founder_id, now)
        user_limit = 3 if account["plan"] == "FREE" else 20
        if not ari_ai.reserve(store, user_id, now, user_limit, ai_daily_limit):
            raise HTTPException(429, "Daily AriAI allowance reached")
        try:
            return {"text": ari_ai.generate(ai_key, ai_model, prompt)}
        except ari_ai.Unavailable:
            raise HTTPException(503, "AriAI is temporarily unavailable") from None

    @app.post("/v1/guard/message")
    async def guard_message(request: Request):
        session(request)
        # Bound the body before parsing, and do not echo user-supplied content.
        payload = bytearray()
        async for chunk in request.stream():
            if len(payload) + len(chunk) > 65536:
                raise HTTPException(413, "Request too large")
            payload.extend(chunk)
        try:
            body = GuardMessage.model_validate_json(payload)
        except ValidationError:
            raise HTTPException(422, "Provide 1 to 4000 characters") from None
        return guard.inspect_message(body.text)

    @app.get("/v1/vpn/catalog")
    def vpn_catalog(request: Request, pool: Pool | None = None):
        now = int(time.time())
        premium = False
        if SESSION in request.cookies:
            account = status(store, session(request)["telegram_id"], founder_id, now, include_trial=False)
            premium = account["plan"] in ("PREMIUM", "LIFETIME_PREMIUM")
        return {"servers": catalog.list(store, now, pool=pool, premium=premium)}

    @app.get("/v1/control/vpn")
    def vpn_control(request: Request):
        control_session(request)
        return {"servers": catalog.list(store, int(time.time()), control=True)}

    @app.get("/v1/control/vpn/managed")
    def managed_node_status(request: Request):
        control_session(request)
        return {"nodes": managed_vpn.node_status(int(time.time()))}

    @app.post("/v1/vpn/health/{node_id}")
    def vpn_health(node_id: NodeId, report: Report, request: Request):
        node = catalog.authenticate(node_id, request.headers.get("authorization", ""))
        if node is None:
            raise HTTPException(401, "Invalid node authorization")
        if not catalog.record(store, node, report, int(time.time())):
            raise HTTPException(409, "Health report is outside its time window or already recorded")
        return {"ok": True}

    @app.exception_handler(vpn_access.Unavailable)
    async def managed_vpn_unavailable(_request: Request, error: vpn_access.Unavailable):
        return JSONResponse({"detail": str(error)}, status_code=503)

    @app.exception_handler(vpn_access.DeviceNotFound)
    async def managed_vpn_device_missing(_request: Request, _error: vpn_access.DeviceNotFound):
        return JSONResponse({"detail": "VPN device not found"}, status_code=404)

    @app.exception_handler(vpn_access.DeviceLimit)
    async def managed_vpn_device_limit(_request: Request, _error: vpn_access.DeviceLimit):
        return JSONResponse({"detail": "VPN device limit reached for this plan"}, status_code=409)

    @app.exception_handler(vpn_access.InvalidSubscription)
    async def managed_vpn_invalid_subscription(_request: Request, _error: vpn_access.InvalidSubscription):
        return JSONResponse({"detail": "VPN subscription is invalid or expired"}, status_code=401)

    @app.exception_handler(RequestValidationError)
    async def validation_failed(request: Request, error: RequestValidationError):
        if request.url.path.startswith("/v1/native/"):
            return JSONResponse({"detail": "Invalid device request"}, status_code=422)
        if request.url.path.startswith("/v1/cloud/"):
            return JSONResponse({"detail": "Invalid AriGram Cloud preferences"}, status_code=422)
        if request.url.path.startswith("/v1/vpn/pairings"):
            return JSONResponse({"detail": "Invalid AriVPN pairing request"}, status_code=422)
        return await request_validation_exception_handler(request, error)

    @app.exception_handler(vpn_pairing.InvalidPairing)
    async def pairing_missing(_request: Request, _error: vpn_pairing.InvalidPairing):
        return JSONResponse({"detail": "AriVPN pairing is invalid, expired or already used"}, status_code=404)

    @app.post("/v1/vpn/pairings", status_code=201)
    def vpn_start_pairing(body: vpn_pairing.Start, request: Request):
        managed_vpn.require_configured()
        try:
            host = request.client.host if request.client else ""
            return vpn_pairing.start(store, body, host, int(time.time()), managed_vpn.origin)
        except vpn_pairing.LimitReached:
            raise HTTPException(429, "Too many active AriVPN pairing requests",
                                headers={"Retry-After": str(vpn_pairing.PAIRING_TTL)}) from None
        except vpn_pairing.DuplicateRequest:
            raise HTTPException(409, "Generate fresh AriVPN pairing credentials") from None

    @app.post("/v1/vpn/pairings/inspect")
    def vpn_inspect_pairing(body: vpn_pairing.Approval, request: Request):
        account = session(request)
        managed_vpn.require_configured()
        return {**vpn_pairing.inspect(store, body.code, int(time.time())), "telegram_id": account["telegram_id"]}

    @app.post("/v1/vpn/pairings/approve", status_code=204)
    def vpn_approve_pairing(body: vpn_pairing.Approval, request: Request):
        managed_vpn.require_configured()
        vpn_pairing.approve(store, body.code, cookie(request, SESSION), int(time.time()))
        return Response(status_code=204)

    @app.post("/v1/vpn/pairings/exchange")
    def vpn_finish_pairing(body: vpn_pairing.Exchange):
        managed_vpn.require_configured()
        registered = vpn_pairing.exchange(store, managed_vpn, body.proof, int(time.time()))
        if registered is None:
            return JSONResponse({"state": "awaiting_approval"}, status_code=202,
                                headers={"Retry-After": str(vpn_pairing.POLL_INTERVAL)})
        return registered

    @app.post("/v1/vpn/pairings/cancel", status_code=202)
    def vpn_cancel_pairing(body: vpn_pairing.Exchange, request: Request):
        managed_vpn.require_configured()
        try:
            host = request.client.host if request.client else ""
            vpn_pairing.cancel(store, managed_vpn, body.proof, host, int(time.time()))
        except vpn_pairing.LimitReached:
            raise HTTPException(429, "Too many recent AriVPN pairing requests",
                                headers={"Retry-After": str(vpn_pairing.CANCEL_RECOVERY_TTL)}) from None
        return {"state": "canceled"}

    def native_token(request: Request) -> str:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not vpn_access.TOKEN_PATTERN.fullmatch(token):
            raise HTTPException(401, "Invalid AriVPN authorization")
        return token

    @app.get("/v1/vpn/native/subscription")
    def vpn_native_subscription(request: Request):
        now = int(time.time())
        profile = managed_vpn.native_subscription(native_token(request), now)
        accept = request.headers.get("accept", "")
        return network_checks.manifest(profile, managed_vpn.nodes, now, services=wants_services(accept), games=wants_games(accept), streaming=wants_streaming(accept)) if wants_orbit(accept) else profile

    @app.delete("/v1/vpn/native/subscription", status_code=202)
    def vpn_native_logout(request: Request):
        return managed_vpn.revoke_native(native_token(request), int(time.time()))

    @app.get("/v1/vpn/devices")
    def vpn_devices(request: Request):
        return managed_vpn.list_devices(session(request)["telegram_id"], int(time.time()))

    @app.post("/v1/vpn/devices", status_code=201)
    def vpn_create_device(body: vpn_access.DeviceInput, request: Request):
        return managed_vpn.create_device(session(request)["telegram_id"], body, int(time.time()))

    @app.patch("/v1/vpn/devices/{device_id}")
    def vpn_rename_device(device_id: vpn_access.DeviceId, body: vpn_access.DeviceName, request: Request):
        return managed_vpn.rename_device(session(request)["telegram_id"], device_id, body)

    @app.post("/v1/vpn/devices/{device_id}/activate")
    def vpn_activate(device_id: vpn_access.DeviceId, request: Request):
        try:
            result = managed_vpn.activate_link(session(request)["telegram_id"], device_id, int(time.time()))
        except vpn_access.LinkExists:
            raise HTTPException(409, "Existing subscription requires explicit renewal") from None
        if result["state"] == "pending":
            return JSONResponse(result, status_code=202, headers={"Retry-After": str(result["retry_after"])})
        return result

    @app.post("/v1/vpn/devices/{device_id}/subscription-link")
    def vpn_subscription_link(device_id: vpn_access.DeviceId, request: Request):
        return managed_vpn.issue_link(session(request)["telegram_id"], device_id, int(time.time()))

    @app.post("/v1/vpn/devices/{device_id}/reset-profiles")
    def vpn_reset_profiles(device_id: vpn_access.DeviceId, request: Request):
        return managed_vpn.issue_link(session(request)["telegram_id"], device_id, int(time.time()),
                                      reset_profiles=True)

    @app.delete("/v1/vpn/devices/{device_id}", status_code=202)
    def vpn_revoke_device(device_id: vpn_access.DeviceId, request: Request):
        return managed_vpn.revoke_device(session(request)["telegram_id"], device_id, int(time.time()))

    @app.get("/v1/vpn/sub/{token}")
    def vpn_subscription_download(request: Request, token: str, format: Literal["vless", "arigram", "plain"] = "vless"):
        now = int(time.time())
        profile = managed_vpn.subscription(token, now)
        headers = {"profile-title": "base64:QXJpVlBO", "profile-update-interval": "1",
                   "x-arivpn-expires-at": str(profile["expires_at"])}
        if format == "arigram":
            accept = request.headers.get("accept", "")
            if wants_orbit(accept):
                profile = network_checks.manifest(profile, managed_vpn.nodes, now, services=wants_services(accept), games=wants_games(accept), streaming=wants_streaming(accept))
            return JSONResponse(profile, headers=headers)
        return Response(vpn_profiles.subscription_text(profile["servers"], plain=format == "plain"),
                        media_type="text/plain", headers=headers)

    def managed_node(request: Request, node_id: str):
        node = managed_vpn.authenticate(node_id, request.headers.get("authorization", ""))
        if node is None:
            raise HTTPException(401, "Invalid node authorization")
        return node

    @app.get("/v1/vpn/nodes/{node_id}/lease")
    def vpn_node_lease(node_id: NodeId, request: Request):
        return managed_vpn.lease(managed_node(request, node_id), int(time.time()))

    @app.post("/v1/vpn/nodes/{node_id}/ack")
    def vpn_node_ack(node_id: NodeId, body: vpn_access.NodeAck, request: Request):
        node = managed_node(request, node_id)
        if not managed_vpn.acknowledge(node, body, int(time.time())):
            raise HTTPException(409, "Node lease is expired or superseded")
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

    def rub_account(request: Request) -> int:
        user_id = session(request)["telegram_id"]
        if yookassa is None:
            raise HTTPException(404)
        if user_id == founder_id:
            raise HTTPException(409, "Founder already has a lifetime subscription")
        if request.method == "POST" and (
            origin_key(request.headers.get("origin", yookassa.origin)) != origin_key(yookassa.origin)
        ):
            raise HTTPException(403, "Unexpected checkout origin")
        return user_id

    @app.get("/v1/payments/rub")
    def rub_checkout_info(request: Request):
        user_id = rub_account(request)
        order = rub_payments.find_order(store, yookassa.shop_id, user_id)
        return {
            "environment": "TEST", "currency": "RUB",
            "amount_kopecks": yookassa.price, "duration_days": PREMIUM_TERM_DAYS,
            "default_offer_id": rub_offers.DEFAULT_OFFER_ID,
            "offers": [offer.view() for offer in yookassa.offers],
            "latest_order": rub_payments.order_view(order) if order else None,
        }

    @app.post("/v1/payments/rub/checkout")
    def rub_checkout(request: Request, body: rub_payments.CheckoutRequest | None = None):
        user_id = rub_account(request)
        try:
            return rub_payments.start(store, yookassa, user_id, int(time.time()), body)
        except rub_payments.PendingOrderConflict as conflict:
            raise HTTPException(409, {
                "code": "pending_order", "message": "An existing RUB order has different terms",
                "order": rub_payments.order_view(conflict.order),
            }) from None
        except rub_payments.OrderNotFound:
            raise HTTPException(404, "RUB order not found") from None
        except (rub_payments.ServiceUnavailable, OrderMismatch):
            raise HTTPException(503, "YooKassa test checkout is unavailable") from None

    @app.post("/v1/payments/rub/{order_id}/refresh")
    def rub_checkout_refresh(order_id: rub_payments.OrderID, request: Request):
        user_id = rub_account(request)
        try:
            order = rub_payments.refresh(store, yookassa, user_id, order_id)
        except rub_payments.OrderNotFound:
            raise HTTPException(404, "RUB order not found") from None
        except (rub_payments.ServiceUnavailable, OrderMismatch):
            raise HTTPException(503, "YooKassa test checkout is unavailable") from None
        return {"order": order, "subscription": status(store, user_id, founder_id, int(time.time()))}

    @app.post("/v1/payments/rub/webhook/{token}")
    async def rub_webhook(token: str, request: Request):
        if yookassa is None or not yookassa.verifies(token):
            raise HTTPException(404)
        body = await webhook_body(request)
        try:
            event = rub_payments.Event.model_validate_json(body)
        except ValidationError:
            raise HTTPException(400, "Invalid YooKassa notification") from None
        try:
            await run_in_threadpool(rub_payments.handle_event, store, yookassa, event)
        except OrderMismatch:
            raise HTTPException(409, "Unmatched YooKassa test event") from None
        except rub_payments.ServiceUnavailable:
            raise HTTPException(503, "YooKassa test API is temporarily unavailable") from None
        return {"ok": True}

    @app.get("/v1/privacy/export")
    def export(request: Request):
        user = session(request)["telegram_id"]
        with store.transaction() as db:
            profile = db.execute("SELECT created_at FROM users WHERE telegram_id = ?", (user,)).fetchone()
            trial = trial_window(db, user)
            records = db.execute(
                """SELECT p.charge_id, p.occurred_at, p.refunded_at,
                          o.price_xtr, o.duration_days
                   FROM payments p JOIN orders o ON p.payload = o.payload
                   WHERE o.telegram_id = ? ORDER BY p.occurred_at, p.charge_id""",
                (user,),
            ).fetchall()
            rub_orders = db.execute(
                "SELECT * FROM rub_orders WHERE telegram_id = ? ORDER BY rowid", (user,),
            ).fetchall()
            tickets = support.list_owned(db, user)
            vpn_orders = vpn_billing.history(db, user, int(time.time()), limit=-1)
            personal = notes.list_owned(db, user)
            cloud_preferences = cloud.read(db, user)
            vpn_devices = db.execute(
                """SELECT d.id, d.name, d.platform, d.created_at, d.revoked_at,
                          s.expires_at AS subscription_expires_at
                   FROM vpn_access_devices d LEFT JOIN vpn_access_subscriptions s ON s.device_id = d.id
                   WHERE d.telegram_id = ? ORDER BY d.created_at, d.id""", (user,),
            ).fetchall()
            ai_usage = db.execute(
                "SELECT day, calls FROM ai_usage WHERE telegram_id = ? ORDER BY day", (user,),
            ).fetchall()
            codes = db.execute(
                """SELECT r.occurred_at, p.duration_days
                   FROM redemptions r JOIN promotions p ON p.digest = r.promotion_digest
                   WHERE r.telegram_id = ? ORDER BY r.occurred_at""",
                (user,),
            ).fetchall()
        return JSONResponse({
            "telegram_id": str(user),
            "account_created_at": profile["created_at"],
            "premium_trial": trial,
            "test_payments": [dict(row) for row in records],
            "vpn_test_orders": vpn_orders,
            "yookassa_test_orders": [rub_payments.order_view(order) for order in rub_orders],
            "promotion_redemptions": [dict(row) for row in codes],
            "support_tickets": tickets,
            "personal_notes": personal,
            "cloud_preferences": cloud_preferences,
            "vpn_devices": [dict(row) for row in vpn_devices],
            "ai_daily_usage": [dict(row) for row in ai_usage],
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
            rub_ledger = db.execute(
                """SELECT COUNT(*) AS payments,
                          COALESCE(SUM(price_kopecks - refunded_kopecks), 0) AS unrefunded_kopecks
                   FROM rub_orders WHERE status = 'succeeded' AND shop_id = ?""",
                (yookassa.shop_id if yookassa else None,),
            ).fetchone()
            vpn_ledger = db.execute(
                """SELECT COUNT(*) AS payments, COUNT(p.refunded_at) AS refunds,
                          COALESCE(SUM(CASE WHEN p.refunded_at IS NULL THEN o.price_xtr END), 0) AS unrefunded_xtr
                   FROM vpn_purchase_payments p JOIN vpn_purchase_orders o ON p.payload = o.payload"""
            ).fetchone()
            open_tickets = db.execute(
                "SELECT COUNT(*) FROM support_tickets WHERE status = 'OPEN'",
            ).fetchone()[0]
        return {
            "verified_accounts": users,
            "telegram_test_ledger": dict(ledger),
            "rub_test_ledger": dict(rub_ledger),
            "vpn_test_ledger": dict(vpn_ledger),
            "open_tickets": open_tickets,
        }

    @app.get("/v1/vpn/purchases")
    def vpn_purchases(request: Request):
        user = session(request)["telegram_id"]
        now = int(time.time())
        with store.transaction(write=True) as db:
            try:
                ready = managed_vpn.purchase_ready(db, now)
            except vpn_access.Unavailable:
                ready = False
            return {"environment": "telegram_test", "configured": bool(bot and vpn_test_offers),
                    "checkout_ready": bool(bot and vpn_test_offers and ready and user != founder_id),
                    "offers": [offer.model_dump() for offer in vpn_test_offers],
                    "entitlement": vpn_billing.entitlement(db, user, now),
                    "application": managed_vpn.purchase_state(db, user, now),
                    "orders": vpn_billing.history(db, user, now)}

    @app.post("/v1/bot/test/webhook")
    async def webhook(request: Request):
        if bot is None:
            raise HTTPException(404)
        if not bot.verifies(request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")):
            raise HTTPException(403)
        body = await webhook_body(request)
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

    messenger.register(app, store, session, founder_id, public_origin)
    return app
