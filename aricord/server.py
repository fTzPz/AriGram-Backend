"""Independent HTTPS OAuth entry point for AriCord."""

import os
from pathlib import Path
import re
import sqlite3
import time
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
import httpx

from .oauth import CLIENT_ID, TOKEN, TTL_SECONDS, DiscordConfig, OAuthChallenges, _digest

CALLBACK = "/oauth/discord/callback"
BINDING = "__Host-aricord_oauth"
SESSION = "__Host-aricord_session"
SESSION_TTL = 12 * 60 * 60
API = "https://discord.com/api/v10"
VISIBLE = re.compile(r"[!-~]{1,2048}")


class DiscordUnavailable(Exception):
    pass


class SignIn:
    def __init__(self, path, *, clock=time.time):
        self.path = path
        self.clock = clock
        with sqlite3.connect(path, timeout=5) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS aricord_sessions (
                    digest TEXT PRIMARY KEY, discord_id TEXT NOT NULL, expires_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS aricord_start_limits (
                    source TEXT PRIMARY KEY, attempts INTEGER NOT NULL, window INTEGER NOT NULL
                );
            """)

    def allow_start(self, source: str) -> bool:
        window = int(self.clock()) // 60
        with sqlite3.connect(self.path, timeout=5) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM aricord_start_limits WHERE window < ?", (window,))
            cursor = db.execute(
                "INSERT INTO aricord_start_limits VALUES (?, 1, ?) "
                "ON CONFLICT(source) DO UPDATE SET attempts = attempts + 1 WHERE attempts < 10",
                (_digest(source), window),
            )
            return cursor.rowcount == 1

    def create(self, discord_id: str, previous: str | None) -> str:
        token = OAuthChallenges.new_binding()
        now = int(self.clock())
        with sqlite3.connect(self.path, timeout=5) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM aricord_sessions WHERE expires_at <= ?", (now,))
            if previous and TOKEN.fullmatch(previous):
                db.execute("DELETE FROM aricord_sessions WHERE digest = ?", (_digest(previous),))
            db.execute(
                "INSERT INTO aricord_sessions VALUES (?, ?, ?)",
                (_digest(token), discord_id, now + SESSION_TTL),
            )
        return token

    def current(self, token: str):
        if not TOKEN.fullmatch(token):
            return None
        with sqlite3.connect(self.path, timeout=5) as db:
            row = db.execute(
                "SELECT discord_id FROM aricord_sessions WHERE digest = ? AND expires_at > ?",
                (_digest(token), int(self.clock())),
            ).fetchone()
        return row[0] if row else None

    def delete(self, token: str):
        if TOKEN.fullmatch(token):
            with sqlite3.connect(self.path, timeout=5) as db:
                db.execute("DELETE FROM aricord_sessions WHERE digest = ?", (_digest(token),))


def discord_identity(http: httpx.Client, config, secret: str, code: str, verifier: str) -> str:
    auth = (config.client_id, secret)
    try:
        response = http.post(f"{API}/oauth2/token", auth=auth, data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": config.redirect_uri,
            "code_verifier": verifier,
        })
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict):
            raise DiscordUnavailable
        access = payload.get("access_token")
        refresh = payload.get("refresh_token")
        if not isinstance(access, str) or not VISIBLE.fullmatch(access):
            raise DiscordUnavailable
        try:
            scope = payload.get("scope")
            if (not isinstance(scope, str) or set(scope.split()) != {"identify"}
                    or str(payload.get("token_type")).lower() != "bearer"):
                raise DiscordUnavailable
            response = http.get(f"{API}/users/@me", headers={"Authorization": f"Bearer {access}"})
            response.raise_for_status()
            payload = response.json()
            discord_id = payload.get("id") if isinstance(payload, dict) else None
            if not isinstance(discord_id, str) or not CLIENT_ID.fullmatch(discord_id):
                raise DiscordUnavailable
        finally:
            # The identify-only exchange has no use for a persistent Discord grant.
            if isinstance(refresh, str) and VISIBLE.fullmatch(refresh):
                token, hint = refresh, "refresh_token"
            else:
                token, hint = access, "access_token"
            response = http.post(f"{API}/oauth2/token/revoke", auth=auth, data={
                "token": token,
                "token_type_hint": hint,
            })
            response.raise_for_status()
        return discord_id
    except (httpx.HTTPError, ValueError):
        raise DiscordUnavailable from None


def _cookie(response, key: str, value: str, age: int):
    response.set_cookie(key, value, max_age=age, secure=True, httponly=True, samesite="lax")


def _clear(response, key: str):
    response.delete_cookie(key, secure=True, httponly=True, samesite="lax")
    return response


def create_app(*, transport=None, clock=time.time) -> FastAPI:
    config = DiscordConfig(
        os.environ["ARICORD_DISCORD_CLIENT_ID"], os.environ["ARICORD_DISCORD_REDIRECT_URI"],
    )
    secret = os.environ["ARICORD_DISCORD_CLIENT_SECRET"]
    callback = urlsplit(config.redirect_uri)
    if callback.path != CALLBACK or not VISIBLE.fullmatch(secret):
        raise ValueError("Invalid AriCord OAuth configuration")
    host = callback.hostname
    origin = f"https://{host}"
    db_path = Path(os.environ["ARICORD_DB"])
    db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        fd = os.open(db_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
    except FileExistsError:
        pass
    challenges = OAuthChallenges(db_path, config, clock=clock)
    sessions = SignIn(db_path, clock=clock)
    app = FastAPI(title="AriCord", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        if request.url.scheme != "https" or request.url.hostname != host or request.url.port not in (None, 443):
            response = Response(status_code=400)
        else:
            response = await call_next(request)
        response.headers.update({
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; form-action 'self' https://discord.com; "
                                       "frame-ancestors 'none'; base-uri 'none'",
        })
        return response

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request):
        signed_in = sessions.current(request.cookies.get(SESSION, "")) is not None
        if signed_in:
            form = '<form method="post" action="/session/logout"><button>Выйти</button></form>'
        else:
            form = '<form method="post" action="/oauth/discord/start"><button>Войти через Discord</button></form>'
        return '<!doctype html><html lang="ru"><meta charset="utf-8"><title>AriCord</title><h1>AriCord</h1>' + form

    @app.post("/oauth/discord/start")
    def start(request: Request):
        if request.headers.get("origin") != origin:
            return Response(status_code=403)
        source = request.client.host if request.client else "unknown"
        if not sessions.allow_start(source):
            return Response(status_code=429, headers={"Retry-After": "60"})
        binding = request.cookies.get(BINDING, "")
        if not TOKEN.fullmatch(binding):
            binding = challenges.new_binding()
        response = RedirectResponse(challenges.start(binding), status_code=303)
        # Discord returns via a cross-site top-level GET, which needs SameSite=Lax.
        _cookie(response, BINDING, binding, TTL_SECONDS)
        return response

    @app.get(CALLBACK)
    def finish(request: Request):
        params = request.query_params
        for key in ("state", "code", "error"):
            if len(params.getlist(key)) > 1:
                return Response(status_code=400)
        verifier = challenges.consume_verifier(params.get("state", ""), request.cookies.get(BINDING, ""))
        code = params.get("code", "")
        if not verifier:
            return Response(status_code=400)
        if "error" in params or not VISIBLE.fullmatch(code):
            return _clear(Response(status_code=400), BINDING)
        try:
            with httpx.Client(timeout=8, follow_redirects=False, trust_env=False, transport=transport) as http:
                discord_id = discord_identity(http, config, secret, code, verifier)
        except DiscordUnavailable:
            return _clear(Response(status_code=502), BINDING)
        response = RedirectResponse("/", status_code=303)
        token = sessions.create(discord_id, request.cookies.get(SESSION))
        _cookie(response, SESSION, token, SESSION_TTL)
        return _clear(response, BINDING)

    @app.get("/session")
    def session(request: Request):
        discord_id = sessions.current(request.cookies.get(SESSION, ""))
        if not discord_id:
            return Response(status_code=401)
        return JSONResponse({"discord_id": discord_id})

    @app.post("/session/logout")
    def logout(request: Request):
        if request.headers.get("origin") != origin:
            return Response(status_code=403)
        sessions.delete(request.cookies.get(SESSION, ""))
        return _clear(RedirectResponse("/", status_code=303), SESSION)

    return app
