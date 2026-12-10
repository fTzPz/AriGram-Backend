from base64 import urlsafe_b64encode
from hashlib import sha256
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient
import httpx

from aricord.server import BINDING, CALLBACK, SESSION, SESSION_TTL, create_app

ORIGIN = "https://cord.example.test"
CODE = "fixture-code"
DISCORD_ID = "900000000000000001"


class OAuthServerTest(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / "aricord.sqlite3"
        self.now = 1800000000
        self.enterContext(patch.dict(os.environ, {
            "ARICORD_DISCORD_CLIENT_ID": "900000000000000002",
            "ARICORD_DISCORD_CLIENT_SECRET": "fixture-app-secret",
            "ARICORD_DISCORD_REDIRECT_URI": ORIGIN + CALLBACK,
            "ARICORD_DB": str(self.path),
        }))
        self.provider_calls = []
        self.scope = "identify"
        self.profile_status = 200
        self.revoke_status = 200
        app = create_app(transport=httpx.MockTransport(self.discord), clock=lambda: self.now)
        self.client = TestClient(app, base_url=ORIGIN, follow_redirects=False)
        self.addCleanup(self.client.close)

    def discord(self, request):
        self.assertEqual(request.url.host, "discord.com")
        route = request.url.path.removeprefix("/api/v10")
        self.provider_calls.append(route)
        if route == "/oauth2/token":
            self.assertTrue(request.headers["Authorization"].startswith("Basic "))
            self.assertEqual(request.headers["Content-Type"], "application/x-www-form-urlencoded")
            form = parse_qs(request.content.decode())
            self.assertEqual(form["redirect_uri"], [ORIGIN + CALLBACK])
            self.assertEqual(form["grant_type"], ["authorization_code"])
            self.assertEqual(form["code"], [CODE])
            digest = sha256(form["code_verifier"][0].encode("ascii")).digest()
            self.assertEqual(urlsafe_b64encode(digest).decode().rstrip("="), self.challenge)
            return httpx.Response(200, json={
                "access_token": "fixture-access", "refresh_token": "fixture-refresh",
                "token_type": "Bearer", "scope": self.scope,
            })
        if route == "/users/@me":
            self.assertEqual(request.headers["Authorization"], "Bearer fixture-access")
            return httpx.Response(self.profile_status, json={"id": DISCORD_ID, "email": "not-returned@example.test"})
        self.assertEqual(route, "/oauth2/token/revoke")
        self.assertEqual(parse_qs(request.content.decode()), {
            "token": ["fixture-refresh"], "token_type_hint": ["refresh_token"],
        })
        return httpx.Response(self.revoke_status)

    def begin(self):
        response = self.client.post("/oauth/discord/start", headers={"Origin": ORIGIN})
        self.assertEqual(response.status_code, 303)
        self.assertIn("HttpOnly", response.headers["Set-Cookie"])
        self.assertIn("SameSite=lax", response.headers["Set-Cookie"])
        self.assertIn("Secure", response.headers["Set-Cookie"])
        location = urlsplit(response.headers["Location"])
        self.assertEqual(location.netloc, "discord.com")
        fields = parse_qs(location.query)
        self.assertEqual(fields["scope"], ["identify"])
        self.assertEqual(fields["code_challenge_method"], ["S256"])
        self.challenge = fields["code_challenge"][0]
        self.binding = self.client.cookies[BINDING]
        return fields["state"][0]

    def complete(self, state):
        return self.client.get(CALLBACK, params={"state": state, "code": CODE})

    def test_signin_revoke_and_logout(self):
        state = self.begin()
        response = self.complete(state)
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["Location"], "/")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        self.assertEqual(self.provider_calls, ["/oauth2/token", "/users/@me", "/oauth2/token/revoke"])
        self.assertEqual(self.client.get("/session").json(), {"discord_id": DISCORD_ID})
        token = self.client.cookies[SESSION]
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT digest FROM aricord_sessions").fetchone()[0],
                             sha256(token.encode()).hexdigest())
            self.assertEqual(db.execute("SELECT count(*) FROM aricord_oauth_challenges").fetchone()[0], 0)
        for value in (token.encode(), b"fixture-access", b"fixture-refresh", CODE.encode()):
            self.assertNotIn(value, self.path.read_bytes())
        self.assertEqual(self.client.post("/session/logout", headers={"Origin": "https://other.example.test"}).status_code, 403)
        self.assertEqual(self.client.post("/session/logout", headers={"Origin": ORIGIN}).status_code, 303)
        self.client.cookies.set(SESSION, token)
        self.assertEqual(self.client.get("/session").status_code, 401)

    def test_wrong_browser_and_replay(self):
        state = self.begin()
        self.client.cookies.clear()
        self.assertEqual(self.complete(state).status_code, 400)
        self.assertEqual(self.provider_calls, [])
        self.client.cookies.set(BINDING, self.binding)
        self.assertEqual(self.complete(state).status_code, 303)
        self.client.cookies.set(BINDING, self.binding)
        self.assertEqual(self.complete(state).status_code, 400)
        self.assertEqual(len(self.provider_calls), 3)

    def test_discord_refusal_and_duplicate_callback(self):
        state = self.begin()
        params = [("state", state), ("code", CODE), ("code", CODE)]
        self.assertEqual(self.client.get(CALLBACK, params=params).status_code, 400)
        denied = self.client.get(CALLBACK, params={"state": state, "error": "access_denied"})
        self.assertEqual(denied.status_code, 400)
        self.assertEqual(self.provider_calls, [])
        self.assertEqual(self.complete(state).status_code, 400)

    def test_profile_failure_revokes_grant(self):
        state = self.begin()
        self.profile_status = 503
        self.assertEqual(self.complete(state).status_code, 502)
        self.assertEqual(self.provider_calls[-1], "/oauth2/token/revoke")
        self.assertEqual(self.client.get("/session").status_code, 401)

    def test_unexpected_scope_revokes_grant(self):
        self.scope = "identify email"
        self.assertEqual(self.complete(self.begin()).status_code, 502)
        self.assertEqual(self.provider_calls, ["/oauth2/token", "/oauth2/token/revoke"])

    def test_failed_revocation_does_not_issue_session(self):
        self.revoke_status = 503
        self.assertEqual(self.complete(self.begin()).status_code, 502)
        self.assertEqual(self.client.get("/session").status_code, 401)

    def test_signin_rate_limit_and_session_expiry(self):
        self.assertEqual(self.client.post("/oauth/discord/start").status_code, 403)
        for _ in range(10):
            state = self.begin()
        limited = self.client.post("/oauth/discord/start", headers={"Origin": ORIGIN})
        self.assertEqual(limited.status_code, 429)
        self.assertEqual(self.complete(state).status_code, 303)
        self.now += SESSION_TTL
        self.assertEqual(self.client.get("/session").status_code, 401)
        self.begin()
