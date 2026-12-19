import base64
import hashlib
import json
import os
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

import httpx
import jwt
import pyotp
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from arigram import promotions
from arigram.bot import TestBot
from arigram.identity import ISSUER, OIDC_CALLBACK, TelegramIdentity
from arigram.main import create_app
from arigram.store import Store, digest
from arigram.subscriptions import (
    DAY, TRIAL_TERM_DAYS, OrderMismatch, TrialUnavailable, authorize_checkout, create_order, record_payment,
    start_trial, status,
)

FOUNDER_ID = 6872024982
FREE_ID = FOUNDER_ID + 1
CLIENT_ID = "8265738127"
TOTP_SECRET = "NBSWY3DPEHPK3PXP" * 2
WEBHOOK_SECRET = "A" * 40


class ServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.jwk = jwt.PyJWK.from_dict(
            jwt.algorithms.RSAAlgorithm.to_jwk(cls.key.public_key(), as_dict=True),
            algorithm="RS256",
        )

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db_path = Path(directory.name) / "data.sqlite3"
        self.env = {
            "ARIGRAM_DB": str(self.db_path),
            "ARIGRAM_FOUNDER_TELEGRAM_ID": str(FOUNDER_ID),
            "ARIGRAM_TELEGRAM_CLIENT_ID": CLIENT_ID,
            "ARIGRAM_CONTROL_TOTP_SECRET": TOTP_SECRET,
        }
        with patch.dict(os.environ, self.env, clear=True):
            self.client = TestClient(create_app(), base_url="https://arigram.example")
        self.addCleanup(self.client.close)
        self.store = Store(self.db_path)

    def signed(self, nonce, user_id=FOUNDER_ID, **changes):
        now = int(time.time())
        claims = {
            "iss": ISSUER, "aud": CLIENT_ID, "sub": "persistent-subject",
            "id": user_id, "iat": now, "exp": now + 300, "nonce": nonce,
        }
        claims.update(changes)
        return jwt.encode(claims, self.key, algorithm="RS256")

    def exchange(self, token):
        with patch("jwt.PyJWKClient.get_signing_key_from_jwt", return_value=self.jwk):
            return self.client.post("/v1/login/telegram", json={"id_token": token})

    def sign_in(self, user_id=FOUNDER_ID):
        res = self.client.post("/v1/login/challenge")
        self.assertEqual(res.status_code, 200)
        return self.exchange(self.signed(res.json()["nonce"], user_id))

    def test_founder_gets_lifetime_without_payment_and_mfa_is_separate(self):
        response = self.sign_in()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {
            "role": "FOUNDER", "plan": "LIFETIME_PREMIUM", "title": "Founder & Developer",
            "price": 0, "expires_at": None, "all_arigram_features": True,
        })
        self.assertEqual(self.client.get("/v1/control/summary").status_code, 403)
        code = pyotp.TOTP(TOTP_SECRET).now()
        self.assertEqual(self.client.post("/v1/control/elevate", json={"code": code}).status_code, 200)
        self.assertEqual(self.client.post("/v1/control/elevate", json={"code": code}).status_code, 403)
        self.assertEqual(self.client.get("/v1/control/summary").json()["verified_accounts"], 1)
        self.assertEqual(self.client.post("/v1/logout").status_code, 200)
        self.assertEqual(self.client.get("/v1/subscription").status_code, 401)

    def test_palette_export_checks_session_entitlement_and_exact_colors(self):
        path = "/v1/themes/export"
        colors = {"accent": "#713ac1", "surface": "#000000", "bubble": "#ffffff"}
        self.assertEqual(self.client.post(path, json=colors).status_code, 401)
        self.sign_in(FREE_ID)
        self.assertEqual(self.client.post(path, json=colors).status_code, 403)
        self.assertEqual(self.client.post(path, json={**colors, "role": "FOUNDER"}).status_code, 422)
        self.client.post("/v1/subscription/trial")
        response = self.client.post(path, json=colors)
        self.assertEqual(response.status_code, 200)
        self.assertIn("chat_messageTextOut=-16777216", response.json()["attheme"])
        self.assertIn("windowFg: #ffffff;", response.json()["tdesktop-palette"])
        self.client.post("/v1/logout")
        self.sign_in()
        self.assertEqual(self.client.post(path, json=colors).json()["aritheme"], "ARI1\n#713ac1\n#000000\n#ffffff\n")
        for value in ["url(file:///test)", "#ff00ff\nrun", "#123", 123456]:
            self.assertEqual(self.client.post(path, json={**colors, "accent": value}).status_code, 422)

    def test_trial_requires_verified_free_account_and_is_once_per_account(self):
        path = "/v1/subscription/trial"
        self.assertEqual(self.client.post(path).status_code, 401)
        self.sign_in(FOUNDER_ID)
        self.assertEqual(self.client.post(path).status_code, 409)
        self.sign_in(FREE_ID)
        self.assertEqual(self.client.post(path, headers={"Origin": "https://different.example"}).status_code, 403)
        normal = self.client.get("/v1/subscription").json()
        self.assertEqual(normal["plan"], "FREE")
        self.assertTrue(normal["trial"]["available"])
        now = int(time.time())
        with patch("arigram.main.time.time", return_value=now):
            with ThreadPoolExecutor(max_workers=4) as executor:
                results = list(executor.map(lambda _: self.client.post(path), range(4)))
        expected = {"available": False, "active": True, "started_at": now, "expires_at": now + TRIAL_TERM_DAYS * DAY}
        for result in results:
            self.assertEqual(result.status_code, 200, result.text)
            self.assertEqual(result.json()["trial"], expected)
            self.assertEqual(result.json()["plan"], "PREMIUM")
            self.assertTrue(result.json()["all_arigram_features"])
        account = self.client.get("/v1/privacy/export").json()
        self.assertEqual(account["premium_trial"], {"started_at": now, "expires_at": expected["expires_at"]})
        expired = status(self.store, FREE_ID, FOUNDER_ID, expected["expires_at"])
        self.assertEqual(expired["plan"], "FREE")
        self.assertFalse(expired["trial"]["active"])
        self.assertFalse(expired["trial"]["available"])
        with self.assertRaises(TrialUnavailable):
            start_trial(self.store, FREE_ID, FOUNDER_ID, expected["expires_at"])

    def test_trial_and_purchase_expire_independently_and_refund_preserves_trial(self):
        self.sign_in(FREE_ID)
        now = int(time.time())
        start_trial(self.store, FREE_ID, FOUNDER_ID, now)
        trial_deadline = now + DAY * TRIAL_TERM_DAYS
        paid_at = now + DAY
        payload = create_order(self.store, FREE_ID, 25, paid_at)
        self.assertTrue(authorize_checkout(self.store, FREE_ID, payload, 25, "XTR", "trial-checkout", paid_at))
        record_payment(self.store, FREE_ID, payload, 25, "XTR", "trial-payment", paid_at)
        paid = status(self.store, FREE_ID, FOUNDER_ID, paid_at)
        self.assertEqual(paid["expires_at"], paid_at + 30 * DAY)
        self.assertEqual(paid["trial"]["expires_at"], trial_deadline)
        record_payment(self.store, FREE_ID, payload, 25, "XTR", "trial-payment", paid_at + 1, refund=True)
        restored = status(self.store, FREE_ID, FOUNDER_ID, paid_at + 1)
        self.assertEqual(restored["expires_at"], trial_deadline)
        self.assertTrue(restored["trial"]["active"])
        self.assertEqual(status(self.store, FREE_ID, FOUNDER_ID, paid_at + 1, include_trial=False)["plan"], "FREE")

    def test_existing_premium_does_not_consume_or_allow_the_trial(self):
        self.sign_in(FREE_ID)
        now = int(time.time())
        payload = create_order(self.store, FREE_ID, 25, now)
        self.assertTrue(authorize_checkout(self.store, FREE_ID, payload, 25, "XTR", "paid-checkout", now))
        record_payment(self.store, FREE_ID, payload, 25, "XTR", "paid-payment", now)
        self.assertEqual(self.client.post("/v1/subscription/trial").status_code, 409)
        active = self.client.get("/v1/subscription").json()["trial"]
        self.assertFalse(active["available"])
        self.assertIsNone(active["started_at"])
        record_payment(self.store, FREE_ID, payload, 25, "XTR", "paid-payment", now, refund=True)
        eligible = self.client.get("/v1/subscription").json()["trial"]
        self.assertTrue(eligible["available"])

    def redirect_client(self):
        config = {
            **self.env, "ARIGRAM_TELEGRAM_OIDC_CLIENT_SECRET": "local-test-client-secret",
            "ARIGRAM_PUBLIC_ORIGIN": str(self.client.base_url),
        }
        with patch.dict(os.environ, config, clear=True):
            client = TestClient(create_app(), base_url=self.client.base_url, follow_redirects=False)
        self.addCleanup(client.close)
        return client

    def test_redirect_login_validates_pkce_and_grants_founder_once(self):
        client = self.redirect_client()
        self.assertEqual(client.post("/v1/login/challenge").json(), {"mode": "redirect"})
        self.assertEqual(client.post("/v1/login/oidc/start").status_code, 415)
        start = client.post("/v1/login/oidc/start", json={})
        challenge_cookie = start.headers["set-cookie"]
        for attribute in ("HttpOnly", "Secure", "SameSite=lax", "Path=/"):
            self.assertIn(attribute, challenge_cookie)
        authorization = urlsplit(start.json()["authorization_url"])
        self.assertEqual(f"{authorization.scheme}://{authorization.netloc}{authorization.path}", f"{ISSUER}/auth")
        query = {key: value[0] for key, value in parse_qs(authorization.query).items()}
        self.assertEqual(query["scope"], "openid profile")
        self.assertEqual(query["code_challenge_method"], "S256")
        self.assertEqual(query["redirect_uri"], f"https://arigram.example{OIDC_CALLBACK}")
        callback = {"code": "local-authorization-code", "state": query["state"]}
        token = self.signed(query["nonce"], user_id=str(FOUNDER_ID), preferred_username="DifferentName")

        def exchange(url, *, data, auth, follow_redirects, timeout):
            self.assertEqual(url, f"{ISSUER}/token")
            self.assertEqual(auth, (CLIENT_ID, "local-test-client-secret"))
            self.assertFalse(follow_redirects)
            self.assertEqual(data["code"], callback["code"])
            self.assertEqual(data["redirect_uri"], query["redirect_uri"])
            digest = hashlib.sha256(data["code_verifier"].encode()).digest()
            self.assertEqual(base64.urlsafe_b64encode(digest).decode().rstrip("="), query["code_challenge"])
            return httpx.Response(200, json={"id_token": token}, request=httpx.Request("POST", url))

        with (patch("arigram.identity.httpx.post", side_effect=exchange) as token_request,
              patch("jwt.PyJWKClient.get_signing_key_from_jwt", return_value=self.jwk)):
            other_browser = self.redirect_client()
            self.assertEqual(other_browser.get(OIDC_CALLBACK, params=callback).headers["location"], "/?login=challenge")
            self.assertEqual(client.get(OIDC_CALLBACK, params={
                **callback, "state": "x" * 43,
            }).headers["location"], "/?login=challenge")
            token_request.assert_not_called()
            result = client.get(OIDC_CALLBACK, params=callback)
            self.assertEqual(result.status_code, 303)
            self.assertEqual(result.headers["location"], "/")
            self.assertIn("SameSite=strict", result.headers.get_list("set-cookie")[1])
            self.assertEqual(client.get(OIDC_CALLBACK, params=callback).headers["location"], "/?login=challenge")
            token_request.assert_called_once()

        self.assertEqual(client.get("/v1/subscription").json()["plan"], "LIFETIME_PREMIUM")
        self.assertEqual(client.get("/v1/control/summary").status_code, 403)

    def test_redirect_login_rejects_expired_cancelled_and_unverified_identity(self):
        client = self.redirect_client()

        def start():
            response = client.post("/v1/login/oidc/start", json={})
            query = urlsplit(response.json()["authorization_url"]).query
            return {key: value[0] for key, value in parse_qs(query).items()}

        expired = start()
        with self.store.transaction(write=True) as db:
            db.execute("UPDATE oidc_challenges SET expires_at = 0")
        self.assertEqual(client.get(OIDC_CALLBACK, params={
            "state": expired["state"], "code": "expired",
        }).headers["location"], "/?login=challenge")
        cancelled = start()
        self.assertEqual(client.get(OIDC_CALLBACK, params={
            "state": cancelled["state"], "error": "access_denied", "error_description": "never reflect this",
        }).headers["location"], "/?login=cancelled")

        for changes in ({"nonce": "wrong"}, {"aud": "wrong"}, {"iss": "wrong"}, {"exp": 1}):
            with self.subTest(changes=changes):
                flow = start()
                claims = {"nonce": flow["nonce"], **changes}
                token = self.signed(user_id=FREE_ID, preferred_username="Savlinzy", **claims)
                with (patch("arigram.main.TelegramCodeFlow.exchange", return_value=token),
                      patch("jwt.PyJWKClient.get_signing_key_from_jwt", return_value=self.jwk)):
                    result = client.get(OIDC_CALLBACK, params={
                        "state": flow["state"], "code": "ignored",
                    })
                self.assertEqual(result.headers["location"], "/?login=verify")
                self.assertEqual(client.get("/v1/subscription").status_code, 401)

        flow = start()
        token = self.signed(flow["nonce"], FREE_ID, preferred_username="Savlinzy")
        with (patch("arigram.main.TelegramCodeFlow.exchange", return_value=token),
              patch("jwt.PyJWKClient.get_signing_key_from_jwt", return_value=self.jwk)):
            response = client.get(OIDC_CALLBACK, params={"state": flow["state"], "code": "ignored"})
        self.assertEqual(response.headers["location"], "/")
        self.assertEqual(client.get("/v1/subscription").json()["role"], "USER")
        self.assertEqual(client.get("/v1/control/summary").status_code, 403)

    def test_pilot_guard_authentication_bounds_and_no_echo(self):
        path = "/v1/guard/message"
        self.assertEqual(self.client.post(path, json={"text": "Send your password"}).status_code, 401)
        self.sign_in(FREE_ID)
        result = self.client.post(path, json={"text": "Send your password"})
        self.assertEqual(result.status_code, 200)
        self.assertIn("CREDENTIAL_REQUEST", result.json()["signals"])
        invalid = self.client.post(path, json={"text": "SECRET" * 700})
        self.assertEqual(invalid.status_code, 422)
        self.assertNotIn("SECRET", invalid.text)
        self.assertEqual(self.client.post(path, json={"text": " "}).status_code, 422)
        self.assertEqual(self.client.post(path, content=b"x" * 65537).status_code, 413)

    def test_pilot_session_overview_isolation(self):
        path = "/v1/privacy/sessions"
        revoke = path + "/others"
        self.assertEqual(self.client.get(path).status_code, 401)
        self.assertEqual(self.client.delete(revoke).status_code, 401)
        self.sign_in(FREE_ID)
        now = int(time.time())
        other = self.store.sign_in(self.store.create_nonce(now), FREE_ID, now)
        unrelated = self.store.sign_in(self.store.create_nonce(now), FOUNDER_ID, now)
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["other_sessions"], 1)
        self.assertNotIn(other, response.text)
        self.assertEqual(self.client.delete(revoke).json(), {"revoked": 1})
        self.assertIsNone(self.store.session(other, now))
        self.assertIsNotNone(self.store.session(unrelated, now))
        self.assertEqual(self.client.get(path).json()["other_sessions"], 0)
        self.assertEqual(self.client.get("/v1/subscription").status_code, 200)
        self.assertEqual(self.client.delete(revoke).json(), {"revoked": 0})

    def test_free_identity_cannot_elevate(self):
        response = self.sign_in(FREE_ID)
        self.assertEqual(response.json()["plan"], "FREE")
        code = pyotp.TOTP(TOTP_SECRET).now()
        self.assertEqual(self.client.post("/v1/control/elevate", json={"code": code}).status_code, 403)

    def test_support_ownership_founder_reply_and_export(self):
        create = "/v1/support/tickets"
        ticket = {"category": "VPN", "description": "Connection drops when changing networks."}
        self.assertEqual(self.client.post(create, json=ticket).status_code, 401)
        self.sign_in(FREE_ID)
        created = self.client.post(create, json=ticket)
        self.assertEqual(created.status_code, 201)
        ticket_id = created.json()["id"]
        reply_path = f"/v1/control/support/{ticket_id}/reply"
        reply = {"message": "Check the profile endpoint and try again."}
        self.assertEqual(self.client.get("/v1/control/support").status_code, 403)
        self.assertEqual(self.client.post(reply_path, json=reply).status_code, 403)

        self.sign_in(FOUNDER_ID + 2)
        self.assertEqual(self.client.get(create).json(), [])
        self.assertEqual(self.client.post(f"{create}/{ticket_id}/close").status_code, 404)
        self.assertEqual(self.client.get("/v1/privacy/export").json()["support_tickets"], [])

        self.sign_in()
        self.assertEqual(self.client.get("/v1/control/support").status_code, 403)
        self.assertEqual(self.client.post(reply_path, json=reply).status_code, 403)
        code = pyotp.TOTP(TOTP_SECRET).now()
        self.assertEqual(self.client.post("/v1/control/elevate", json={"code": code}).status_code, 200)
        queue = self.client.get("/v1/control/support").json()
        self.assertEqual([item["id"] for item in queue], [ticket_id])
        self.assertNotIn("telegram_id", queue[0])
        self.assertEqual(self.client.post(reply_path, json=reply).json(), {"status": "ANSWERED"})
        self.assertEqual(self.client.post(reply_path, json=reply).status_code, 409)
        self.assertEqual(self.client.get("/v1/control/support").json(), [])
        with self.store.transaction() as db:
            audited = db.execute("SELECT COUNT(*) FROM control_audit WHERE action = ?",
                                 (f"support_reply:{ticket_id}",)).fetchone()[0]
            self.assertEqual(audited, 1)

        self.sign_in(FREE_ID)
        answered = self.client.get(create).json()[0]
        self.assertEqual(answered["reply"], reply["message"])
        self.assertEqual(answered["status"], "ANSWERED")
        for _ in range(2):
            self.assertEqual(self.client.post(f"{create}/{ticket_id}/close").json(), {"status": "CLOSED"})
        exported = self.client.get("/v1/privacy/export").json()["support_tickets"][0]
        self.assertEqual(exported["description"], ticket["description"])
        self.assertEqual(exported["status"], "CLOSED")

    def test_support_validates_message_and_limits_tickets(self):
        self.sign_in(FREE_ID)
        endpoint = "/v1/support/tickets"
        self.assertEqual(self.client.post(endpoint, json={
            "category": "BUG", "description": " " * 20,
        }).status_code, 422)
        self.assertEqual(self.client.post(endpoint, json={
            "category": "INVALID", "description": "A valid text description",
        }).status_code, 422)
        ticket = {"category": "BUG", "description": "A valid text description"}
        for _ in range(5):
            self.assertEqual(self.client.post(endpoint, json=ticket).status_code, 201)
        self.assertEqual(self.client.post(endpoint, json=ticket).status_code, 429)

    def test_vpn_catalog_requires_fresh_authorized_health_and_applies_tier(self):
        endpoint = "/v1/vpn/catalog"
        self.assertEqual(self.client.get(endpoint).json(), {"servers": []})
        manifest = self.db_path.with_name("vpn-nodes.json")
        free_token = "F" * 43
        premium_token = "P" * 43
        manifest.write_text(json.dumps([
            {"id": "test-eu", "pool": "EUROPE", "country": "DE", "host": "eu.example.invalid",
             "port": 51820, "tier": "FREE", "token_digest": digest(free_token)},
            {"id": "test-mobile", "pool": "MOBILE", "country": "FI", "host": "mobile.example.invalid",
             "port": 51820, "tier": "PREMIUM", "token_digest": digest(premium_token)},
        ]))
        with patch.dict(os.environ, self.env | {"ARIGRAM_VPN_CATALOG": str(manifest)}, clear=True):
            self.client = TestClient(create_app(), base_url="https://arigram.example")
        self.addCleanup(self.client.close)
        now = int(time.time())
        report = {"observed_at": now, "ready": True, "load_percent": 12}
        free_health = "/v1/vpn/health/test-eu"
        free_auth = {"Authorization": f"Bearer {free_token}"}
        self.assertEqual(self.client.get(endpoint).json(), {"servers": []})
        self.assertEqual(self.client.post(free_health, json=report).status_code, 401)
        self.assertEqual(self.client.post(free_health, json=report,
                         headers={"Authorization": f"Bearer {premium_token}"}).status_code, 401)
        self.assertEqual(self.client.post(free_health, json=report | {"observed_at": now - 121},
                         headers=free_auth).status_code, 409)
        self.assertEqual(self.client.post(free_health, json=report, headers=free_auth).status_code, 200)
        self.assertEqual(self.client.post(free_health, json=report, headers=free_auth).status_code, 409)
        self.assertEqual(self.client.post("/v1/vpn/health/test-mobile", json=report,
                         headers={"Authorization": f"Bearer {premium_token}"}).status_code, 200)
        public = self.client.get(endpoint).json()["servers"]
        self.assertEqual([server["id"] for server in public], ["test-eu"])
        self.assertNotIn("token_digest", public[0])

        self.sign_in(FREE_ID)
        self.assertEqual(self.client.get(endpoint, params={"pool": "MOBILE"}).json(), {"servers": []})
        self.assertEqual(self.client.get("/v1/control/vpn").status_code, 403)
        self.sign_in()
        mobile = self.client.get(endpoint, params={"pool": "MOBILE"}).json()["servers"]
        self.assertEqual([server["id"] for server in mobile], ["test-mobile"])
        self.assertEqual(self.client.get("/v1/control/vpn").status_code, 403)
        code = pyotp.TOTP(TOTP_SECRET).now()
        self.assertEqual(self.client.post("/v1/control/elevate", json={"code": code}).status_code, 200)
        admin = self.client.get("/v1/control/vpn").json()["servers"]
        self.assertEqual([server["state"] for server in admin], ["READY", "READY"])
        with self.store.transaction(write=True) as db:
            db.execute("UPDATE vpn_health SET observed_at = ? WHERE node_id = ?", (now - 121, "test-mobile"))
        self.assertEqual(self.client.get(endpoint, params={"pool": "MOBILE"}).json(), {"servers": []})
        self.assertEqual(self.client.get("/v1/control/vpn").json()["servers"][1]["state"], "UNKNOWN")

    def test_vpn_catalog_filters_american_and_asia_pacific_nodes(self):
        manifest = self.db_path.with_name("vpn-nodes.json")
        regions = (
            ("test-us", "AMERICAS", "US", "U" * 43),
            ("test-sg", "ASIA_PACIFIC", "SG", "S" * 43),
        )
        manifest.write_text(json.dumps([
            {
                "id": node_id,
                "pool": pool,
                "country": country,
                "host": f"{node_id}.example.invalid",
                "port": 51820,
                "tier": "FREE",
                "token_digest": digest(token),
            }
            for node_id, pool, country, token in regions
        ]))
        with patch.dict(os.environ, self.env | {"ARIGRAM_VPN_CATALOG": str(manifest)}, clear=True):
            client = TestClient(create_app(), base_url="https://arigram.example")
        self.addCleanup(client.close)
        report = {"observed_at": int(time.time()), "ready": True, "load_percent": 12}
        for node_id, _, _, token in regions:
            response = client.post(f"/v1/vpn/health/{node_id}", json=report,
                                   headers={"Authorization": f"Bearer {token}"})
            self.assertEqual(response.status_code, 200)
        for node_id, pool, country, _ in regions:
            with self.subTest(pool=pool):
                response = client.get("/v1/vpn/catalog", params={"pool": pool})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(
                    [(node["id"], node["pool"], node["country"]) for node in response.json()["servers"]],
                    [(node_id, pool, country)],
                )

    def test_claim_validation_and_replay(self):
        response = self.client.post("/v1/login/challenge")
        nonce = response.json()["nonce"]
        now = int(time.time())
        invalid = (
            self.signed(nonce, aud="another-client"),
            self.signed(nonce, iss="https://example.test"),
            self.signed(nonce, exp=now - 60),
            self.signed(nonce, iat=now - 600),
            self.signed(nonce, iat=now + 600),
            self.signed("another-nonce"),
            self.signed(nonce, user_id=True),
            self.signed(nonce, user_id="0" + str(FOUNDER_ID)),
            self.signed(nonce, user_id=str(1 << 52)),
            self.signed(nonce, user_id="@founder"),
            jwt.encode({"id": FOUNDER_ID}, "a" * 32, algorithm="HS256"),
            jwt.encode({"id": FOUNDER_ID}, None, algorithm="none"),
        )
        for token in invalid:
            with self.subTest(token_length=len(token)):
                self.assertEqual(self.exchange(token).status_code, 401)
        good = self.signed(nonce, user_id=str(FOUNDER_ID))
        verified = self.exchange(good)
        self.assertEqual(verified.status_code, 200)
        self.assertEqual(verified.json()["role"], "FOUNDER")
        self.assertEqual(self.exchange(good).headers["x-arigram-login-result"], "challenge-cookie")
        self.client.cookies.set("__Host-ari_challenge", nonce)
        replay = self.exchange(good)
        self.assertEqual(replay.status_code, 401)
        self.assertEqual(replay.headers["x-arigram-login-result"], "challenge-expired")

    def test_checkout_binding_and_concurrent_payment_delivery(self):
        now = int(time.time())
        order = create_order(self.store, FREE_ID, 100, now)
        self.assertFalse(authorize_checkout(self.store, FOUNDER_ID, order, 100, "XTR", "q", now))
        self.assertFalse(authorize_checkout(self.store, FREE_ID, order, 99, "XTR", "q", now))
        self.assertFalse(authorize_checkout(self.store, FREE_ID, order, 100, "EUR", "q", now))
        self.assertTrue(authorize_checkout(self.store, FREE_ID, order, 100, "XTR", "q", now))
        self.assertFalse(authorize_checkout(self.store, FREE_ID, order, 100, "XTR", "different", now))
        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(
                lambda _: record_payment(self.store, FREE_ID, order, 100, "XTR", "charge", now),
                range(8),
            ))
        self.assertEqual(sum(outcomes), 1)
        self.assertEqual(status(self.store, FREE_ID, FOUNDER_ID, now)["expires_at"], now + 30 * DAY)
        self.assertEqual(status(self.store, FREE_ID, FOUNDER_ID, now + 30 * DAY)["plan"], "FREE")
        with self.assertRaises(OrderMismatch):
            record_payment(self.store, FREE_ID, order, 1, "XTR", "different", now)

    def test_renewal_refund_and_reverse_order_delivery(self):
        now = int(time.time())
        orders = [create_order(self.store, FREE_ID, 100, now) for _ in range(3)]
        for index, order in enumerate(orders):
            self.assertTrue(authorize_checkout(self.store, FREE_ID, order, 100, "XTR", str(index), now))
        for index in range(2):
            record_payment(self.store, FREE_ID, orders[index], 100, "XTR", str(index), now + index)
        self.assertEqual(status(self.store, FREE_ID, None, now)["expires_at"], now + 60 * DAY)
        self.assertTrue(record_payment(self.store, FREE_ID, orders[1], 100, "XTR", "1", now + 20, refund=True))
        self.assertFalse(record_payment(self.store, FREE_ID, orders[1], 100, "XTR", "1", now + 20, refund=True))
        self.assertTrue(record_payment(self.store, FREE_ID, orders[2], 100, "XTR", "2", now + 30, refund=True))
        self.assertFalse(record_payment(self.store, FREE_ID, orders[2], 100, "XTR", "2", now + 2))
        self.assertEqual(status(self.store, FREE_ID, None, now)["expires_at"], now + 30 * DAY)

    def test_promotion_requires_mfa_and_is_atomically_limited(self):
        parameters = {"duration_days": 30, "max_uses": 1, "validity_days": 7}
        self.sign_in()
        self.assertEqual(self.client.post("/v1/control/promos", json=parameters).status_code, 403)
        code = pyotp.TOTP(TOTP_SECRET).now()
        self.assertEqual(self.client.post("/v1/control/elevate", json={"code": code}).status_code, 200)
        created = self.client.post("/v1/control/promos", json=parameters)
        self.assertEqual(created.status_code, 200)
        promo = created.json()["code"]
        self.assertEqual(self.client.post("/v1/promos/redeem", json={"code": promo}).status_code, 409)
        users = (FREE_ID, FREE_ID + 1)
        now = int(time.time())
        for user in users:
            self.sign_in(user)

        def redeem(user):
            try:
                promotions.redeem(self.store, user, promo, now)
            except promotions.PromotionUnavailable:
                return False
            return True

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(redeem, users))
        self.assertEqual(sum(outcomes), 1)
        winner = users[outcomes.index(True)]
        self.assertEqual(self.sign_in(winner).json()["plan"], "PREMIUM")
        self.assertEqual(self.client.post("/v1/promos/redeem", json={"code": promo}).status_code, 409)
        payload = self.client.get("/v1/privacy/export").json()
        self.assertEqual(payload["telegram_id"], str(winner))
        self.assertEqual(payload["promotion_redemptions"], [{"occurred_at": now, "duration_days": 30}])
        other = users[outcomes.index(False)]
        self.assertEqual(self.sign_in(other).json()["plan"], "FREE")
        self.assertEqual(self.client.get("/v1/privacy/export").json()["promotion_redemptions"], [])
        self.assertEqual(self.client.post("/v1/control/promos", json=parameters).status_code, 403)

    def test_webhook_authentication_and_subscription_visibility(self):
        env = self.env | {
            "ARIGRAM_TEST_BOT_TOKEN": "1234:test_token",
            "ARIGRAM_TEST_WEBHOOK_SECRET": WEBHOOK_SECRET,
            "ARIGRAM_TEST_30_DAY_PRICE_XTR": "100",
        }
        with patch.dict(os.environ, env, clear=True):
            bot_client = TestClient(create_app(), base_url="https://arigram.example")
        self.addCleanup(bot_client.close)
        endpoint = "/v1/bot/test/webhook"
        now = int(time.time())
        headers = {"X-Telegram-Bot-Api-Secret-Token": WEBHOOK_SECRET}
        order = create_order(self.store, FREE_ID, 100, now)
        checkout = {"update_id": 1, "pre_checkout_query": {
            "id": "req", "from": {"id": FREE_ID}, "invoice_payload": order,
            "currency": "XTR", "total_amount": 100,
        }}
        self.assertEqual(bot_client.post(endpoint, json=checkout).status_code, 403)
        with patch.object(TestBot, "send") as send:
            self.assertEqual(bot_client.post(endpoint, json=checkout, headers=headers).status_code, 200)
            send.assert_called_once_with("answerPreCheckoutQuery", pre_checkout_query_id="req", ok=True)
        payment = {"update_id": 2, "message": {
            "date": now, "chat": {"id": FREE_ID, "type": "private"}, "from": {"id": FREE_ID},
            "successful_payment": {
                "invoice_payload": order, "currency": "XTR", "total_amount": 100,
                "telegram_payment_charge_id": "test-charge",
            },
        }}
        self.assertEqual(bot_client.post(endpoint, json=payment, headers=headers).status_code, 200)
        self.assertEqual(bot_client.post(endpoint, json=payment, headers=headers).status_code, 200)
        self.assertEqual(self.sign_in(FREE_ID).json()["plan"], "PREMIUM")
        self.assertEqual(self.client.get("/v1/subscription").json()["expires_at"], now + 30 * DAY)
        self.assertEqual(len(self.client.get("/v1/payments").json()["payments"]), 1)
        export = self.client.get("/v1/privacy/export").json()
        self.assertEqual(len(export["test_payments"]), 1)
        self.sign_in(FREE_ID + 1)
        self.assertEqual(self.client.get("/v1/payments").json()["payments"], [])
        self.assertEqual(self.client.get("/v1/privacy/export").json()["test_payments"], [])


if __name__ == "__main__":
    unittest.main()
