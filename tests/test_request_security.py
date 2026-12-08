import asyncio
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from starlette.responses import JSONResponse

from arigram.main import SESSION, create_app
from arigram.request_security import RequestSecurityMiddleware
from arigram.store import Store


class RequestSecurityTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "data.sqlite3"
        with patch.dict(os.environ, {
            "ARIGRAM_DB": str(self.path),
            "ARIGRAM_PUBLIC_ORIGIN": "https://arigram.example:443",
        }, clear=True):
            self.client = TestClient(create_app(), base_url="https://arigram.example")
        self.addCleanup(self.client.close)
        self.store = Store(self.path)
        now = int(time.time())
        token = self.store.sign_in(self.store.create_nonce(now), 123456789, now)
        self.client.cookies.set(SESSION, token, domain="arigram.example", path="/")
        self.note_path = "/v1/notes/" + "a" * 32
        self.note = {"title": "A note", "body": "Keep my draft", "revision": 0}

    def test_oversized_declared_and_streamed_json_does_not_write(self):
        body = b" " * 65536 + json.dumps(self.note).encode()
        requests = (
            {"content": body},
            {"content": iter((body[:32000], body[32000:]))},
            {"content": body, "headers": {"Content-Length": "1"}},
        )
        for kwargs in requests:
            with self.subTest(request=tuple(kwargs)):
                headers = {"Content-Type": "application/json", **kwargs.get("headers", {})}
                response = self.client.put(self.note_path, headers=headers, content=kwargs["content"])
                self.assertEqual(response.status_code, 413)
                self.assertNotIn("Keep my draft", response.text)
                self.assertEqual(response.headers["cache-control"], "no-store")
                self.assertEqual(response.headers["strict-transport-security"], "max-age=31536000")
        self.assertEqual(self.client.get("/v1/notes").json(), {"notes": []})

    def test_body_at_limit_and_normal_writes_still_work(self):
        payload = json.dumps(self.note).encode()
        body = b" " * (65536 - len(payload)) + payload
        response = self.client.put(self.note_path, content=body, headers={
            "Content-Type": "application/json", "Origin": "https://arigram.example",
            "Sec-Fetch-Site": "same-origin",
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["strict-transport-security"], "max-age=31536000")
        self.assertEqual(response.json()["body"], self.note["body"])

    def test_cross_origin_logout_cannot_revoke_a_session(self):
        for origin in ("https://evil.example", "https://other.arigram.example", "null",
                       "http://arigram.example", "https://arigram.example:444"):
            with self.subTest(origin=origin):
                response = self.client.post("/v1/logout", headers={"Origin": origin})
                self.assertEqual(response.status_code, 403)
                self.assertEqual(response.headers["strict-transport-security"], "max-age=31536000")
                self.assertEqual(self.client.get("/v1/subscription").status_code, 200)
        self.assertEqual(self.client.post("/v1/logout", headers={
            "Origin": "https://arigram.example", "Sec-Fetch-Site": "same-origin",
        }).status_code, 200)

    def test_fetch_metadata_rejects_foreign_writes_without_origin(self):
        for site in ("cross-site", "same-site"):
            with self.subTest(site=site):
                response = self.client.put(self.note_path, json=self.note,
                                           headers={"Sec-Fetch-Site": site})
                self.assertEqual(response.status_code, 403)
        self.assertEqual(self.client.get("/v1/notes").json(), {"notes": []})
        # Native API clients need not send browser-only headers.
        self.assertEqual(self.client.put(self.note_path, json=self.note).status_code, 200)

    def test_machine_endpoints_keep_their_own_authentication(self):
        headers = {"Origin": "https://provider.example", "Sec-Fetch-Site": "cross-site"}
        cases = (
            ("/v1/bot/test/webhook", {}, 404),
            ("/v1/payments/rub/webhook/unknown-token", {}, 404),
            ("/v1/vpn/health/test-node", {"observed_at": int(time.time()),
                                       "ready": True, "load_percent": 0}, 401),
        )
        for path, body, expected in cases:
            with self.subTest(path=path):
                self.assertEqual(self.client.post(path, json=body, headers=headers).status_code, expected)
                self.assertEqual(self.client.post(path, content=b"x" * 65537,
                                                  headers=headers).status_code, 413)

    def test_checkout_and_refresh_normalize_default_port_without_weakening_origin_checks(self):
        with patch.dict(os.environ, {
            "ARIGRAM_DB": str(self.path),
            "ARIGRAM_PUBLIC_ORIGIN": "https://arigram.example:443",
            "ARIGRAM_YOOKASSA_TEST_SHOP_ID": "123456",
            "ARIGRAM_YOOKASSA_TEST_SECRET": "dummy-sandbox-secret",
            "ARIGRAM_YOOKASSA_TEST_WEBHOOK_TOKEN": "S" * 43,
            "ARIGRAM_YOOKASSA_TEST_30_DAY_PRICE_KOPECKS": "14990",
        }, clear=True):
            client = TestClient(create_app(), base_url="https://arigram.example")
        self.addCleanup(client.close)
        client.cookies.update(self.client.cookies)
        for path, target in (
            ("/v1/payments/rub/checkout", "arigram.rub_payments.start"),
            ("/v1/payments/rub/" + "b" * 32 + "/refresh", "arigram.rub_payments.refresh"),
        ):
            with self.subTest(path=path), patch(target, return_value={}) as provider:
                for headers in ({}, {"Origin": "https://arigram.example"},
                                {"Origin": "https://arigram.example:443"}):
                    provider.reset_mock()
                    self.assertEqual(client.post(path, headers=headers).status_code, 200)
                    provider.assert_called_once()
                for origin in ("https://other.arigram.example", "https://arigram.example:444", "null"):
                    provider.reset_mock()
                    self.assertEqual(client.post(path, headers={"Origin": origin}).status_code, 403)
                    provider.assert_not_called()


class RequestStreamingTests(unittest.IsolatedAsyncioTestCase):
    async def exercise(self, messages, headers=()):
        sent = []
        consumed = 0
        called = False

        async def receive():
            nonlocal consumed
            message = messages[consumed]
            consumed += 1
            return message

        async def send(message):
            sent.append(message)

        async def application(scope, receive, send):
            nonlocal called
            called = True
            message = await receive()
            self.assertFalse(message["more_body"])
            await JSONResponse({"bytes": len(message["body"])})(scope, receive, send)

        scope = {"type": "http", "method": "POST", "scheme": "https",
                 "path": "/v1/login/challenge", "headers": list(headers)}
        await RequestSecurityMiddleware(application)(scope, receive, send)
        return sent, consumed, called

    async def test_chunked_body_stops_at_limit_before_endpoint_runs(self):
        sent, consumed, called = await self.exercise([
            {"type": "http.request", "body": b"x" * 32768, "more_body": True},
            {"type": "http.request", "body": b"x" * 32768, "more_body": True},
            {"type": "http.request", "body": b"x", "more_body": True},
            {"type": "http.request", "body": b"must not be read", "more_body": False},
        ])
        self.assertEqual(sent[0]["status"], 413)
        self.assertEqual(consumed, 3)
        self.assertFalse(called)

    async def test_small_chunks_are_delivered_to_the_endpoint(self):
        sent, consumed, called = await self.exercise([
            {"type": "http.request", "body": b"abc", "more_body": True},
            {"type": "http.request", "body": b"def", "more_body": False},
        ])
        self.assertTrue(called)
        self.assertEqual(consumed, 2)
        self.assertEqual(sent[0]["status"], 200)
        self.assertEqual(json.loads(sent[1]["body"]), {"bytes": 6})

    async def test_oversized_length_and_disconnect_never_call_endpoint(self):
        sent, consumed, called = await self.exercise([], [(b"content-length", b"65537")])
        self.assertEqual(sent[0]["status"], 413)
        self.assertEqual(consumed, 0)
        self.assertFalse(called)
        sent, consumed, called = await self.exercise([
            {"type": "http.request", "body": b"abc", "more_body": True},
            {"type": "http.disconnect"},
        ])
        self.assertEqual(sent[0]["status"], 400)
        self.assertEqual(consumed, 2)
        self.assertFalse(called)

    async def test_invalid_content_length_does_not_read_or_process_body(self):
        for length in (b"-1", b"invalid", b"9" * 5000):
            with self.subTest(length=length[:10]):
                sent, consumed, called = await self.exercise([], [(b"content-length", length)])
                self.assertEqual(sent[0]["status"], 400)
                self.assertEqual(consumed, 0)
                self.assertFalse(called)

    async def test_disconnect_through_entire_app_has_no_500_or_database_write(self):
        for spec_version in ("2.0", "2.4"):
            with self.subTest(spec_version=spec_version), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "data.sqlite3"
                with patch.dict(os.environ, {
                    "ARIGRAM_DB": str(path), "ARIGRAM_TELEGRAM_CLIENT_ID": "123456789",
                }, clear=True):
                    app = create_app()
                messages = iter([
                    {"type": "http.request", "body": b"{", "more_body": True},
                    {"type": "http.disconnect"},
                ])
                sent = []

                async def receive():
                    return next(messages, {"type": "http.disconnect"})

                async def send(message):
                    sent.append(message)

                scope = {
                    "type": "http", "asgi": {"version": "3.0", "spec_version": spec_version},
                    "http_version": "1.1", "method": "POST", "scheme": "https",
                    "path": "/v1/login/challenge", "raw_path": b"/v1/login/challenge",
                    "query_string": b"", "root_path": "",
                    "headers": [(b"host", b"arigram.example")],
                    "server": ("arigram.example", 443), "client": ("127.0.0.1", 12345),
                }
                await asyncio.wait_for(app(scope, receive, send), timeout=2)
                responses = [message for message in sent if message["type"] == "http.response.start"]
                self.assertEqual([response["status"] for response in responses], [400])
                self.assertIn((b"cache-control", b"no-store"), responses[0]["headers"])
                with Store(path).transaction() as db:
                    self.assertEqual(db.execute("SELECT COUNT(*) FROM login_challenges").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
