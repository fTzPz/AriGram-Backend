"""Loopback-only provider fixtures for the browser test."""

import base64
import gzip
import hashlib
import json
import os
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import httpx
import jwt
import pyotp
import uvicorn
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.fernet import Fernet
from pydantic import BaseModel

from arigram.identity import ISSUER, JWKS_URL, OIDC_CALLBACK
from arigram.ari_ai import INSTRUCTIONS
from arigram.main import create_app
from arigram.store import Store, digest

ORIGIN = "https://127.0.0.1:18443"
CLIENT_ID = "123456789"
OIDC_SECRET = "local-e2e-oidc-secret"
USER = 4242
FOUNDER = 4243
SHOP = "123456"
PRICE = "149.90"
RUB_KEY = "local-e2e-sandbox-credential"
RUB_PATH = "/v1/payments/rub/webhook/" + "L" * 43
BOT_PATH = "/v1/bot/test/webhook"
BOT_HEADER = {"X-Telegram-Bot-Api-Secret-Token": "L" * 42}
CONTROL_SECRET = "A" * 32  # Synthetic, loopback-only browser fixture.
AI_KEY = "local-e2e-ai-credential"
QUEUE = []
VPN_NODE_TOKEN = base64.urlsafe_b64encode(hashlib.sha256(b"local-e2e-node").digest()).decode().rstrip("=")


class LoginRequest(BaseModel):
    nonce: str
    founder: bool = False


class CodeRequest(LoginRequest):
    challenge: str


class Providers:
    def __init__(self):
        self.invoice = None
        self.payment = None
        self.refund = None
        self.authorization_codes = {}
        self.ai_tasks = []
        self.signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.jwk = jwt.algorithms.RSAAlgorithm.to_jwk(self.signer.public_key(), as_dict=True)
        self.jwk.update(kid="local-pilot", alg="RS256")

    def signing_keys(self, url, *, headers, timeout, follow_redirects):
        assert url == JWKS_URL and timeout == 5 and not follow_redirects
        content = gzip.compress(json.dumps({"keys": [self.jwk]}).encode("utf-8"))
        return httpx.Response(200, headers={"Content-Encoding": "gzip"}, content=content,
                              request=httpx.Request("GET", url, headers=headers))

    def sign(self, user_id, nonce):
        now = int(time.time())
        return jwt.encode({
            "iss": ISSUER, "aud": CLIENT_ID, "sub": f"fixture-subject-{user_id}",
            "id": user_id if user_id == FOUNDER else str(user_id),
            "iat": now, "exp": now + 300, "nonce": nonce,
        }, self.signer, algorithm="RS256", headers={"kid": "local-pilot"})

    def rub_request(self, method, url, *, auth, timeout, **kwargs):
        assert auth == (SHOP, RUB_KEY) and timeout == 5
        request = httpx.Request(method, url)
        if method == "POST":
            assert url == "https://api.yookassa.ru/v3/payments"
            order = kwargs["json"]
            order_id = order["metadata"]["arigram_order_id"]
            assert kwargs["headers"]["Idempotence-Key"] == order_id
            prices = {30: PRICE, 90: "599.00", 180: "999.00", 365: "1690.00"}
            matching = [price for days, price in prices.items()
                        if order["description"] == f"AriGram Premium · {days} дней · тест"]
            assert len(matching) == 1
            assert order["amount"] == {"value": matching[0], "currency": "RUB"}
            assert order["confirmation"]["return_url"] == f"{ORIGIN}/?rub_order={order_id}"
            self.payment = {
                "id": "00000000-0000-4000-8000-000000000001",
                "status": "pending", "paid": False, "amount": order["amount"],
                "metadata": order["metadata"], "recipient": {"account_id": SHOP}, "test": True,
                "confirmation": {
                    "type": "redirect",
                    "confirmation_url": f"https://yoomoney.ru/checkout/arigram-pilot/{order_id}",
                },
            }
            return httpx.Response(200, json=self.payment, request=request)
        if self.payment and url == f"https://api.yookassa.ru/v3/payments/{self.payment['id']}":
            return httpx.Response(200, json=self.payment, request=request)
        if self.refund and url == f"https://api.yookassa.ru/v3/refunds/{self.refund['id']}":
            return httpx.Response(200, json=self.refund, request=request)
        return httpx.Response(404, request=request)

    def bot_request(self, url, *, json, timeout):
        base = "https://api.telegram.org/bot123456:local-fixture/test/"
        assert url.startswith(base) and timeout == 4
        method = url.removeprefix(base)
        QUEUE.append([method, json])
        if method == "sendInvoice":
            assert json["currency"] == "XTR" and json["provider_token"] == ""
            self.invoice = json
        return httpx.Response(200, json={"ok": True}, request=httpx.Request("POST", url))

    def bot_transport(self, request):
        assert request.method == "POST"
        return self.bot_request(str(request.url), json=json.loads(request.content), timeout=4)

    def post(self, url, **kwargs):
        if url == "https://api.openai.com/v1/responses":
            assert kwargs["headers"] == {"Authorization": f"Bearer {AI_KEY}"}
            assert kwargs["timeout"] == 25
            data = kwargs["json"]
            assert set(data) == {"model", "instructions", "input", "max_output_tokens", "store"}
            assert data["store"] is False and data["max_output_tokens"] == 700
            task = next(task for task, instruction in INSTRUCTIONS.items() if instruction == data["instructions"])
            assert data["input"] == f"Мой собственный тестовый текст: {task}"
            self.ai_tasks.append(task)
            return httpx.Response(200, json={
                "status": "completed", "output": [{"type": "message", "content": [{
                    "type": "output_text", "text": f"Локальный ответ ({task}): <b>Тестовый текст</b>",
                }]}],
            }, request=httpx.Request("POST", url))
        if url != f"{ISSUER}/token":
            return self.bot_request(url, **kwargs)
        assert kwargs["auth"] == (CLIENT_ID, OIDC_SECRET) and not kwargs["follow_redirects"]
        data = kwargs["data"]
        assert data["grant_type"] == "authorization_code"
        assert data["redirect_uri"] == f"{ORIGIN}{OIDC_CALLBACK}"
        authorization = self.authorization_codes.pop(data["code"])
        verifier = hashlib.sha256(data["code_verifier"].encode()).digest()
        assert base64.urlsafe_b64encode(verifier).decode().rstrip("=") == authorization.challenge
        token = self.sign(FOUNDER if authorization.founder else USER, authorization.nonce)
        return httpx.Response(200, json={"id_token": token}, request=httpx.Request("POST", url))


def fixture(workdir: Path):
    os.environ.update({
        "ARIGRAM_DB": str(workdir / "e2e.sqlite3"),
        "ARIGRAM_PUBLIC_ORIGIN": ORIGIN,
        "ARIGRAM_TELEGRAM_CLIENT_ID": CLIENT_ID,
        "ARIGRAM_FOUNDER_TELEGRAM_ID": str(FOUNDER),
        "ARIGRAM_CONTROL_TOTP_SECRET": CONTROL_SECRET,
        "ARIGRAM_OPENAI_API_KEY": AI_KEY,
        "ARIGRAM_AI_DAILY_LIMIT": "100",
        "ARIGRAM_TEST_BOT_TOKEN": "123456:local-fixture",
        "ARIGRAM_TEST_WEBHOOK_SECRET": BOT_HEADER["X-Telegram-Bot-Api-Secret-Token"],
        "ARIGRAM_TEST_30_DAY_PRICE_XTR": "25",
        # Explicit fixture terms. Never use as deployed commercial defaults.
        "ARIVPN_TEST_OFFERS_JSON": json.dumps([{
            "id": "vpn_fixture", "title": "Fixture VPN", "price_xtr": 7,
            "duration_days": 2, "profile_limit": 2, "scope": "managed_vless",
        }]),
        "ARIGRAM_PAY_TEST_BOT_USERNAME": "AriGramFixtureBot",
        "ARIGRAM_YOOKASSA_TEST_SHOP_ID": SHOP,
        "ARIGRAM_YOOKASSA_TEST_SECRET": RUB_KEY,
        "ARIGRAM_YOOKASSA_TEST_WEBHOOK_TOKEN": "L" * 43,
        "ARIGRAM_YOOKASSA_TEST_30_DAY_PRICE_KOPECKS": "14990",
        "ARIGRAM_VPN_CREDENTIAL_KEY": Fernet.generate_key().decode(),
        # Catalog and node ACK fixtures exercise the real API. No external VPN
        # server is contacted by a browser integration test.
        "ARIGRAM_VPN_ACCESS_NODES": json.dumps([{
            "id": "e2e-node", "name": "Local test node", "country": "DE", "tier": "FREE",
            "host": "node.example", "port": 443, "server_name": "target.example",
            "public_key": base64.urlsafe_b64encode(hashlib.sha256(b"local-e2e-public-key").digest()).decode().rstrip("="),
            "short_id": "1234567890abcdef", "token_digest": hashlib.sha256(VPN_NODE_TOKEN.encode()).hexdigest(),
        }]),
    })
    if os.getenv("ARIGRAM_E2E_LOGIN") == "oidc":
        os.environ["ARIGRAM_TELEGRAM_OIDC_CLIENT_SECRET"] = OIDC_SECRET
    else:
        os.environ.pop("ARIGRAM_TELEGRAM_OIDC_CLIENT_SECRET", None)
    providers = Providers()
    app = create_app()
    promotion = secrets.token_urlsafe(24)
    with Store(workdir / "e2e.sqlite3").transaction(write=True) as db:
        db.execute("INSERT INTO promotions VALUES (?, ?, ?, ?)",
                   (digest(promotion), 30, 1, int(time.time()) + 3600))

    @app.post("/__fixture/sign")
    def signed_token(request: LoginRequest):
        return {"id_token": providers.sign(FOUNDER if request.founder else USER, request.nonce)}

    @app.post("/__fixture/code")
    def authorization_code(request: CodeRequest):
        code = secrets.token_urlsafe(32)
        providers.authorization_codes[code] = request
        return {"code": code}

    @app.get("/__fixture/phone")
    def phone_fixture():
        return {"user": USER, "invoice": providers.invoice, "calls": QUEUE, "promotion": promotion}

    @app.get("/__fixture/control-code")
    def control_code():
        totp = pyotp.TOTP(CONTROL_SECRET)
        step = int(time.time()) // 30
        valid = {totp.generate_otp(candidate) for candidate in (step - 1, step, step + 1)}
        invalid = next(f"{candidate:06d}" for candidate in range(10) if f"{candidate:06d}" not in valid)
        return {"code": totp.generate_otp(step), "invalid_code": invalid}

    @app.get("/__fixture/ai")
    def ai_fixture():
        # Assert provider invocations without exporting any user text.
        return {"tasks": providers.ai_tasks}

    @app.post("/__fixture/rub/{operation}")
    def change_rub(operation: str):
        payment = providers.payment
        if operation == "capture":
            del payment["confirmation"]
            payment.update(
                status="succeeded", paid=True, captured_at=datetime.now(timezone.utc).isoformat(),
            )
            event, ref = "payment.succeeded", payment["id"]
        elif operation == "refund":
            providers.refund = {
                "id": "00000000-0000-4000-8000-000000000002",
                "payment_id": payment["id"], "status": "succeeded", "amount": payment["amount"],
            }
            event, ref = "refund.succeeded", providers.refund["id"]
        else:
            raise ValueError("Invalid fixture operation")
        return {"type": "notification", "event": event, "object": {"id": ref}}

    return app, providers


if __name__ == "__main__":
    work = Path(os.environ["ARIGRAM_E2E_WORK"])
    app, providers = fixture(work)
    original_async_client = httpx.AsyncClient
    def bot_client(**kwargs):
        assert kwargs == {"timeout": 4, "follow_redirects": False}
        return original_async_client(transport=httpx.MockTransport(providers.bot_transport), **kwargs)
    with (
        patch("arigram.identity.httpx.get", side_effect=providers.signing_keys),
        patch("arigram.rub_payments.httpx.request", side_effect=providers.rub_request),
        patch("arigram.bot.httpx.post", side_effect=providers.post),
        patch("httpx.AsyncClient", side_effect=bot_client),
    ):
        uvicorn.run(
            app, host="127.0.0.1", port=18443, ssl_certfile=work / "test.crt",
            ssl_keyfile=work / "test.key", access_log=False,
        )
