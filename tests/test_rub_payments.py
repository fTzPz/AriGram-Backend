import os
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from arigram.main import SESSION, create_app
from arigram.rub_payments import CHECKOUT_RETRY_WINDOW, YooKassa, checkout_order
from arigram.store import Store
from arigram.subscriptions import DAY, authorize_checkout, create_order, record_payment

SHOP_ID = "123456"
SECRET = "dummy-sandbox-secret"
TOKEN = "S" * 43
ORIGIN = "https://arigram.example"
CHECKOUT = "/v1/payments/rub/checkout"
WEBHOOK = f"/v1/payments/rub/webhook/{TOKEN}"
USER_ID = 101
FOUNDER_ID = 102
PRICE = 14990
PAYMENT_ID = "23d93cac-000f-5000-8000-126628f15141"
FIRST_REFUND = "23d93cac-000f-5000-8000-126628f15142"
SECOND_REFUND = "23d93cac-000f-5000-8000-126628f15143"
PAYMENT_URL = "https://yoomoney.ru/checkout/example"


class RubPaymentsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "data.sqlite3"
        with patch.dict(os.environ, {
            "ARIGRAM_DB": str(path),
            "ARIGRAM_FOUNDER_TELEGRAM_ID": str(FOUNDER_ID),
            "ARIGRAM_YOOKASSA_TEST_SHOP_ID": SHOP_ID,
            "ARIGRAM_YOOKASSA_TEST_SECRET": SECRET,
            "ARIGRAM_YOOKASSA_TEST_WEBHOOK_TOKEN": TOKEN,
            "ARIGRAM_YOOKASSA_TEST_30_DAY_PRICE_KOPECKS": str(PRICE),
            "ARIGRAM_PUBLIC_ORIGIN": ORIGIN,
        }, clear=True):
            self.client = TestClient(create_app(), base_url=ORIGIN)
        self.addCleanup(self.client.close)
        self.store = Store(path)
        self.now = int(time.time())
        self.payment = None
        self.refunds = {}
        self.creates = []
        self.override_create = {}
        self.timeout_once = False
        provider_http = patch("arigram.rub_payments.httpx.request", side_effect=self.provider_response)
        provider_http.start()
        self.addCleanup(provider_http.stop)

    def sign_in(self, user_id=USER_ID):
        token = self.store.sign_in(self.store.create_nonce(self.now), user_id, self.now)
        self.client.cookies.set(SESSION, token)

    def provider_response(self, method, url, *, auth, timeout, **kwargs):
        self.assertEqual(auth, (SHOP_ID, SECRET))
        self.assertEqual(timeout, 5)
        request = httpx.Request(method, url)
        if method == "POST":
            self.assertEqual(url, "https://api.yookassa.ru/v3/payments")
            data = kwargs["json"]
            order_id = data["metadata"]["arigram_order_id"]
            self.assertEqual(data["metadata"], {"arigram_order_id": order_id})
            self.assertEqual(data["amount"], {"value": "149.90", "currency": "RUB"})
            self.assertEqual(data["confirmation"], {"type": "redirect", "return_url": f"{ORIGIN}/?rub_order={order_id}"})
            self.assertTrue(data["capture"])
            self.assertNotIn("payment_method_data", data)
            self.assertEqual(kwargs["headers"]["Idempotence-Key"], order_id)
            self.creates.append((order_id, data))
            self.payment = {
                "id": PAYMENT_ID, "status": "pending", "paid": False, "amount": data["amount"],
                "metadata": data["metadata"], "recipient": {"account_id": SHOP_ID}, "test": True,
                "confirmation": {"type": "redirect", "confirmation_url": PAYMENT_URL},
                **self.override_create,
            }
            if self.timeout_once:
                self.timeout_once = False
                raise httpx.ReadTimeout("Lost provider response", request=request)
            return httpx.Response(200, json=self.payment, request=request)
        if url == f"https://api.yookassa.ru/v3/payments/{PAYMENT_ID}":
            return httpx.Response(200, json=self.payment, request=request)
        key = url.removeprefix("https://api.yookassa.ru/v3/refunds/")
        if key in self.refunds:
            return httpx.Response(200, json=self.refunds[key], request=request)
        return httpx.Response(404, request=request)

    def event(self, event, provider_id=PAYMENT_ID, path=WEBHOOK):
        return self.client.post(path, json={
            "type": "notification", "event": event,
            "object": {"id": provider_id, "status": "succeeded", "amount": {"currency": "RUB", "value": "149.90"}},
        })

    def paid(self):
        captured_at = datetime.fromtimestamp(self.now, timezone.utc).isoformat()
        self.payment.update(status="succeeded", paid=True, captured_at=captured_at)
        del self.payment["confirmation"]

    def refund(self, refund_id, amount):
        self.refunds[refund_id] = {
            "id": refund_id, "payment_id": PAYMENT_ID, "status": "succeeded",
            "amount": {"currency": "RUB", "value": amount},
        }
        return self.event("refund.succeeded", refund_id)

    def test_verified_card_checkout_renews_existing_stars_and_handles_repeated_refunds(self):
        self.assertEqual(self.client.post(CHECKOUT).status_code, 401)
        self.sign_in(FOUNDER_ID)
        self.assertEqual(self.client.post(CHECKOUT).status_code, 409)
        self.sign_in()
        self.assertEqual(
            self.client.post(CHECKOUT, headers={"Origin": "https://other.arigram.example"}).status_code, 403,
        )
        self.assertEqual(self.client.get("/v1/payments/rub").json()["amount_kopecks"], PRICE)
        response = self.client.post(CHECKOUT, json={"amount_kopecks": 100, "return_url": "https://invalid.example"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["confirmation_url"], PAYMENT_URL)
        order_id = response.json()["order"]["id"]
        refresh_path = f"/v1/payments/rub/{order_id}/refresh"
        self.assertEqual(self.client.post(CHECKOUT).json()["order"]["id"], order_id)
        self.assertEqual(len(self.creates), 1)
        self.assertEqual(self.event("payment.succeeded", path=WEBHOOK + "x").status_code, 404)
        self.assertEqual(self.event("payment.succeeded").status_code, 503)
        self.assertEqual(self.client.get("/v1/subscription").json()["plan"], "FREE")

        payload = create_order(self.store, USER_ID, 50, self.now)
        self.assertTrue(authorize_checkout(self.store, USER_ID, payload, 50, "XTR", "query", self.now))
        record_payment(self.store, USER_ID, payload, 50, "XTR", "charge", self.now)
        self.paid()
        self.assertEqual(self.event("payment.succeeded").status_code, 200)
        self.assertEqual(self.event("payment.succeeded").status_code, 200)
        result = self.client.post(refresh_path).json()
        self.assertEqual(result["subscription"]["expires_at"], self.now + 60 * DAY)
        self.assertEqual(result["order"]["status"], "succeeded")

        self.sign_in(USER_ID + 10)
        self.assertEqual(self.client.post(refresh_path).status_code, 404)
        self.assertEqual(self.client.get("/v1/privacy/export").json()["yookassa_test_orders"], [])
        self.sign_in()
        self.assertEqual(self.refund(FIRST_REFUND, "49.90").status_code, 200)
        self.assertEqual(self.refund(FIRST_REFUND, "49.90").status_code, 200)
        self.assertEqual(self.client.post(refresh_path).json()["order"]["refunded_kopecks"], 4990)
        self.assertEqual(self.refund(SECOND_REFUND, "100.00").status_code, 200)
        self.assertEqual(self.event("payment.succeeded").status_code, 200)
        refunded = self.client.post(refresh_path).json()
        self.assertEqual(refunded["order"]["status"], "refunded")
        self.assertEqual(refunded["subscription"]["expires_at"], self.now + 30 * DAY)
        export = self.client.get("/v1/privacy/export").json()["yookassa_test_orders"]
        self.assertEqual(export, [refunded["order"]])
        self.assertNotIn(PAYMENT_ID, str(export))

    def test_lost_create_response_reuses_key_and_cancelled_payment_never_grants_premium(self):
        self.sign_in()
        self.timeout_once = True
        self.assertEqual(self.client.post(CHECKOUT).status_code, 503)
        response = self.client.post(CHECKOUT)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.creates[0], self.creates[1])
        self.payment.update(status="canceled")
        self.assertEqual(self.event("payment.canceled").status_code, 200)
        self.assertEqual(self.client.get("/v1/payments/rub").json()["latest_order"]["status"], "canceled")
        self.assertEqual(self.client.get("/v1/subscription").json()["plan"], "FREE")

    def test_rejects_live_shop_wrong_totals_and_untrusted_checkout_link(self):
        self.sign_in()
        for update in (
            {"test": False},
            {"amount": {"value": "149.90", "currency": "USD"}},
            {"amount": {"value": "199.00", "currency": "RUB"}},
            {"metadata": {"arigram_order_id": "a" * 32}},
            {"recipient": {"account_id": "654321"}},
            {"confirmation": {"type": "redirect", "confirmation_url": "https://yoomoney.ru.invalid.example"}},
        ):
            with self.subTest(update=update):
                self.override_create = update
                response = self.client.post(CHECKOUT)
                self.assertEqual(response.status_code, 503)
                self.assertNotIn("confirmation_url", response.json())
                self.assertEqual(self.client.get("/v1/subscription").json()["plan"], "FREE")

    def test_refund_notification_can_arrive_before_the_success_notification(self):
        self.sign_in()
        self.assertEqual(self.client.post(CHECKOUT).status_code, 200)
        self.paid()
        self.assertEqual(self.refund(FIRST_REFUND, "149.90").status_code, 200)
        self.assertEqual(self.event("payment.succeeded").status_code, 200)
        self.assertEqual(self.client.get("/v1/subscription").json()["plan"], "FREE")

    def test_concurrent_requests_share_one_local_order_and_expired_key_is_replaced(self):
        self.sign_in()
        provider = YooKassa(SHOP_ID, SECRET, TOKEN, PRICE, ORIGIN)
        with ThreadPoolExecutor(max_workers=8) as pool:
            ids = set(pool.map(lambda _: checkout_order(self.store, provider, USER_ID, self.now)["id"], range(16)))
        self.assertEqual(len(ids), 1)
        expired = checkout_order(self.store, provider, USER_ID, self.now + CHECKOUT_RETRY_WINDOW)
        self.assertNotIn(expired["id"], ids)
        with self.store.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM rub_orders").fetchone()[0], 2)


if __name__ == "__main__":
    unittest.main()
