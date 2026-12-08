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
from arigram.rub_payments import (
    CHECKOUT_RETRY_WINDOW, CheckoutRequest, PendingOrderConflict, YooKassa, checkout_order, start,
)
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
        self.settings = {
            "ARIGRAM_DB": str(path),
            "ARIGRAM_FOUNDER_TELEGRAM_ID": str(FOUNDER_ID),
            "ARIGRAM_YOOKASSA_TEST_SHOP_ID": SHOP_ID,
            "ARIGRAM_YOOKASSA_TEST_SECRET": SECRET,
            "ARIGRAM_YOOKASSA_TEST_WEBHOOK_TOKEN": TOKEN,
            "ARIGRAM_YOOKASSA_TEST_30_DAY_PRICE_KOPECKS": str(PRICE),
            "ARIGRAM_PUBLIC_ORIGIN": ORIGIN,
        }
        with patch.dict(os.environ, self.settings, clear=True):
            self.client = TestClient(create_app(), base_url=ORIGIN)
        self.addCleanup(self.client.close)
        self.store = Store(path)
        self.now = int(time.time())
        self.payment = None
        self.refunds = {}
        self.creates = []
        self.override_create = {}
        self.timeout_once = False
        self.expected_amount = "149.90"
        self.expected_days = 30
        self.payment_id = PAYMENT_ID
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
            self.assertEqual(data["amount"], {"value": self.expected_amount, "currency": "RUB"})
            self.assertEqual(data["description"], f"AriGram Premium · {self.expected_days} дней · тест")
            self.assertEqual(data["confirmation"], {"type": "redirect", "return_url": f"{ORIGIN}/?rub_order={order_id}"})
            self.assertTrue(data["capture"])
            self.assertNotIn("payment_method_data", data)
            self.assertEqual(kwargs["headers"]["Idempotence-Key"], order_id)
            self.creates.append((order_id, data))
            self.payment = {
                "id": self.payment_id, "status": "pending", "paid": False, "amount": data["amount"],
                "metadata": data["metadata"], "recipient": {"account_id": SHOP_ID}, "test": True,
                "confirmation": {"type": "redirect", "confirmation_url": PAYMENT_URL},
                **self.override_create,
            }
            if self.timeout_once:
                self.timeout_once = False
                raise httpx.ReadTimeout("Lost provider response", request=request)
            return httpx.Response(200, json=self.payment, request=request)
        if self.payment and url == f"https://api.yookassa.ru/v3/payments/{self.payment['id']}":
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
            "id": refund_id, "payment_id": self.payment["id"], "status": "succeeded",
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

    def test_server_catalog_preserves_30_day_override_and_has_four_explicit_terms(self):
        self.sign_in()
        result = self.client.get("/v1/payments/rub").json()
        self.assertEqual((result["environment"], result["currency"]), ("TEST", "RUB"))
        self.assertEqual((result["amount_kopecks"], result["duration_days"]), (PRICE, 30))
        self.assertEqual(result["default_offer_id"], "premium_30d")
        self.assertEqual(result["offers"], [
            {"id": "premium_30d", "duration_days": 30, "amount_kopecks": PRICE},
            {"id": "premium_90d", "duration_days": 90, "amount_kopecks": 59900},
            {"id": "premium_180d", "duration_days": 180, "amount_kopecks": 99900},
            {"id": "premium_365d", "duration_days": 365, "amount_kopecks": 169000},
        ])
        for value in (None, ""):
            settings = self.settings.copy()
            if value is None:
                del settings["ARIGRAM_YOOKASSA_TEST_30_DAY_PRICE_KOPECKS"]
            else:
                settings["ARIGRAM_YOOKASSA_TEST_30_DAY_PRICE_KOPECKS"] = value
            with patch.dict(os.environ, settings, clear=True):
                configured = TestClient(create_app(), base_url=ORIGIN)
            with configured:
                configured.cookies.set(SESSION, self.client.cookies.get(SESSION))
                quote = configured.get("/v1/payments/rub").json()
                self.assertEqual(quote["amount_kopecks"], 24900)
                self.assertEqual(quote["offers"][0]["amount_kopecks"], 24900)

    def test_each_offer_uses_server_terms_grants_once_and_handles_partial_and_full_refunds(self):
        for index, (days, amount) in enumerate(((30, PRICE), (90, 59900), (180, 99900), (365, 169000))):
            with self.subTest(days=days):
                self.sign_in(USER_ID + 100 + index)
                self.expected_days = days
                self.expected_amount = f"{amount // 100}.{amount % 100:02d}"
                self.payment_id = f"00000000-0000-4000-8000-{index + 1:012x}"
                selection = {"offer_id": f"premium_{days}d", "amount_kopecks": 1,
                             "duration_days": 100000, "currency": "USD", "price": 1}
                response = self.client.post(CHECKOUT, json=selection)
                self.assertEqual(response.status_code, 200)
                order = response.json()["order"]
                self.assertEqual((order["amount_kopecks"], order["duration_days"]), (amount, days))
                self.assertEqual(self.client.get("/v1/subscription").json()["plan"], "FREE")
                self.assertEqual(self.client.post(CHECKOUT, json=selection).json()["order"]["id"], order["id"])
                self.paid()
                for _ in range(2):
                    self.assertEqual(self.event("payment.succeeded", self.payment_id).status_code, 200)
                self.assertEqual(self.client.get("/v1/subscription").json()["expires_at"], self.now + days * DAY)
                first = f"00000000-0000-4000-8001-{index + 1:012x}"
                second = f"00000000-0000-4000-8002-{index + 1:012x}"
                for _ in range(2):
                    self.assertEqual(self.refund(first, "1.00").status_code, 200)
                self.assertEqual(self.client.get("/v1/subscription").json()["expires_at"], self.now + days * DAY)
                remaining = amount - 100
                self.assertEqual(self.refund(second, f"{remaining // 100}.{remaining % 100:02d}").status_code, 200)
                self.assertEqual(self.client.get("/v1/subscription").json()["plan"], "FREE")
                result = self.client.post(f"/v1/payments/rub/{order['id']}/refresh").json()["order"]
                self.assertEqual((result["status"], result["refunded_kopecks"]), ("refunded", amount))
        self.assertEqual(len(self.creates), 4)

    def test_pending_offer_conflict_does_not_change_terms_or_create_a_second_payment(self):
        self.sign_in()
        self.expected_days, self.expected_amount = 90, "599.00"
        first = self.client.post(CHECKOUT, json={"offer_id": "premium_90d"}).json()["order"]
        for selection in ({"offer_id": "premium_365d"}, {}, None):
            response = self.client.post(CHECKOUT, json=selection)
            self.assertEqual(response.status_code, 409)
            self.assertEqual(response.json()["detail"]["code"], "pending_order")
            self.assertEqual(response.json()["detail"]["order"], first)
        self.assertEqual(self.client.post(CHECKOUT, json={"order_id": first["id"]}).json()["order"], first)
        self.assertEqual(len(self.creates), 1)
        self.sign_in(USER_ID + 10)
        self.assertEqual(self.client.post(CHECKOUT, json={"order_id": first["id"]}).status_code, 404)
        self.assertIsNone(self.client.get("/v1/payments/rub").json()["latest_order"])
        self.assertEqual(len(self.creates), 1)

    def test_changed_catalog_price_preserves_legacy_pending_order_and_explicit_resume(self):
        self.sign_in()
        first = self.client.post(CHECKOUT).json()["order"]
        with patch.dict(os.environ, {**self.settings, "ARIGRAM_YOOKASSA_TEST_30_DAY_PRICE_KOPECKS": "24900"}, clear=True):
            configured = TestClient(create_app(), base_url=ORIGIN)
        with configured:
            configured.cookies.set(SESSION, self.client.cookies.get(SESSION))
            quote = configured.get("/v1/payments/rub").json()
            self.assertEqual(quote["amount_kopecks"], 24900)
            self.assertEqual(quote["latest_order"], first)
            conflict = configured.post(CHECKOUT, json={"offer_id": "premium_30d"})
            self.assertEqual(conflict.status_code, 409)
            self.assertEqual(conflict.json()["detail"]["order"], first)
            self.assertEqual(configured.post(CHECKOUT, json={"order_id": first["id"]}).json()["order"], first)
            self.assertEqual(configured.post(CHECKOUT).json()["order"], first)
            self.paid()
            self.assertEqual(configured.post(f"/v1/payments/rub/{first['id']}/refresh").json()["subscription"]["expires_at"],
                             self.now + 30 * DAY)
        self.assertEqual(len(self.creates), 1)

    def test_invalid_selection_never_reaches_provider(self):
        self.sign_in()
        for body in ({"offer_id": "premium_2d"}, {"offer_id": 90}, {"order_id": "bad"},
                     {"offer_id": "premium_90d", "order_id": "a" * 32}, [], "premium_90d"):
            with self.subTest(body=body):
                self.assertEqual(self.client.post(CHECKOUT, json=body).status_code, 422)
        self.assertEqual(self.creates, [])
        self.assertIsNone(self.client.get("/v1/payments/rub").json()["latest_order"])

    def test_concurrent_different_offers_leave_one_immutable_order(self):
        self.sign_in()
        provider = YooKassa(SHOP_ID, SECRET, TOKEN, PRICE, ORIGIN)
        def reserve(index):
            selection = CheckoutRequest(offer_id="premium_90d" if index % 2 else "premium_365d")
            try:
                return checkout_order(self.store, provider, USER_ID, self.now, selection)["id"]
            except PendingOrderConflict:
                return None
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(reserve, range(16)))
        self.assertEqual(results.count(None), 8)
        self.assertEqual(len(set(results) - {None}), 1)
        with self.store.transaction() as db:
            orders = db.execute("SELECT * FROM rub_orders").fetchall()
        self.assertEqual(len(orders), 1)
        self.assertIn((orders[0]["duration_days"], orders[0]["price_kopecks"]), ((90, 59900), (365, 169000)))

    def test_lost_long_term_response_reuses_key_and_expired_explicit_resume_never_recreates_it(self):
        self.sign_in()
        self.expected_days, self.expected_amount = 180, "999.00"
        self.timeout_once = True
        self.assertEqual(self.client.post(CHECKOUT, json={"offer_id": "premium_180d"}).status_code, 503)
        order = self.client.get("/v1/payments/rub").json()["latest_order"]
        self.assertEqual(order["status"], "creating")
        self.assertEqual(self.client.post(CHECKOUT, json={"offer_id": "premium_365d"}).status_code, 409)
        self.assertEqual(len(self.creates), 1)
        self.assertEqual(self.client.post(CHECKOUT, json={"order_id": order["id"]}).status_code, 200)
        self.assertEqual(self.creates[0], self.creates[1])
        self.sign_in(USER_ID + 1)
        provider = YooKassa(SHOP_ID, SECRET, TOKEN, PRICE, ORIGIN)
        old = checkout_order(self.store, provider, USER_ID + 1, self.now, CheckoutRequest(offer_id="premium_180d"))
        resumed = start(self.store, provider, USER_ID + 1, self.now + CHECKOUT_RETRY_WINDOW,
                        CheckoutRequest(order_id=old["id"]))
        self.assertEqual(resumed["order"]["status"], "expired")
        self.assertIsNone(resumed["confirmation_url"])
        self.assertEqual(len(self.creates), 2)
        fresh = checkout_order(self.store, provider, USER_ID + 1, self.now + CHECKOUT_RETRY_WINDOW,
                               CheckoutRequest(offer_id="premium_365d"))
        self.assertNotEqual(fresh["id"], old["id"])
        self.assertEqual((fresh["duration_days"], fresh["price_kopecks"]), (365, 169000))


if __name__ == "__main__":
    unittest.main()
