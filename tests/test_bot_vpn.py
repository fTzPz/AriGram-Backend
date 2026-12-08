"""Synthetic Stars events only: no Telegram API or real payment is contacted."""

import asyncio
import base64
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

import httpx
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from pydantic import ValidationError

from arigram import deployment, vpn_billing
from arigram.bot import ACTION_TTL, CHECKOUT_DB_BUDGET, PROVIDER_DEADLINE, ProviderUnavailable, TestBot, Update
from arigram.main import SESSION, create_app
from arigram.maintenance import restore_candidate
from arigram.schema import SCHEMA_PATH
from arigram.store import Store, digest
from arigram.subscriptions import DAY, OrderMismatch, authorize_checkout, create_order, record_payment, status
from arigram.vpn_access import DeviceInput, GRANT_SECONDS, ManagedVPN, NodeAck

USER, OTHER, FOUNDER = 101, 102, 999
# Deliberately artificial test values, never defaults for a deployed offer.
OFFER = {"id": "vpn_fixture", "title": "Fixture VPN", "price_xtr": 7,
         "duration_days": 2, "profile_limit": 2, "scope": "managed_vless"}
ORIGIN = "https://arigram.example"


class BotVPNTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "test.sqlite3"
        self.store = Store(self.path)
        self.now, self.sequence = 1_800_000_000, 0
        self.key = Fernet.generate_key().decode()
        self.nodes = [{"id": "fixture", "name": "Fixture node", "country": "DE", "tier": "PREMIUM",
                       "host": "vpn.example", "port": 443, "server_name": "target.example",
                       "public_key": base64.urlsafe_b64encode(bytes(range(1, 33))).decode().rstrip("="),
                       "short_id": "aabbccdd", "token_digest": digest("N" * 43)}]
        self.vpn = ManagedVPN(self.store, json.dumps(self.nodes), self.key, ORIGIN, FOUNDER)
        self.offer = vpn_billing.Offer.model_validate(OFFER)
        self.bot = TestBot("123:fixture", "S" * 40, 25, FOUNDER, vpn=self.vpn, offers=[self.offer], origin=ORIGIN)
        self.bot.send = Mock()
        self.no_network = patch("httpx.post", side_effect=AssertionError("Unexpected provider request"))
        self.no_network.start()
        self.addCleanup(self.no_network.stop)
        for user in (USER, OTHER, FOUNDER):
            self.store.open_session(user, self.now, None)

    def count(self, table):
        with self.store.transaction() as db:
            return db.execute("SELECT COUNT(*) FROM " + table).fetchone()[0]

    def update(self, text=None, *, user=USER, callback=None, update_id=None, payment=None, refund=False, date=None):
        self.sequence += 1
        number = self.sequence if update_id is None else update_id
        message = {"date": self.now if date is None else date, "chat": {"id": user, "type": "private"}, "from": {"id": user}}
        if callback:
            return Update.model_validate({"update_id": number, "callback_query": {
                "id": "callback-" + str(number), "from": {"id": user}, "message": message, "data": callback,
            }})
        if payment:
            message["refunded_payment" if refund else "successful_payment"] = payment
        elif text is not None:
            message["text"] = text
        return Update.model_validate({"update_id": number, "message": message})

    def handle(self, update):
        self.bot.handle(update, self.store, self.now)

    def last(self, method="sendMessage"):
        return next(call.kwargs for call in reversed(self.bot.send.call_args_list) if call.args == (method,))

    def button(self, label):
        for row in self.last()["reply_markup"]["inline_keyboard"]:
            for button in row:
                if label in button["text"]:
                    return button["callback_data"]
        self.fail("No button: " + label)

    def ack(self, ready=True):
        node = next(iter(self.vpn.nodes.values()))
        lease = self.vpn.lease(node, self.now)
        self.assertTrue(self.vpn.acknowledge(node, NodeAck.model_validate({
            key: lease[key] for key in ("revision", "lease_id", "expires_at")
        } | {"ready": ready}), self.now))
        return lease

    def order(self, *, user=USER, offer=None, at=None, charge=None, pay=True):
        offer, at = offer or self.offer, self.now if at is None else at
        with self.store.transaction(write=True) as db:
            payload = vpn_billing.create_order(db, user, offer, at)
            self.assertTrue(vpn_billing.authorize(db, user, payload, offer.price_xtr, "XTR", "q:" + payload, at))
            if pay:
                vpn_billing.record(db, user, payload, offer.price_xtr, "XTR", charge or "c:" + payload, at)
        return {"currency": "XTR", "total_amount": offer.price_xtr, "invoice_payload": payload,
                "telegram_payment_charge_id": charge or "c:" + payload}

    def entitlement(self, at=None, user=USER):
        with self.store.transaction() as db:
            return vpn_billing.entitlement(db, user, self.now if at is None else at)

    def state(self):
        with self.store.transaction(write=True) as db:
            return self.vpn.purchase_state(db, USER, self.now)

    def test_config_has_no_offer_defaults_and_rejects_ambiguous_values(self):
        self.assertEqual(vpn_billing.load_offers(None), ())
        self.assertEqual(vpn_billing.load_offers("[]"), ())
        for change in ({"price_xtr": True}, {"price_xtr": "7"}, {"duration_days": 0},
                       {"profile_limit": 0}, {"profile_limit": 33}, {"scope": "all_arigram"},
                       {"unknown": 1}, {"title": "bad\nname"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                vpn_billing.load_offers(json.dumps([OFFER | change]))
        for invalid in ([OFFER, OFFER], [OFFER] * 9, {"offers": [OFFER]}):
            with self.assertRaises(ValueError):
                vpn_billing.load_offers(json.dumps(invalid))
        with self.assertRaises(ValueError):
            vpn_billing.load_offers('[{"price_xtr":1,"price_xtr":2}]')
        incomplete = dict(OFFER)
        del incomplete["duration_days"]
        with self.assertRaises(ValueError):
            vpn_billing.load_offers(json.dumps([incomplete]))
        self.assertIn("vpn_stars_test_configuration_incomplete", deployment.configuration({
            "ARIVPN_TEST_OFFERS_JSON": json.dumps([OFFER])})["errors"])

    def test_invoice_callback_is_owner_bound_expires_and_reuses_same_order(self):
        self.ack()
        self.handle(self.update("/vpnplans"))
        callback = self.button("Fixture VPN")
        self.handle(self.update(callback=callback, user=OTHER))
        self.assertEqual(self.count("vpn_purchase_orders"), 0)
        self.handle(self.update(callback=callback))
        payload = self.last("sendInvoice")["payload"]
        self.handle(self.update(callback=callback))
        self.assertEqual(self.last("sendInvoice")["payload"], payload)
        self.assertEqual(self.count("vpn_purchase_orders"), 1)
        self.now += ACTION_TTL
        self.handle(self.update(callback=callback))
        self.assertIn("устарела", self.last()["text"])
        self.assertEqual(self.count("vpn_purchase_orders"), 1)

    def test_changed_offer_rejects_old_button_but_honors_existing_invoice_snapshot(self):
        self.ack()
        self.handle(self.update("/vpnplans"))
        old_button = self.button("Fixture VPN")
        self.bot.offers[self.offer.id] = self.offer.model_copy(update={"price_xtr": 9})
        self.handle(self.update(callback=old_button))
        self.assertIn("изменился", self.last()["text"])
        self.assertEqual(self.count("vpn_purchase_orders"), 0)
        self.bot.offers[self.offer.id] = self.offer
        self.handle(self.update("/vpnplans"))
        self.handle(self.update(callback=self.button("Fixture VPN")))
        invoice = self.last("sendInvoice")
        self.bot.offers[self.offer.id] = self.offer.model_copy(update={"price_xtr": 9})
        self.bot.handle(Update.model_validate({"update_id": 100, "pre_checkout_query": {
            "id": "query", "from": {"id": USER}, "currency": "XTR", "total_amount": 7,
            "invoice_payload": invoice["payload"],
        }}), self.store, self.now)
        self.assertTrue(self.last("answerPreCheckoutQuery")["ok"])

    def test_no_nodes_or_no_fresh_ack_never_authorize_vpn_checkout(self):
        pending = self.order(pay=False)
        for configured in (False, True):
            self.bot.vpn = self.vpn if configured else ManagedVPN(self.store, "[]", None, None, FOUNDER)
            self.handle(self.update("/vpnplans"))
            self.assertIn("нет узла", self.last()["text"])
            query = Update.model_validate({"update_id": 300 + configured, "pre_checkout_query": {
                "id": "unready", "from": {"id": USER}, **{k: v for k, v in pending.items() if k != "telegram_payment_charge_id"},
            }})
            self.handle(query)
            self.assertFalse(self.last("answerPreCheckoutQuery")["ok"])
        self.bot.vpn = self.vpn
        self.ack()
        self.now += 90
        self.handle(query)
        self.assertFalse(self.last("answerPreCheckoutQuery")["ok"])
        self.assertEqual(self.count("vpn_purchase_payments"), 0)

    def test_lost_provider_response_replays_identical_invoice_and_one_effect(self):
        update = self.update("/premium")
        self.bot.send.side_effect = ProviderUnavailable()
        with self.assertRaises(ProviderUnavailable):
            self.handle(update)
        payload = self.last("sendInvoice")["payload"]
        self.assertEqual(self.count("orders"), 1)
        self.bot.send.side_effect = None
        self.handle(update)
        self.assertEqual(self.last("sendInvoice")["payload"], payload)
        calls = self.bot.send.call_count
        self.handle(update)
        self.assertEqual(self.bot.send.call_count, calls)
        self.assertEqual(self.count("orders"), 1)
        with self.assertRaises(OrderMismatch):
            self.handle(self.update("/support conflicting update", update_id=update.update_id))

    def test_concurrent_duplicate_update_has_one_order_and_delivery_claim(self):
        entered, release = threading.Event(), threading.Event()
        def slow_send(*args, **kwargs):
            entered.set()
            self.assertTrue(release.wait(5))
        self.bot.send.side_effect = slow_send
        update = self.update("/premium")
        with ThreadPoolExecutor(max_workers=2) as workers:
            first = workers.submit(self.handle, update)
            self.assertTrue(entered.wait(5))
            try:
                with self.assertRaises(ProviderUnavailable):
                    self.handle(update)
                self.assertEqual(self.count("orders"), 1)
            finally:
                release.set()
            first.result(timeout=5)
        self.assertEqual(self.bot.send.call_count, 1)

    def test_expired_delivery_claim_is_recoverable_after_process_crash(self):
        update = self.update("/premium")
        self.bot.send.side_effect = RuntimeError("crash after local commit")
        with self.assertRaises(RuntimeError):
            self.handle(update)
        with self.assertRaises(ProviderUnavailable):
            self.handle(update)
        self.now += 31
        self.bot.send.side_effect = None
        self.handle(update)
        self.assertEqual(self.count("orders"), 1)

    def test_callback_ack_failure_does_not_block_committed_result(self):
        self.handle(self.update("/start"))
        callback = self.button("Аккаунт")
        self.bot.send.side_effect = lambda method, **kw: (_ for _ in ()).throw(ProviderUnavailable()) if method == "answerCallbackQuery" else None
        self.handle(self.update(callback=callback))
        self.assertIn("Ваш аккаунт", self.last()["text"])

    def test_paid_grant_survives_ack_loss_and_provider_failure_and_never_grants_premium(self):
        self.ack()
        payment = self.order(pay=False)
        with self.store.transaction(write=True) as db:
            db.execute("DELETE FROM vpn_access_leases")
        update = self.update(payment=payment)
        self.bot.send.side_effect = ProviderUnavailable()
        with self.assertRaises(ProviderUnavailable):
            self.handle(update)
        self.assertEqual(self.count("vpn_purchase_payments"), 1)
        self.assertTrue(self.entitlement()["active"])
        self.assertEqual(status(self.store, USER, FOUNDER, self.now)["plan"], "FREE")
        self.bot.send.side_effect = None
        self.handle(update)
        self.handle(self.update(payment=payment))
        self.assertEqual(self.count("vpn_purchase_payments"), 1)
        self.assertEqual(self.count("vpn_access_subscriptions"), 0)
        self.assertEqual(self.state(), "awaiting_device")

    def test_status_distinguishes_waiting_link_pending_failed_ready_and_expired(self):
        self.order()
        device = self.vpn.create_device(USER, DeviceInput(name="Phone", platform="android"), self.now)
        self.assertEqual(self.state(), "awaiting_link")
        link = self.vpn.issue_link(USER, device["id"], self.now)
        self.assertEqual(self.state(), "pending")
        self.ack(ready=False)
        self.assertEqual(self.state(), "failed")
        self.ack()
        self.assertEqual(self.state(), "ready")
        self.assertEqual(link["expires_at"], self.now + GRANT_SECONDS)
        self.now += 2 * DAY
        self.assertEqual(self.state(), "inactive")
        self.assertEqual(self.vpn.list_devices(USER, self.now)["devices"][0]["subscription_expires_at"], link["expires_at"])

    def test_renewal_queues_distinct_limits_and_caps_lease_at_transition(self):
        first = self.order()
        second_offer = self.offer.model_copy(update={"id": "vpn_second", "profile_limit": 1, "duration_days": 3})
        self.order(offer=second_offer, at=self.now + 1)
        self.assertEqual(self.entitlement()["profile_limit"], 2)
        self.assertEqual(self.entitlement()["expires_at"], self.now + 5 * DAY)
        for name in ("First", "Second"):
            device = self.vpn.create_device(USER, DeviceInput(name=name, platform="android"), self.now)
            self.vpn.issue_link(USER, device["id"], self.now)
        boundary = self.now + 2 * DAY
        self.now = boundary - 20
        self.assertEqual(self.ack()["expires_at"], boundary)
        self.now = boundary
        self.assertEqual(self.entitlement()["profile_limit"], 1)
        self.assertEqual(len(self.ack()["clients"]), 1)
        self.assertEqual(self.vpn.list_devices(USER, self.now)["limit"], 1)

    def test_refund_old_order_preserves_future_paid_dates_and_founder(self):
        first = self.order()
        self.order(at=self.now + 1)
        future = self.now + 2 * DAY
        self.handle(self.update(payment=first, refund=True))
        entitlement = self.entitlement()
        self.assertFalse(entitlement["active"])
        self.assertEqual(entitlement["next_starts_at"], future)
        self.assertEqual(entitlement["expires_at"], self.now + 4 * DAY)
        self.assertEqual(self.state(), "scheduled")
        self.handle(self.update("/account"))
        self.assertIn("Следующий оплаченный VPN-период", self.last()["text"])
        self.assertTrue(self.entitlement(at=future)["active"])
        self.assertEqual(status(self.store, FOUNDER, FOUNDER, self.now)["plan"], "LIFETIME_PREMIUM")
        self.handle(self.update("/vpnplans", user=FOUNDER))
        self.assertIn("Покупка не требуется", self.last()["text"])

    def test_refund_before_success_is_tombstone_and_cannot_resurrect(self):
        payment = self.order(pay=False)
        self.handle(self.update(payment=payment, refund=True))
        self.handle(self.update(payment=payment))
        self.assertEqual(self.count("vpn_purchase_payments"), 1)
        self.assertFalse(self.entitlement()["active"])

    def test_wrong_payer_amount_currency_or_charge_collision_cannot_grant(self):
        pending = self.order(pay=False, charge="shared-charge")
        for bad in (pending | {"total_amount": 8}, pending | {"currency": "RUB"}):
            with self.assertRaises(OrderMismatch):
                self.handle(self.update(payment=bad))
        with self.assertRaises(OrderMismatch):
            self.handle(self.update(payment=pending, user=OTHER))
        legacy = create_order(self.store, USER, 25, self.now)
        self.assertTrue(authorize_checkout(self.store, USER, legacy, 25, "XTR", "legacy-q", self.now))
        record_payment(self.store, USER, legacy, 25, "XTR", "shared-charge", self.now)
        with self.assertRaises(OrderMismatch):
            self.handle(self.update(payment=pending))
        self.assertEqual(self.count("vpn_purchase_payments"), 0)
        other = self.order(charge="vpn-charge")
        legacy2 = create_order(self.store, USER, 25, self.now)
        self.assertTrue(authorize_checkout(self.store, USER, legacy2, 25, "XTR", "legacy-q2", self.now))
        with self.assertRaises(OrderMismatch):
            record_payment(self.store, USER, legacy2, 25, "XTR", other["telegram_payment_charge_id"], self.now)

    def test_paid_invoice_cannot_authorize_second_charge_and_query_ids_are_global(self):
        payment = self.order()
        with self.store.transaction(write=True) as db:
            self.assertFalse(vpn_billing.authorize(db, USER, payment["invoice_payload"], 7, "XTR", "new-q", self.now))
        legacy = create_order(self.store, USER, 25, self.now)
        self.assertFalse(authorize_checkout(self.store, USER, legacy, 25, "XTR", "q:" + payment["invoice_payload"], self.now))

    def test_precheckout_db_lock_refuses_promptly_without_authorizing(self):
        order = create_order(self.store, USER, 25, self.now)
        update = Update.model_validate({"update_id": 500, "pre_checkout_query": {
            "id": "locked-q", "from": {"id": USER}, "currency": "XTR", "total_amount": 25,
            "invoice_payload": order,
        }})
        with self.store.transaction(write=True):
            before = time.monotonic()
            self.handle(update)
            self.assertLess(time.monotonic() - before, 1.5)
        self.assertFalse(self.last("answerPreCheckoutQuery")["ok"])
        with self.store.transaction() as db:
            self.assertIsNone(db.execute("SELECT checkout_at FROM orders").fetchone()[0])

    def test_precheckout_work_budget_rolls_back_before_provider_answer(self):
        pending = self.order(pay=False)
        # Reset the helper's authorization: only the handler may accept it here.
        with self.store.transaction(write=True) as db:
            db.execute("UPDATE vpn_purchase_orders SET checkout_query=NULL, checkout_at=NULL")
        update = Update.model_validate({"update_id": 501, "pre_checkout_query": {
            "id": "budget-q", "from": {"id": USER}, **{k: v for k, v in pending.items() if k != "telegram_payment_charge_id"},
        }})
        def expensive_membership(db, now, check_budget):
            with patch("arigram.bot.time.monotonic", return_value=10**12):
                check_budget()
        with patch.object(self.vpn, "purchase_ready", side_effect=expensive_membership):
            self.handle(update)
        self.assertFalse(self.last("answerPreCheckoutQuery")["ok"])
        with self.store.transaction() as db:
            self.assertIsNone(db.execute("SELECT checkout_at FROM vpn_purchase_orders").fetchone()[0])

    def test_precheckout_sql_progress_interrupts_excessive_readiness_work(self):
        pending = self.order(pay=False)
        update = Update.model_validate({"update_id": 502, "pre_checkout_query": {
            "id": "sql-budget-q", "from": {"id": USER}, **{k: v for k, v in pending.items() if k != "telegram_payment_charge_id"},
        }})
        def excessive_query(db, now, check_budget):
            db.execute("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<100000000) SELECT SUM(i) FROM n").fetchone()
            self.fail("The progress handler must cancel the excessive query")
        with patch("arigram.bot.CHECKOUT_DB_BUDGET", .03), patch.object(self.vpn, "purchase_ready", side_effect=excessive_query):
            before = time.monotonic()
            self.handle(update)
            self.assertLess(time.monotonic() - before, .5)
        self.assertFalse(self.last("answerPreCheckoutQuery")["ok"])

    def test_support_retry_is_one_ticket_owner_only_reply_and_confirmed_close(self):
        self.handle(self.update("/paysupport"))
        submission = self.update("Не применился тестовый платёж VPN")
        self.bot.send.side_effect = ProviderUnavailable()
        with self.assertRaises(ProviderUnavailable):
            self.handle(submission)
        self.bot.send.side_effect = None
        self.handle(submission)
        self.assertEqual(self.count("support_tickets"), 1)
        with self.store.transaction(write=True) as db:
            ticket = db.execute("SELECT * FROM support_tickets").fetchone()
            self.assertEqual(ticket["category"], "PAYMENT")
            db.execute("UPDATE support_tickets SET reply='Проверили тестовый платёж', status='ANSWERED'")
        self.handle(self.update("/tickets"))
        open_button = self.button("Открыть #")
        self.handle(self.update(callback=open_button, user=OTHER))
        self.assertNotIn("Проверили", self.last()["text"])
        self.handle(self.update(callback=open_button))
        self.assertIn("Проверили тестовый платёж", self.last()["text"])
        self.handle(self.update(callback=self.button("Закрыть обращение")))
        confirmation = self.button("Да, закрыть")
        with self.store.transaction() as db:
            self.assertEqual(db.execute("SELECT status FROM support_tickets").fetchone()[0], "ANSWERED")
        self.handle(self.update(callback=confirmation))
        self.handle(self.update(callback=confirmation))
        with self.store.transaction() as db:
            self.assertEqual(db.execute("SELECT status FROM support_tickets").fetchone()[0], "CLOSED")

    def test_support_expiry_cancel_and_daily_limit(self):
        self.handle(self.update("/paysupport"))
        self.now += 601
        self.handle(self.update("Это ещё не обращение после истечения"))
        self.assertEqual(self.count("support_tickets"), 0)
        self.handle(self.update("/paysupport"))
        self.handle(self.update("/cancel"))
        self.handle(self.update("Это ещё не обращение после отмены"))
        self.assertEqual(self.count("support_tickets"), 0)
        for index in range(6):
            self.handle(self.update("/support Описание обращения номер " + str(index)))
        self.assertEqual(self.count("support_tickets"), 5)
        self.assertIn("лимит", self.last()["text"])

    def test_revoke_requires_owner_confirmation_preserves_payment_and_hides_secrets(self):
        self.order()
        device = self.vpn.create_device(USER, DeviceInput(name="Secret phone", platform="android"), self.now)
        link = self.vpn.issue_link(USER, device["id"], self.now)
        self.ack()
        self.handle(self.update("/vpn"))
        self.handle(self.update(callback=self.button("Отозвать:")))
        confirmation = self.button("Да, отозвать")
        self.handle(self.update(callback=confirmation, user=OTHER))
        self.assertEqual(self.count("vpn_access_subscriptions"), 1)
        self.handle(self.update(callback=confirmation))
        self.assertIn("ожидает", self.last()["text"])
        self.assertEqual(self.count("vpn_access_subscriptions"), 0)
        self.assertTrue(self.entitlement()["active"])
        self.assertEqual(self.vpn.list_devices(USER, self.now)["devices"][0]["state"], "revocation_pending")
        sent = str(self.bot.send.call_args_list)
        self.assertNotIn(link["url"], sent)
        with self.store.transaction() as db:
            self.assertNotIn(link["url"], str(db.execute("SELECT responses FROM bot_updates").fetchall()))

    def test_trial_and_other_function_navigation_do_not_create_payments_or_secret_links(self):
        for command in ("/start", "/features", "/cloud", "/privacy", "/search", "/ai", "/guard", "/downloads", "/terms"):
            self.handle(self.update(command))
        self.handle(self.update("/trial"))
        self.assertEqual(status(self.store, USER, FOUNDER, self.now)["plan"], "PREMIUM")
        self.assertEqual(self.count("vpn_purchase_payments"), 0)
        self.assertEqual(self.count("vpn_access_subscriptions"), 0)
        self.assertEqual(self.vpn.list_devices(USER, self.now)["limit"], 1)
        self.handle(self.update("/premium", date=self.now - 86401))
        self.assertEqual(self.count("orders"), 0)

    def test_group_foreign_callback_and_ambiguous_update_do_nothing(self):
        group = self.update("/premium").model_copy(deep=True)
        group.message.chat.type = "group"
        self.handle(group)
        self.assertEqual(self.count("orders"), 0)
        callback = self.update(callback="b:" + "x" * 32).model_copy(deep=True)
        callback.callback_query.sender.id = OTHER
        self.handle(callback)
        self.bot.send.assert_not_called()
        ambiguous = self.update("/premium")
        ambiguous.callback_query = callback.callback_query
        with self.assertRaises(OrderMismatch):
            self.handle(ambiguous)

    def test_additive_schema_upgrade_and_restore_preserve_paid_rights_not_outgoing_replies(self):
        legacy_path = self.path.parent / "legacy.sqlite3"
        with sqlite3.connect(legacy_path) as db:
            db.executescript(SCHEMA_PATH.read_text().split("-- Separate test Stars product:")[0])
            db.execute("INSERT INTO users VALUES (?, ?)", (USER, self.now))
        legacy = Store(legacy_path)
        Store(legacy_path)
        with legacy.transaction() as db:
            self.assertEqual(db.execute("SELECT telegram_id FROM users").fetchone()[0], USER)
            self.assertIsNotNone(db.execute("SELECT name FROM sqlite_master WHERE name='vpn_purchase_payments'").fetchone())
        self.order()
        premium_update = self.update("/premium")
        self.handle(premium_update)
        self.handle(self.update("/paysupport"))
        destination = self.path.parent / "restored.sqlite3"
        restore_candidate(self.path, destination)
        restored = Store(destination)
        with restored.transaction() as db:
            self.assertTrue(vpn_billing.entitlement(db, USER, self.now)["active"])
            self.assertEqual(db.execute("SELECT COUNT(*) FROM bot_actions").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM bot_conversations").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM bot_updates WHERE responses != '[]'").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM vpn_access_leases").fetchone()[0], 0)
        count = self.bot.send.call_count
        self.bot.handle(premium_update, restored, self.now)
        self.assertEqual(self.bot.send.call_count, count)
        with restored.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM orders").fetchone()[0], 1)

    def test_authenticated_api_export_and_webhook_keep_owner_and_test_scope(self):
        self.order()
        env = {"ARIGRAM_DB": str(self.path), "ARIGRAM_PUBLIC_ORIGIN": ORIGIN,
               "ARIGRAM_VPN_ACCESS_NODES": json.dumps(self.nodes), "ARIGRAM_VPN_CREDENTIAL_KEY": self.key,
               "ARIGRAM_TEST_BOT_TOKEN": "123:fixture", "ARIGRAM_TEST_WEBHOOK_SECRET": "S" * 40,
               "ARIGRAM_TEST_30_DAY_PRICE_XTR": "25", "ARIVPN_TEST_OFFERS_JSON": json.dumps([OFFER])}
        with patch.dict(os.environ, env, clear=True), patch("arigram.main.time.time", return_value=self.now):
            app = create_app()
            with TestClient(app, base_url=ORIGIN) as client:
                self.assertEqual(client.get("/v1/vpn/purchases").status_code, 401)
                client.cookies.set(SESSION, self.store.open_session(USER, self.now, None))
                data = client.get("/v1/vpn/purchases").json()
                self.assertEqual(data["environment"], "telegram_test")
                self.assertTrue(data["entitlement"]["active"])
                self.assertFalse(data["checkout_ready"])
                exported = client.get("/v1/privacy/export").json()
                self.assertEqual(len(exported["vpn_test_orders"]), 1)
                self.assertEqual(exported["test_payments"], [])
                client.cookies.set(SESSION, self.store.open_session(OTHER, self.now, None))
                self.assertFalse(client.get("/v1/vpn/purchases").json()["entitlement"]["active"])
                self.assertEqual(client.get("/v1/privacy/export").json()["vpn_test_orders"], [])
                event = self.update("/start").model_dump(by_alias=True)
                self.assertEqual(client.post("/v1/bot/test/webhook", json=event).status_code, 403)
                with patch.object(TestBot, "send") as sender:
                    self.assertEqual(client.post("/v1/bot/test/webhook", json=event,
                        headers={"X-Telegram-Bot-Api-Secret-Token": "S" * 40}).status_code, 200)
                    self.assertEqual(sender.call_args.kwargs["chat_id"], USER)


class BotProviderDeadlineTests(unittest.TestCase):
    def test_slow_stream_and_hanging_headers_have_absolute_deadline(self):
        self.assertEqual(PROVIDER_DEADLINE, 4)
        self.assertLess(CHECKOUT_DB_BUDGET + PROVIDER_DEADLINE, 10)
        original_client = httpx.AsyncClient
        closed = []
        class Trickle(httpx.AsyncByteStream):
            async def __aiter__(self):
                for _ in range(100):
                    await asyncio.sleep(.01)
                    yield b" "  # Each chunk arrives before a per-read timeout.
            async def aclose(self):
                closed.append(True)
        async def stream(request):
            return httpx.Response(200, stream=Trickle())
        async def hang(request):
            await asyncio.Event().wait()
        for handler in (stream, hang):
            with self.subTest(handler=handler.__name__):
                transport = httpx.MockTransport(handler)
                with patch("arigram.bot.PROVIDER_DEADLINE", .06), patch("httpx.AsyncClient",
                           side_effect=lambda **kw: original_client(transport=transport, **kw)):
                    before = time.monotonic()
                    with self.assertRaises(ProviderUnavailable):
                        TestBot("123:fixture", "S" * 40, 25, None).send("answerPreCheckoutQuery", ok=True)
                    self.assertLess(time.monotonic() - before, .5)
        self.assertTrue(closed)

    def test_sender_bounds_body_and_handles_non_ok_malformed_or_http_failures(self):
        original_client = httpx.AsyncClient
        for status_code, body in ((200, b'{"ok":false}'), (200, b"null"), (502, b"gateway"),
                                  (200, b"[" * 66000), (200, b"not-json")):
            with self.subTest(status=status_code, body_size=len(body)):
                transport = httpx.MockTransport(lambda req: httpx.Response(status_code, content=body))
                with patch("httpx.AsyncClient", side_effect=lambda **kw: original_client(transport=transport, **kw)):
                    with self.assertRaises(ProviderUnavailable):
                        TestBot("123:fixture", "S" * 40, 25, None).send("sendMessage", text="fixture")


if __name__ == "__main__":
    unittest.main()
