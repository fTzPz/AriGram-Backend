"""Private-chat navigation and durable Telegram Stars test checkout.

Local effects are transactional; outbound Telegram delivery is at least once.
Only the existing Bot API test environment is supported here.
"""

import asyncio
import hashlib
import json
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from hmac import compare_digest
from typing import Annotated

import httpx
from pydantic import BaseModel, Field, StrictInt, StringConstraints

from arigram import support, vpn_billing
from arigram.config import https_origin
from arigram.identity import telegram_id
from arigram.store import Store, digest
from arigram.subscriptions import (
    OrderMismatch, TrialUnavailable, authorize_checkout_in_transaction, create_order_in_transaction,
    record_payment, start_trial_in_transaction, status_in_transaction,
)
from arigram.vpn_access import DeviceNotFound, ManagedVPN, Unavailable, device_limit

Identifier = Annotated[str, StringConstraints(min_length=1, max_length=256)]
ACTION_TTL = 900
CONVERSATION_TTL = 600
UPDATE_RETENTION = 7 * 86400
PROVIDER_DEADLINE = 4
CHECKOUT_DB_BUDGET = 2
CHECKOUT_BUSY_MILLISECONDS = 500
APPLICATION_LABELS = {
    "scheduled": "оплаченный период ещё не начался", "inactive": "отдельное право VPN не активно",
    "unconfigured": "узлы временно не настроены", "awaiting_device": "добавьте профиль устройства",
    "awaiting_link": "выдайте ссылку профилю или войдите из клиента", "ready": "применено на узле",
    "pending": "ожидается подтверждение узла", "failed": "узел не подтвердил готовность; нужна проверка",
}
DEVICE_LABELS = {
    "pending": "ожидает узел или выдачу ссылки", "ready": "узел подтвердил доступ",
    "revocation_pending": "отзыв ожидает подтверждения узла или истечения lease",
    "revoked": "отозван", "expired": "истекла ссылка", "quota_limited": "выше лимита профилей",
    "plan_unavailable": "для текущего плана нет узла",
}


class ProviderUnavailable(Exception):
    pass


class Sender(BaseModel):
    id: StrictInt


class Chat(Sender):
    type: str


class Payment(BaseModel):
    currency: str
    total_amount: Annotated[StrictInt, Field(gt=0)]
    invoice_payload: Identifier
    telegram_payment_charge_id: Identifier


class Checkout(BaseModel):
    id: Identifier
    payer: Annotated[Sender, Field(alias="from")]
    currency: str
    total_amount: Annotated[StrictInt, Field(gt=0)]
    invoice_payload: Identifier


class Message(BaseModel):
    date: StrictInt
    chat: Chat
    sender: Annotated[Sender | None, Field(alias="from")] = None
    text: str | None = None
    successful_payment: Payment | None = None
    refunded_payment: Payment | None = None


class Callback(BaseModel):
    id: Identifier
    sender: Annotated[Sender, Field(alias="from")]
    message: Message | None = None
    data: Annotated[str, StringConstraints(max_length=64)] = ""


class Update(BaseModel):
    update_id: Annotated[StrictInt, Field(ge=0)]
    message: Message | None = None
    pre_checkout_query: Checkout | None = None
    callback_query: Callback | None = None


def stamp(value: int | None) -> str:
    return datetime.fromtimestamp(value, timezone.utc).strftime("%d.%m.%Y %H:%M UTC") if value else "—"


def _response(method, **payload):
    return {"method": method, "payload": payload}


def _message(user, text, rows=()):
    fields = {"reply_markup": {"inline_keyboard": list(rows)}} if rows else {}
    return _response("sendMessage", chat_id=user, text=text[:4000], **fields)


class TestBot:
    def __init__(self, token: str, secret: str, price: int, founder_id: int | None, *,
                 vpn: ManagedVPN | None = None, offers=(), origin: str | None = None):
        if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
            raise ValueError("Invalid test Bot API token format")
        if not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", secret) or type(price) is not int or not 1 <= price <= 10000:
            raise ValueError("Invalid test webhook secret or test price")
        self.base_url = f"https://api.telegram.org/bot{token}/test/"
        self.bot_id = token.split(":", 1)[0] + ":test"
        self.secret = secret.encode("ascii")
        self.price = price
        self.founder_id = founder_id
        self.vpn = vpn
        self.offers = {offer.id: offer for offer in offers}
        self.origin = https_origin(origin) if origin else None

    def verifies(self, header: str) -> bool:
        return compare_digest(self.secret, header.encode())

    def send(self, method: str, **payload):
        async def bounded_request():
            # HTTPX's per-phase timeout alone is not a wall-clock deadline:
            # a peer can stream small chunks forever. Include connect/read/close.
            async with asyncio.timeout(PROVIDER_DEADLINE):
                async with httpx.AsyncClient(timeout=PROVIDER_DEADLINE, follow_redirects=False) as client:
                    async with client.stream("POST", self.base_url + method, json=payload) as response:
                        response.raise_for_status()
                        body = bytearray()
                        async for part in response.aiter_bytes():
                            body.extend(part)
                            if len(body) > 65536:
                                raise ProviderUnavailable()
                        if json.loads(body).get("ok") is not True:
                            raise ProviderUnavailable()
        try:
            asyncio.run(bounded_request())
        except (TimeoutError, httpx.HTTPError, ValueError, AttributeError, RecursionError, ImportError):
            raise ProviderUnavailable() from None

    def _checkout(self, store, check, user, now):
        """Leave headroom inside Telegram's 10-second pre-checkout deadline."""
        if user == self.founder_id:
            return False
        deadline = time.monotonic() + CHECKOUT_DB_BUDGET
        def check_budget():
            if time.monotonic() >= deadline:
                raise TimeoutError
        db = None
        try:
            db = store.connect()
            db.execute(f"PRAGMA busy_timeout={CHECKOUT_BUSY_MILLISECONDS}")
            db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
            db.execute("BEGIN IMMEDIATE")
            check_budget()
            if check.invoice_payload.startswith("vpn:"):
                order = db.execute("SELECT offer_id FROM vpn_purchase_orders WHERE payload=?", (check.invoice_payload,)).fetchone()
                ok = bool(order and order["offer_id"] in self.offers and self._ready(db, now, check_budget)
                          and vpn_billing.authorize(db, user, check.invoice_payload, check.total_amount,
                                                    check.currency, check.id, now))
            else:
                ok = authorize_checkout_in_transaction(db, user, check.invoice_payload, check.total_amount,
                                                       check.currency, check.id, now)
            check_budget()
            db.commit()
            return ok
        except (TimeoutError, sqlite3.Error, OSError, Unavailable):
            return False
        finally:
            if db is not None:
                db.set_progress_handler(None, 0)
                if db.in_transaction:
                    db.rollback()
                db.close()

    def _button(self, db, user, now, label, kind, **arguments):
        token = secrets.token_urlsafe(24)
        db.execute("INSERT INTO bot_actions VALUES (?, ?, ?, ?, ?, ?, NULL)",
                   (digest(token), self.bot_id, user, kind, json.dumps(arguments), now + ACTION_TTL))
        return {"text": label, "callback_data": "b:" + token}

    def _portal(self, fragment=""):
        return [[{"text": "Открыть личный кабинет", "url": self.origin + "/" + fragment}]] if self.origin else []

    def _menu(self, db, user, now):
        button = lambda label, kind: self._button(db, user, now, label, kind)
        return _message(user, "AriGram · тестовый бот\nВыберите раздел. Платежи работают только в тестовой среде.", [
            [button("Аккаунт", "account"), button("AriVPN", "vpn")],
            [button("Тарифы и продление", "plans"), button("История оплат", "history")],
            [button("Поддержка", "support"), button("Мои обращения", "tickets")],
            [button("Другие функции", "features")],
        ])

    def _application(self, db, user, now):
        if self.vpn is None:
            purchased = vpn_billing.entitlement(db, user, now)
            return "unconfigured" if purchased["active"] else "scheduled" if purchased["next_starts_at"] else "inactive"
        return self.vpn.purchase_state(db, user, now)

    def _account(self, db, user, now):
        account = status_in_transaction(db, user, self.founder_id, now)
        text = f"Ваш аккаунт: {user}\nAriGram: {account.get('title', account['plan'])}"
        if account["expires_at"]:
            text += "\nAriGram Premium до " + stamp(account["expires_at"])
        if account.get("trial", {}).get("active"):
            text += "\nАктивен пробный период AriGram Premium."
        purchased = vpn_billing.entitlement(db, user, now)
        if purchased["active"]:
            text += (f"\nОтдельный VPN: {purchased['profile_limit']} профилей в текущем периоде"
                     f"\nТекущий период до {stamp(purchased['transition_at'])}"
                     f"\nВсе оплаченные периоды до {stamp(purchased['expires_at'])}")
        elif purchased["next_starts_at"]:
            text += "\nСледующий оплаченный VPN-период с " + stamp(purchased["next_starts_at"])
        else:
            text += "\nОтдельная VPN-покупка не активна."
        text += "\nПрименение отдельного VPN-права: " + APPLICATION_LABELS[self._application(db, user, now)]
        rows = [[self._button(db, user, now, "Обновить", "account"),
                 self._button(db, user, now, "Тарифы", "plans")]]
        if account.get("trial", {}).get("available"):
            rows.append([self._button(db, user, now, "Включить пробный Premium на 7 дней", "trial")])
        return _message(user, text, rows + self._portal())

    def _ready(self, db, now, check_budget=None):
        try:
            return bool(self.vpn and self.vpn.purchase_ready(db, now, check_budget))
        except Unavailable:
            return False

    def _plans(self, db, user, now, vpn_only=False):
        if user == self.founder_id:
            return _message(user, "Founder & Developer: бессрочный AriGram Premium и AriVPN без тарифного лимита профилей. Покупка не требуется.",
                            self._portal("#vpn-access-panel"))
        rows, text = [], ["Тестовые тарифы. Продление вручную, автоматических списаний нет."]
        if not vpn_only:
            text.append(f"AriGram Premium: 30 дней · {self.price} XTR. Действующие права Premium сохраняются.")
            rows.append([self._button(db, user, now, "Premium · 30 дней", "premium", price=self.price)])
        if not self.offers:
            text.append("Отдельные тарифы AriVPN ещё не настроены владельцем сервиса.")
        else:
            ready = self._ready(db, now)
            text.append("AriVPN: отдельное право на управляемые VLESS-узлы; срок ссылки — 30 дней независимо от оплаты.")
            for offer in self.offers.values():
                text.append(f"{offer.title}: {offer.duration_days} дней · {offer.profile_limit} профилей · {offer.price_xtr} XTR")
                if ready:
                    rows.append([self._button(db, user, now, offer.title, "buy_vpn", offer=offer.model_dump())])
            if not ready:
                text.append("Покупка VPN недоступна: пока нет узла с действующим подтверждением готовности.")
            text.append("Повторная покупка добавляет период после уже оплаченных. Возврат не меняет даты других покупок.")
        rows.append([self._button(db, user, now, "Обновить тарифы", "vpnplans" if vpn_only else "plans"),
                     self._button(db, user, now, "История", "history")])
        return _message(user, "\n\n".join(text), rows)

    def _invoice(self, db, user, now, offer=None):
        if user == self.founder_id:
            return self._account(db, user, now)
        if offer is None:
            payload = create_order_in_transaction(db, user, self.price, now)
            title, label, description, amount = ("AriGram Premium · тест", "30 дней",
                "Тестовая подписка AriGram Premium на 30 дней. Продление вручную.", self.price)
        else:
            if not self._ready(db, now):
                return _message(user, "Заказ VPN не создан: нет подтверждённого готового узла. Обновите /vpnplans позднее.")
            payload = vpn_billing.create_order(db, user, offer, now)
            title, label, description, amount = ("AriVPN · тест", offer.title,
                f"{offer.title}: {offer.duration_days} дней, {offer.profile_limit} VPN-профилей. "
                "Управляемые VLESS-узлы. Отдельное право VPN, продление вручную.", offer.price_xtr)
        return _response("sendInvoice", chat_id=user, title=title, description=description,
                         payload=payload, currency="XTR", provider_token="",
                         prices=[{"label": label, "amount": amount}], start_parameter="arigram-sandbox")

    def _vpn(self, db, user, now):
        if not self.vpn or not self.vpn.nodes:
            return _message(user, "AriVPN: управляемые узлы ещё не настроены. Оплата VPN недоступна.", [
                [self._button(db, user, now, "Тарифы VPN", "vpnplans"),
                 self._button(db, user, now, "Поддержка VPN", "support_begin", category="VPN")],
            ] + self._portal("#vpn-access-panel"))
        account = self.vpn._account(user, now, db)
        rows = db.execute("SELECT * FROM vpn_access_devices WHERE telegram_id = ? ORDER BY created_at DESC, id LIMIT 10",
                          (user,)).fetchall()
        limit = device_limit(account)
        quota = "без тарифного лимита профилей" if limit is None else f"лимит {limit} логических профилей"
        lines = [f"AriVPN · {quota}", "Ссылки и ключи выдаются в личном кабинете."]
        buttons = []
        try:
            desired = {node.id: self.vpn._desired(db, node, now) for node in self.vpn.nodes.values()}
            for row in rows:
                item = self.vpn._metadata(db, row, now, desired)
                lines.append(f"{item['name']} · {item['platform']} · {DEVICE_LABELS[item['state']]}")
                if row["revoked_at"] is None:
                    buttons.append([self._button(db, user, now, ("Отозвать: " + row["name"])[:60],
                                                 "revoke_ask", device=row["id"])])
        except Unavailable:
            lines.append("Состояние узла не удалось прочитать. Обратитесь в поддержку; оплаченные права сохранены.")
        if not rows:
            lines.append("Профилей пока нет. Войдите в клиент AriVPN или добавьте профиль в кабинете.")
        buttons.extend([[self._button(db, user, now, "Обновить VPN", "vpn"),
                         self._button(db, user, now, "Купить / продлить", "vpnplans")]])
        return _message(user, "\n".join(lines), buttons + self._portal("#vpn-access-panel"))

    def _history(self, db, user, now):
        lines = ["Последние тестовые заказы. XTR — Telegram Stars."]
        for order in vpn_billing.history(db, user, now, limit=6):
            state = {"paid": "оплачено", "refunded": "возвращено", "expired": "счёт истёк",
                     "checkout_authorized": "ожидается результат оплаты", "awaiting_payment": "ожидается оплата"}[order["state"]]
            lines.append(f"VPN · {order['title']} · {order['price_xtr']} XTR · {state}")
            if order["access_starts_at"] is not None:
                lines.append(f"  Период: {stamp(order['access_starts_at'])} — {stamp(order['access_expires_at'])}")
            if order["charge_id"]:
                lines.append("  Квитанция: " + order["charge_id"])
        for order in db.execute(
            """SELECT o.price_xtr, o.expires_at, p.occurred_at, p.refunded_at, p.charge_id FROM orders o
               LEFT JOIN payments p ON p.payload = o.payload WHERE o.telegram_id = ? ORDER BY o.rowid DESC LIMIT 6""", (user,),
        ):
            state = ("возвращено" if order["refunded_at"] is not None else "оплачено" if order["occurred_at"] is not None
                     else "счёт истёк" if order["expires_at"] <= now else "ожидается оплата")
            lines.append(f"Premium · {order['price_xtr']} XTR · {state}")
            if order["charge_id"]:
                lines.append("  Квитанция: " + order["charge_id"])
        for order in db.execute("SELECT price_kopecks, status, refunded_kopecks FROM rub_orders WHERE telegram_id = ? ORDER BY rowid DESC LIMIT 3", (user,)):
            lines.append(f"Premium · веб-тест RUB · {order['price_kopecks'] / 100:.2f} ₽ · {order['status']}"
                         + (f" · возвращено {order['refunded_kopecks'] / 100:.2f} ₽" if order["refunded_kopecks"] else ""))
        if len(lines) == 1:
            lines.append("Заказов пока нет.")
        lines.append("Применение отдельного VPN-права: " + APPLICATION_LABELS[self._application(db, user, now)])
        return _message(user, "\n".join(lines), [[self._button(db, user, now, "Обновить историю", "history"),
                                               self._button(db, user, now, "Помощь с оплатой", "support_begin", category="PAYMENT")]])

    def _support(self, db, user, now):
        return _message(user, "Выберите тему. Следующее сообщение станет обращением. Не присылайте пароли, ключи или ссылки подписки. "
                        "По вопросам покупки отвечает AriGram; поддержка Telegram эти обращения не обрабатывает.", [
            [self._button(db, user, now, "VPN", "support_begin", category="VPN"),
             self._button(db, user, now, "Оплата", "support_begin", category="PAYMENT")],
            [self._button(db, user, now, "Возврат", "support_begin", category="REFUND"),
             self._button(db, user, now, "Другая функция", "support_begin", category="OTHER")],
            [self._button(db, user, now, "Мои обращения", "tickets")],
        ])

    def _support_begin(self, db, user, now, category):
        if category not in {"VPN", "PAYMENT", "REFUND", "OTHER"}:
            raise OrderMismatch("Invalid support action")
        db.execute("""INSERT INTO bot_conversations VALUES (?, ?, ?, ?)
                   ON CONFLICT(bot_id, telegram_id) DO UPDATE SET kind=excluded.kind, expires_at=excluded.expires_at""",
                   (self.bot_id, user, category, now + CONVERSATION_TTL))
        return _message(user, "Опишите вопрос одним сообщением (10–2000 символов) в течение 10 минут. "
                        "Можно указать номер транзакции. Не присылайте секреты. /cancel — отменить.")

    def _submit_support(self, db, user, now, category, description):
        text = description.strip()
        if not 10 <= len(text) <= 2000:
            return _message(user, "Описание должно содержать 10–2000 символов. Повторите сообщение или /cancel.")
        ticket = support.create_in_transaction(db, user, category, text, now)
        if ticket is None:
            return _message(user, "Дневной лимит: 5 новых обращений. Посмотрите существующие через /tickets.")
        db.execute("DELETE FROM bot_conversations WHERE bot_id = ? AND telegram_id = ?", (self.bot_id, user))
        return _message(user, f"Обращение #{ticket} принято. Ответ появится в /tickets и личном кабинете.",
                        [[self._button(db, user, now, "Мои обращения", "tickets")]])

    def _tickets(self, db, user, now):
        tickets = support.list_owned(db, user)[:10]
        text = "Ваши последние обращения:\n" + "\n".join(f"#{t['id']} · {t['category']} · {t['status']}" for t in tickets)
        if not tickets:
            text = "У вас пока нет обращений. /support — создать."
        return _message(user, text, [[self._button(db, user, now, f"Открыть #{t['id']}", "ticket", ticket=t["id"])] for t in tickets])

    def _ticket(self, db, user, now, ticket_id):
        ticket = db.execute("SELECT * FROM support_tickets WHERE id = ? AND telegram_id = ?", (ticket_id, user)).fetchone()
        if ticket is None:
            return _message(user, "Обращение не найдено.")
        text = f"Обращение #{ticket_id} · {ticket['status']}\n{ticket['description']}"
        if ticket["reply"]:
            text += "\n\nОтвет поддержки:\n" + ticket["reply"]
        rows = [[self._button(db, user, now, "Обновить", "ticket", ticket=ticket_id)]]
        if ticket["status"] != "CLOSED":
            rows.append([self._button(db, user, now, "Закрыть обращение…", "ticket_close_ask", ticket=ticket_id)])
        return _message(user, text, rows + self._portal("#support"))

    def _features(self, db, user, now):
        text = ("Другие функции AriGram:\nAriGram Cloud — настройки с отдельным согласием.\n"
                "AriPrivacy — экспорт и управление сеансами.\nAriSearch — поиск по вашим заметкам.\n"
                "AriGuard и AriModeration — проверки текста.\nAriAI — инструмент по явному запросу в кабинете.\n"
                "Обновления — подготовленные клиенты Android и Windows.")
        return _message(user, text, self._portal())

    def _dispatch(self, db, user, now, kind, args):
        if kind in {"menu", "account", "plans", "vpn", "history", "support", "tickets", "features"}:
            return getattr(self, "_" + kind)(db, user, now)
        if kind == "vpnplans":
            return self._plans(db, user, now, vpn_only=True)
        if kind == "premium":
            if args and args.get("price") != self.price:
                return _message(user, "Тариф изменился. Откройте /plans для нового счёта.")
            return self._invoice(db, user, now)
        if kind == "buy_vpn":
            data = args.get("offer", {})
            offer = self.offers.get(data.get("id"))
            if offer is None or offer.model_dump() != data:
                return _message(user, "Тариф VPN изменился. Откройте /vpnplans для нового счёта.")
            return self._invoice(db, user, now, offer)
        if kind == "trial":
            try:
                start_trial_in_transaction(db, user, self.founder_id, now)
            except TrialUnavailable:
                return _message(user, "Пробный период недоступен. Текущие права — /account.")
            return self._account(db, user, now)
        if kind == "support_begin":
            return self._support_begin(db, user, now, args["category"])
        if kind == "ticket":
            return self._ticket(db, user, now, args["ticket"])
        if kind in {"ticket_close_ask", "ticket_close"}:
            row = db.execute("SELECT id FROM support_tickets WHERE id = ? AND telegram_id = ?", (args["ticket"], user)).fetchone()
            if row is None:
                return _message(user, "Обращение не найдено.")
            if kind == "ticket_close_ask":
                return _message(user, f"Закрыть обращение #{row['id']}?", [[
                    self._button(db, user, now, "Да, закрыть", "ticket_close", ticket=row["id"]),
                    self._button(db, user, now, "Оставить открытым", "ticket", ticket=row["id"]),
                ]])
            db.execute("UPDATE support_tickets SET status='CLOSED', updated_at=CASE WHEN status='CLOSED' THEN updated_at ELSE ? END WHERE id=? AND telegram_id=?", (now, row["id"], user))
            return _message(user, f"Обращение #{row['id']} закрыто.")
        if kind in {"revoke_ask", "revoke"}:
            if self.vpn is None:
                return _message(user, "Управление VPN временно недоступно.")
            try:
                row = self.vpn._owned(db, user, args["device"])
            except DeviceNotFound:
                return _message(user, "Профиль не найден.")
            if kind == "revoke_ask":
                return _message(user, f"Отозвать профиль «{row['name']}»? Его ссылка и вход из клиента перестанут действовать.", [[
                    self._button(db, user, now, "Да, отозвать", "revoke", device=row["id"]),
                    self._button(db, user, now, "Отмена", "vpn"),
                ]])
            self.vpn._revoke(db, row["id"], now)
            return _message(user, "Профиль отозван в Backend. Остановка доступа на узле ожидает его подтверждения "
                            "или истечения текущего lease (не более 90 секунд). Оплаченный период сохранён.")
        if kind == "cancel":
            db.execute("DELETE FROM bot_conversations WHERE bot_id=? AND telegram_id=?", (self.bot_id, user))
            return _message(user, "Ввод обращения отменён. /start — меню.")
        raise OrderMismatch("Unknown bot action")

    def _prepare(self, db, update, user, now):
        if callback := update.callback_query:
            ack = _response("answerCallbackQuery", callback_query_id=callback.id)
            token = callback.data[2:] if callback.data.startswith("b:") else ""
            if not re.fullmatch(r"[A-Za-z0-9_-]{32}", token):
                return [ack, _message(user, "Кнопка недействительна. Откройте /start.")]
            action = db.execute("SELECT * FROM bot_actions WHERE digest=? AND bot_id=? AND telegram_id=? AND expires_at>?",
                                (digest(token), self.bot_id, user, now)).fetchone()
            if action is None:
                return [ack, _message(user, "Кнопка устарела. Откройте /start.")]
            # Navigation refreshes state; mutations and invoice creation replay one result.
            once = action["kind"] in {"premium", "buy_vpn", "trial", "revoke", "ticket_close"}
            if once and action["result"] is not None:
                result = json.loads(action["result"])
            else:
                result = self._dispatch(db, user, now, action["kind"], json.loads(action["arguments"]))
                if once:
                    db.execute("UPDATE bot_actions SET result=? WHERE digest=?", (json.dumps(result), action["digest"]))
            return [ack, result]
        msg = update.message
        if payment := msg.successful_payment or msg.refunded_payment:
            changed = vpn_billing.record(db, user, payment.invoice_payload, payment.total_amount, payment.currency,
                                         payment.telegram_payment_charge_id, msg.date, refund=msg.refunded_payment is not None)
            if not changed:
                return []
            text = ("Возврат тестовой VPN-оплаты учтён. Другие покупки и права Founder сохранены."
                    if msg.refunded_payment else "Тестовая оплата VPN подтверждена и сохранена.")
            text += "\nПрименение: " + APPLICATION_LABELS[self._application(db, user, now)]
            return [_message(user, text, [[self._button(db, user, now, "Аккаунт и даты", "account"),
                                         self._button(db, user, now, "VPN", "vpn")]])]
        text = (msg.text or "").strip()
        word, _, rest = text.partition(" ")
        command = word.split("@", 1)[0].lower()
        aliases = {"/start": "menu", "/help": "menu", "/account": "account", "/subscription": "account",
                   "/plans": "plans", "/premium": "premium", "/vpn": "vpn", "/devices": "vpn",
                   "/vpnplans": "vpnplans", "/renew": "plans", "/history": "history", "/support": "support",
                   "/tickets": "tickets", "/trial": "trial", "/cancel": "cancel", "/features": "features"}
        if command in {"/paysupport", "/refund"}:
            category = "REFUND" if command == "/refund" else "PAYMENT"
            self._support_begin(db, user, now, category)
            return [self._submit_support(db, user, now, category, rest) if rest.strip()
                    else self._support_begin(db, user, now, category)]
        if command == "/support" and rest.strip():
            self._support_begin(db, user, now, "OTHER")
            return [self._submit_support(db, user, now, "OTHER", rest)]
        if command in aliases:
            if command == "/start" and rest.strip() == "vpn":
                return [self._vpn(db, user, now)]
            return [self._dispatch(db, user, now, aliases[command], {})]
        if command in {"/cloud", "/privacy", "/ai", "/search", "/guard", "/moderation", "/downloads"}:
            section = {"/cloud": "cloud-panel", "/privacy": "privacy-panel", "/ai": "ai-panel",
                       "/search": "notes-panel", "/guard": "guard-panel", "/moderation": "moderation-panel",
                       "/downloads": "releases-panel"}[command]
            return [_message(user, "Откройте выбранную функцию в личном кабинете AriGram.", self._portal("#" + section))]
        if command == "/terms":
            return [_message(user, "Это тестовая среда. Используются тестовые Stars; автоматических списаний нет. "
                             "Условия конкретного VPN-периода показаны в /vpnplans и счёте. "
                             "Срок секретной ссылки (30 дней) отдельно от оплаты. "
                             "Вопросы и запрос возврата: /paysupport или /refund. Коммерческие продажи здесь не включены.")]
        conversation = db.execute("SELECT kind FROM bot_conversations WHERE bot_id=? AND telegram_id=? AND expires_at>?",
                                  (self.bot_id, user, now)).fetchone()
        if conversation and not text.startswith("/"):
            return [self._submit_support(db, user, now, conversation["kind"], text)]
        return [_message(user, "Используйте /start для меню или /support для обращения.")]

    def _deliver(self, store, update_id, responses, sent_count, claim):
        for index in range(sent_count, len(responses)):
            response = responses[index]
            try:
                self.send(response["method"], **response["payload"])
            except ProviderUnavailable:
                # Callback queries expire quickly. Their best-effort acknowledgement
                # must not permanently block delivery of the committed result.
                if response["method"] != "answerCallbackQuery":
                    with store.transaction(write=True) as db:
                        db.execute("UPDATE bot_updates SET delivery_until=0, delivery_token=NULL WHERE bot_id=? AND update_id=? AND delivery_token=?",
                                   (self.bot_id, update_id, claim))
                    raise
            with store.transaction(write=True) as db:
                changed = db.execute("UPDATE bot_updates SET sent_count=? WHERE bot_id=? AND update_id=? AND delivery_token=?",
                                     (index + 1, self.bot_id, update_id, claim)).rowcount
                if not changed:
                    raise ProviderUnavailable()
        with store.transaction(write=True) as db:
            db.execute("UPDATE bot_updates SET delivery_until=0, delivery_token=NULL WHERE bot_id=? AND update_id=? AND delivery_token=?",
                       (self.bot_id, update_id, claim))

    def handle(self, update: Update, store: Store, now: int):
        if sum(item is not None for item in (update.message, update.callback_query, update.pre_checkout_query)) > 1:
            raise OrderMismatch("Ambiguous update")
        if check := update.pre_checkout_query:
            user = telegram_id(check.payer.id)
            ok = self._checkout(store, check, user, now)
            fields = {} if ok else {"error_message": "Заказ недоступен или узел не готов. Обновите /plans."}
            self.send("answerPreCheckoutQuery", pre_checkout_query_id=check.id, ok=ok, **fields)
            return
        callback = update.callback_query
        msg = callback.message if callback else update.message
        if msg is None or msg.chat.type != "private":
            return
        user = telegram_id(msg.chat.id)
        if callback:
            if callback.sender.id != user:
                return
        else:
            if msg.successful_payment and msg.refunded_payment:
                raise OrderMismatch("Ambiguous payment")
            payment = msg.successful_payment or msg.refunded_payment
            if payment:
                if msg.successful_payment and (msg.sender is None or msg.sender.id != user):
                    raise OrderMismatch("Unexpected payer")
                if not payment.invoice_payload.startswith("vpn:"):
                    record_payment(store, user, payment.invoice_payload, payment.total_amount, payment.currency,
                                   payment.telegram_payment_charge_id, msg.date, refund=msg.refunded_payment is not None)
                    return
            elif msg.sender is None or msg.sender.id != user or not (msg.text or "").strip():
                return
            elif not now - 86400 <= msg.date <= now + 60:
                # Receipt retention cannot turn an ancient command into a new purchase.
                return
        event_digest = hashlib.sha256(update.model_dump_json(by_alias=True).encode()).hexdigest()
        with store.transaction(write=True) as db:
            db.execute("DELETE FROM bot_updates WHERE created_at < ? AND delivery_until < ?", (now - UPDATE_RETENTION, now))
            db.execute("DELETE FROM bot_actions WHERE expires_at <= ?", (now,))
            db.execute("DELETE FROM bot_conversations WHERE expires_at <= ?", (now,))
            previous = db.execute("SELECT * FROM bot_updates WHERE bot_id=? AND update_id=?", (self.bot_id, update.update_id)).fetchone()
            if previous:
                if previous["event_digest"] != event_digest or previous["telegram_id"] != user:
                    raise OrderMismatch("Conflicting update ID")
                responses, sent_count = json.loads(previous["responses"]), previous["sent_count"]
                if sent_count >= len(responses):
                    return
                if previous["delivery_until"] > now:
                    raise ProviderUnavailable()
            else:
                db.execute("INSERT INTO users VALUES (?, ?) ON CONFLICT(telegram_id) DO NOTHING", (user, now))
                responses, sent_count = self._prepare(db, update, user, now), 0
                db.execute("INSERT INTO bot_updates (bot_id,update_id,event_digest,telegram_id,created_at,responses) VALUES (?,?,?,?,?,?)",
                           (self.bot_id, update.update_id, event_digest, user, now, json.dumps(responses)))
            claim = secrets.token_hex(16)
            db.execute("UPDATE bot_updates SET delivery_token=?,delivery_until=? WHERE bot_id=? AND update_id=?",
                       (claim, now + 30, self.bot_id, update.update_id))
        self._deliver(store, update.update_id, responses, sent_count, claim)
