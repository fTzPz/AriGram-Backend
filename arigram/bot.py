import re
from hmac import compare_digest

import httpx
from pydantic import BaseModel, Field, StrictInt, StringConstraints
from typing import Annotated

from arigram.identity import telegram_id
from arigram.store import Store
from arigram.subscriptions import (
    OrderMismatch,
    authorize_checkout,
    create_order,
    record_payment,
    status,
)

Identifier = Annotated[str, StringConstraints(min_length=1, max_length=256)]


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


class Update(BaseModel):
    update_id: StrictInt
    message: Message | None = None
    pre_checkout_query: Checkout | None = None


class TestBot:
    def __init__(self, token: str, secret: str, price: int, founder_id: int | None):
        if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
            raise ValueError("Invalid test Bot API token format")
        if not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", secret) or not 1 <= price <= 10000:
            raise ValueError("Invalid test webhook secret or test price")
        self.base_url = f"https://api.telegram.org/bot{token}/test/"
        self.secret = secret.encode("ascii")
        self.price = price
        self.founder_id = founder_id

    def verifies(self, header: str) -> bool:
        return compare_digest(self.secret, header.encode())

    def send(self, method: str, **payload):
        try:
            response = httpx.post(self.base_url + method, json=payload, timeout=4)
            response.raise_for_status()
            if response.json().get("ok") is not True:
                raise ProviderUnavailable()
        except (httpx.HTTPError, ValueError, AttributeError):
            raise ProviderUnavailable() from None

    def handle(self, update: Update, store: Store, now: int):
        if check := update.pre_checkout_query:
            user_id = telegram_id(check.payer.id)
            ok = user_id != self.founder_id and authorize_checkout(
                store, user_id, check.invoice_payload, check.total_amount,
                check.currency, check.id, now,
            )
            fields = {} if ok else {"error_message": "Заказ недоступен. Создайте новый через /premium."}
            self.send("answerPreCheckoutQuery", pre_checkout_query_id=check.id, ok=ok, **fields)
            return
        msg = update.message
        if not msg or msg.chat.type != "private":
            return
        user_id = telegram_id(msg.chat.id)
        payment = msg.successful_payment or msg.refunded_payment
        if payment:
            if msg.successful_payment and (msg.sender is None or msg.sender.id != user_id):
                raise OrderMismatch("Unexpected payer")
            record_payment(
                store, user_id, payment.invoice_payload, payment.total_amount,
                payment.currency, payment.telegram_payment_charge_id, msg.date,
                refund=msg.refunded_payment is not None,
            )
            return
        if msg.sender is None or msg.sender.id != user_id or not (msg.text or "").strip():
            return
        command, *_ = msg.text.split(maxsplit=1)
        if command == "/premium" and user_id != self.founder_id:
            order = create_order(store, user_id, self.price, now)
            self.send(
                "sendInvoice", chat_id=user_id, title="AriGram Premium · тест",
                description="Тестовая подписка на 30 дней", payload=order, currency="XTR",
                provider_token="", prices=[{"label": "30 дней", "amount": self.price}],
                start_parameter="arigram-sandbox",
            )
            return
        if command in ("/subscription", "/premium"):
            subscription = status(store, user_id, self.founder_id, now)
            text = subscription.get("title", subscription["plan"])
            trial = subscription.get("trial")
            if trial and trial["active"] and trial["expires_at"] == subscription["expires_at"]:
                text = "AriGram Premium · активен пробный период"
        elif command in ("/start", "/help"):
            text = "Тестовая среда AriGram Pay\n/subscription · подписка\n/plans · тариф\n/paysupport · помощь"
        elif command == "/plans":
            text = f"Тестовый тариф: 30 дней за {self.price} XTR. /premium"
        elif command == "/paysupport":
            text = "Для разбора тестового платежа сообщите оператору тестовой среды номер транзакции."
        else:
            return
        self.send("sendMessage", chat_id=user_id, text=text)
