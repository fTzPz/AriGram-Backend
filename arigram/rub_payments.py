import re
import sqlite3
import uuid
from hmac import compare_digest
from typing import Annotated, Literal
from urllib.parse import urlsplit

import httpx
from pydantic import AwareDatetime, BaseModel, Field, StrictBool, StringConstraints, ValidationError, model_validator

from arigram import rub_offers
from arigram.config import https_origin
from arigram.store import Store
from arigram.subscriptions import OrderMismatch

ORDER_ID = r"^[a-f0-9]{32}$"
PROVIDER_ID = r"^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$"
ProviderID = Annotated[str, StringConstraints(pattern=PROVIDER_ID)]
OrderID = Annotated[str, StringConstraints(pattern=ORDER_ID)]
CHECKOUT_RETRY_WINDOW = 20 * 3600  # Below YooKassa's 24-hour idempotency window.


class ServiceUnavailable(Exception):
    pass


class OrderNotFound(Exception):
    pass


class PendingOrderConflict(Exception):
    def __init__(self, order):
        self.order = order


class CheckoutRequest(BaseModel):
    # Older clients may omit the body or send their former, ignored fields.
    offer_id: rub_offers.OfferID | None = None
    order_id: OrderID | None = None

    @model_validator(mode="after")
    def exclusive_selection(self):
        if self.offer_id is not None and self.order_id is not None:
            raise ValueError("Select an offer or resume an existing order")
        return self


def rubles(kopecks: int) -> str:
    return f"{kopecks // 100}.{kopecks % 100:02d}"


class Amount(BaseModel):
    value: Annotated[str, StringConstraints(pattern=r"^[0-9]{1,10}\.[0-9]{2}$")]
    currency: Literal["RUB"]

    @property
    def kopecks(self) -> int:
        return int(self.value.replace(".", ""))


class Confirmation(BaseModel):
    type: str
    confirmation_url: str | None = None


class Recipient(BaseModel):
    account_id: str


class Payment(BaseModel):
    id: ProviderID
    amount: Amount
    recipient: Recipient
    metadata: dict = Field(default_factory=dict)
    test: StrictBool
    paid: StrictBool
    status: Literal["pending", "waiting_for_capture", "succeeded", "canceled"]
    captured_at: AwareDatetime | None = None
    refunded_amount: Amount | None = None
    confirmation: Confirmation | None = None


class Refund(BaseModel):
    id: ProviderID
    payment_id: ProviderID
    amount: Amount
    status: Literal["pending", "succeeded", "canceled"]


class EventObject(BaseModel):
    id: ProviderID


class Event(BaseModel):
    type: Literal["notification"]
    event: Literal["payment.succeeded", "payment.canceled", "refund.succeeded"]
    object: EventObject


class YooKassa:
    def __init__(self, shop_id: str, secret: str, webhook_token: str, price: int, origin: str):
        if (
            not re.fullmatch(r"[0-9]{1,20}", shop_id) or not re.fullmatch(r"[!-~]{12,256}", secret)
            or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", webhook_token)
            or not 100 <= price <= 10_000_000
        ):
            raise ValueError("Invalid YooKassa test shop configuration")
        self.shop_id = shop_id
        self.secret = secret
        self.webhook_token = webhook_token.encode("ascii")
        self.price = price
        self.offers = rub_offers.catalog(price)
        self.origin = https_origin(origin)

    def verifies(self, token: str) -> bool:
        return compare_digest(self.webhook_token, token.encode())

    def request(self, model, method: str, path: str, **kwargs):
        try:
            response = httpx.request(
                method, f"https://api.yookassa.ru/v3/{path}",
                auth=(self.shop_id, self.secret), timeout=5, **kwargs,
            )
            response.raise_for_status()
            return model.model_validate_json(response.content)
        except (httpx.HTTPError, ValidationError):
            raise ServiceUnavailable() from None

    def create(self, order):
        return self.request(Payment, "POST", "payments", headers={"Idempotence-Key": order["id"]}, json={
            "amount": {"value": rubles(order["price_kopecks"]), "currency": "RUB"},
            "capture": True,
            "confirmation": {"type": "redirect", "return_url": order["return_url"]},
            "description": f"AriGram Premium · {order['duration_days']} дней · тест",
            "metadata": {"arigram_order_id": order["id"]},
        })

    def payment(self, payment_id: str):
        payment = self.request(Payment, "GET", f"payments/{payment_id}")
        if payment.id != payment_id:
            raise OrderMismatch("Unexpected YooKassa payment ID")
        return payment

    def refund(self, refund_id: str):
        refund = self.request(Refund, "GET", f"refunds/{refund_id}")
        if refund.id != refund_id or refund.status != "succeeded" or refund.amount.kopecks <= 0:
            raise OrderMismatch("Unconfirmed YooKassa refund")
        return refund


def order_view(order) -> dict:
    return {
        "id": order["id"],
        "amount_kopecks": order["price_kopecks"],
        "duration_days": order["duration_days"],
        "status": "refunded" if order["refunded_kopecks"] == order["price_kopecks"] else order["status"],
        "refunded_kopecks": order["refunded_kopecks"],
        "created_at": order["created_at"],
        "paid_at": order["paid_at"],
    }


def find_order(store: Store, shop_id: str, user_id: int, order_id: str | None = None):
    query = "SELECT * FROM rub_orders WHERE shop_id = ? AND telegram_id = ?"
    with store.transaction() as db:
        if order_id is not None:
            return db.execute(query + " AND id = ?", (shop_id, user_id, order_id)).fetchone()
        return db.execute(query + " ORDER BY rowid DESC LIMIT 1", (shop_id, user_id)).fetchone()


def checkout_order(store: Store, provider: YooKassa, user_id: int, now: int,
                   selection: CheckoutRequest | None = None):
    selection = selection or CheckoutRequest()
    offer = next(offer for offer in provider.offers
                 if offer.id == (selection.offer_id or rub_offers.DEFAULT_OFFER_ID))
    with store.transaction(write=True) as db:
        db.execute(
            """UPDATE rub_orders SET status = 'expired'
               WHERE shop_id = ? AND telegram_id = ? AND status = 'creating' AND created_at <= ?""",
            (provider.shop_id, user_id, now - CHECKOUT_RETRY_WINDOW),
        )
        if selection.order_id is not None:
            order = db.execute(
                "SELECT * FROM rub_orders WHERE shop_id = ? AND telegram_id = ? AND id = ?",
                (provider.shop_id, user_id, selection.order_id),
            ).fetchone()
            if order is None:
                raise OrderNotFound()
            return order
        order = db.execute(
            """SELECT * FROM rub_orders WHERE shop_id = ? AND telegram_id = ?
               AND status IN ('creating', 'pending')""",
            (provider.shop_id, user_id),
        ).fetchone()
        if order is not None:
            if order["duration_days"] != offer.duration_days or (
                selection.offer_id is not None and order["price_kopecks"] != offer.amount_kopecks
            ):
                raise PendingOrderConflict(order)
            return order
        order_id = uuid.uuid4().hex
        return db.execute(
            """INSERT INTO rub_orders (id, shop_id, telegram_id, price_kopecks, duration_days, created_at, return_url)
               VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING *""",
            (order_id, provider.shop_id, user_id, offer.amount_kopecks, offer.duration_days, now,
             f"{provider.origin}/?rub_order={order_id}"),
        ).fetchone()


def apply_payment(store: Store, provider: YooKassa, payment: Payment, order_id: str,
                  refund: Refund | None = None):
    if not payment.test or payment.recipient.account_id != provider.shop_id:
        raise OrderMismatch("Unexpected YooKassa environment or shop")
    if payment.metadata.get("arigram_order_id") != order_id:
        raise OrderMismatch("Unexpected YooKassa order ID")
    if payment.status == "succeeded" and (not payment.paid or payment.captured_at is None):
        raise OrderMismatch("Missing YooKassa capture")
    next_status = "pending" if payment.status == "waiting_for_capture" else payment.status
    aggregate = payment.refunded_amount.kopecks if payment.refunded_amount else 0
    paid_at = int(payment.captured_at.timestamp()) if payment.captured_at else None
    with store.transaction(write=True) as db:
        order = db.execute("SELECT * FROM rub_orders WHERE id = ?", (order_id,)).fetchone()
        if order is None:
            raise OrderNotFound()
        if (
            order["shop_id"] != provider.shop_id or payment.amount.kopecks != order["price_kopecks"]
            or order["provider_id"] not in (None, payment.id)
            or (paid_at is not None and paid_at < order["created_at"] - 30)
        ):
            raise OrderMismatch("YooKassa payment does not match the order")
        if order["status"] in ("succeeded", "canceled") and next_status == "pending":
            if refund is not None:
                raise ServiceUnavailable()
            return order
        if order["status"] in ("succeeded", "canceled") and order["status"] != next_status:
            raise OrderMismatch("Unexpected change to terminal YooKassa status")
        if order["status"] == "expired" and next_status == "pending":
            return order
        if refund is not None:
            if next_status != "succeeded":
                raise ServiceUnavailable()
            db.execute(
                """INSERT INTO rub_refunds (id, order_id, amount_kopecks) VALUES (?, ?, ?)
                   ON CONFLICT (id) DO NOTHING""",
                (refund.id, order_id, refund.amount.kopecks),
            )
        observed = db.execute(
            "SELECT COALESCE(SUM(amount_kopecks), 0) FROM rub_refunds WHERE order_id = ?", (order_id,),
        ).fetchone()[0]
        refunded = max(observed, aggregate, order["refunded_kopecks"])
        if refunded > order["price_kopecks"] or (refunded and next_status != "succeeded"):
            raise OrderMismatch("Invalid YooKassa refund amount")
        try:
            return db.execute(
                """UPDATE rub_orders SET provider_id = ?, status = ?, paid_at = COALESCE(paid_at, ?),
                       refunded_kopecks = ? WHERE id = ? RETURNING *""",
                (payment.id, next_status, paid_at if next_status == "succeeded" else None, refunded, order_id),
            ).fetchone()
        except sqlite3.IntegrityError:
            raise OrderMismatch("YooKassa payment already linked to another order") from None


def redirect_url(payment: Payment) -> str | None:
    confirmation = payment.confirmation
    if confirmation is None or confirmation.type != "redirect" or not confirmation.confirmation_url:
        return None
    url = confirmation.confirmation_url
    try:
        parsed = urlsplit(url)
        if (
            parsed.scheme == "https" and parsed.port in (None, 443) and not parsed.username
            and not parsed.password and "\\" not in url and not re.search(r"[\x00-\x20]", url)
            and any(parsed.hostname == host or (parsed.hostname or "").endswith("." + host)
                    for host in ("yoomoney.ru", "yookassa.ru"))
        ):
            return url
    except ValueError:
        pass
    raise OrderMismatch("Unexpected YooKassa confirmation URL")


def start(store: Store, provider: YooKassa, user_id: int, now: int,
          selection: CheckoutRequest | None = None) -> dict:
    order = checkout_order(store, provider, user_id, now, selection)
    if order["status"] not in ("creating", "pending"):
        return {"order": order_view(order), "confirmation_url": None}
    payment = provider.payment(order["provider_id"]) if order["provider_id"] else provider.create(order)
    order = apply_payment(store, provider, payment, order["id"])
    url = redirect_url(payment) if order["status"] == "pending" else None
    return {"order": order_view(order), "confirmation_url": url}


def refresh(store: Store, provider: YooKassa, user_id: int, order_id: str) -> dict:
    order = find_order(store, provider.shop_id, user_id, order_id)
    if order is None:
        raise OrderNotFound()
    if order["provider_id"]:
        order = apply_payment(store, provider, provider.payment(order["provider_id"]), order_id)
    return order_view(order)


def handle_event(store: Store, provider: YooKassa, event: Event):
    refund = provider.refund(event.object.id) if event.event == "refund.succeeded" else None
    payment = provider.payment(refund.payment_id if refund else event.object.id)
    order_id = payment.metadata.get("arigram_order_id")
    if not isinstance(order_id, str) or not re.fullmatch(ORDER_ID, order_id):
        return
    if refund is None and payment.status != event.event.removeprefix("payment."):
        raise ServiceUnavailable()
    try:
        apply_payment(store, provider, payment, order_id, refund)
    except OrderNotFound:
        return
