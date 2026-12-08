"""Server-owned AriGram Premium offers for the YooKassa test shop."""

from dataclasses import asdict, dataclass
from typing import Literal

OfferID = Literal["premium_30d", "premium_90d", "premium_180d", "premium_365d"]
DEFAULT_OFFER_ID: OfferID = "premium_30d"
DEFAULT_30_DAY_PRICE_KOPECKS = 24_900


@dataclass(frozen=True)
class Offer:
    id: OfferID
    duration_days: int
    amount_kopecks: int

    def view(self) -> dict:
        return asdict(self)


def catalog(price_30_days: int) -> tuple[Offer, ...]:
    return (
        Offer("premium_30d", 30, price_30_days),
        Offer("premium_90d", 90, 59_900),
        Offer("premium_180d", 180, 99_900),
        Offer("premium_365d", 365, 169_000),
    )
