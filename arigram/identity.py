import re
import time

import jwt
from jwt import PyJWKClient

ISSUER = "https://oauth.telegram.org"
TELEGRAM_ID_MAX = (1 << 52) - 1
TOKEN_ALGORITHMS = ("RS256", "ES256", "EdDSA", "ES256K")
REQUIRED_CLAIMS = ("iss", "aud", "sub", "id", "iat", "exp", "nonce")


class LoginChallengeError(ValueError):
    pass


def telegram_id(value: int) -> int:
    if type(value) is not int or not 1 <= value <= TELEGRAM_ID_MAX:
        raise ValueError("Invalid Telegram ID")
    return value


class TelegramIdentity:
    def __init__(self, client_id: str):
        if not re.fullmatch(r"[1-9][0-9]{0,15}", client_id):
            raise ValueError("Invalid Telegram client ID")
        self.client_id = client_id
        self.jwks = PyJWKClient(ISSUER + "/.well-known/jwks.json", timeout=5)

    def verify(self, token: str, nonce: str) -> int:
        key = self.jwks.get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            key,
            algorithms=TOKEN_ALGORITHMS,
            audience=self.client_id,
            issuer=ISSUER,
            options={"require": REQUIRED_CLAIMS},
            leeway=5,
        )
        if claims["nonce"] != nonce or claims["iat"] < int(time.time()) - 300:
            raise LoginChallengeError("Invalid or stale challenge")
        return telegram_id(claims["id"])
