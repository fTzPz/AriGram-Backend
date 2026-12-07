import base64
import hashlib
import re
import time
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from jwt import PyJWKClient

from arigram.config import https_origin

ISSUER = "https://oauth.telegram.org"
JWKS_URL = ISSUER + "/.well-known/jwks.json"
OIDC_CALLBACK = "/v1/login/oidc/callback"
TELEGRAM_ID_MAX = (1 << 52) - 1
TOKEN_ALGORITHMS = ("RS256", "ES256", "EdDSA", "ES256K")
REQUIRED_CLAIMS = ("iss", "aud", "sub", "id", "iat", "exp", "nonce")


class LoginChallengeError(ValueError):
    pass


class InvalidTelegramID(ValueError):
    pass


class CodeExchangeError(ValueError):
    pass


def telegram_id(value: object) -> int:
    if type(value) is not int or not 1 <= value <= TELEGRAM_ID_MAX:
        raise InvalidTelegramID("Invalid Telegram ID")
    return value


class TelegramSigningKeys(PyJWKClient):
    def fetch_data(self) -> dict[str, Any]:
        # httpx decodes the compressed HTTP response before JSON parsing.
        try:
            response = httpx.get(self.uri, headers=self.headers, timeout=self.timeout, follow_redirects=False)
            response.raise_for_status()
            key_set = response.json()
        except (httpx.HTTPError, ValueError) as error:
            raise jwt.PyJWKClientConnectionError("Could not load Telegram signing keys") from error

        if not isinstance(key_set, dict) or not isinstance(key_set.get("keys"), list):
            raise jwt.PyJWKClientConnectionError("Telegram signing keys response is invalid")
        # Keep PyJWT's refresh cooldown when using the alternate HTTP transport.
        self._last_successful_fetch = time.monotonic()
        return key_set


class TelegramIdentity:
    def __init__(self, client_id: str):
        if not re.fullmatch(r"[1-9][0-9]{0,15}", client_id):
            raise ValueError("Invalid Telegram client ID")
        self.client_id = client_id
        self.jwks = TelegramSigningKeys(JWKS_URL, timeout=5)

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
        user_id = claims["id"]
        if isinstance(user_id, str) and re.fullmatch(r"[1-9][0-9]{0,15}", user_id):
            user_id = int(user_id)
        return telegram_id(user_id)


class TelegramCodeFlow:
    def __init__(self, client_id: str, secret: str, origin: str):
        self.client_id = client_id
        self.secret = secret
        self.redirect_uri = f"{https_origin(origin)}{OIDC_CALLBACK}"

    def authorization_url(self, state: str, nonce: str, verifier: str) -> str:
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        query = urlencode({
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "response_type": "code",
            "scope": "openid profile",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge.decode("ascii").rstrip("="),
            "code_challenge_method": "S256",
        })
        return f"{ISSUER}/auth?{query}"

    def exchange(self, code: str, verifier: str) -> str:
        try:
            response = httpx.post(
                f"{ISSUER}/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": self.redirect_uri,
                    "client_id": self.client_id,
                    "code_verifier": verifier,
                },
                auth=(self.client_id, self.secret),
                timeout=8,
                follow_redirects=False,
            )
            response.raise_for_status()
            payload = response.json()
        except (httpx.HTTPError, ValueError) as error:
            raise CodeExchangeError("Telegram code exchange failed") from error
        token = payload.get("id_token") if isinstance(payload, dict) else None
        if not isinstance(token, str) or not 16 <= len(token) <= 8192:
            raise CodeExchangeError("Telegram did not return an ID token")
        return token
