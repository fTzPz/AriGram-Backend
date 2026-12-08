"""Request protections that also apply when the app runs without Nginx."""

import re
from urllib.parse import urlsplit

from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

MAX_BODY_BYTES = 65536
SAFE_METHODS = frozenset(("GET", "HEAD", "OPTIONS"))
SERVICE_ENDPOINT = re.compile(
    r"/v1/(?:bot/test/webhook|payments/rub/webhook/[^/]+|vpn/health/[a-z0-9][a-z0-9-]{0,31}"
    r"|vpn/nodes/[a-z0-9][a-z0-9-]{0,31}/ack)"
)


def origin_key(value: str) -> tuple[str, str, int] | None:
    try:
        parsed = urlsplit(value)
        if (parsed.scheme not in ("https", "http") or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.path or parsed.query or parsed.fragment):
            return None
        port = parsed.port
        return (parsed.scheme, parsed.hostname, port if port is not None else
                (443 if parsed.scheme == "https" else 80))
    except ValueError:
        return None


class RequestSecurityMiddleware:
    def __init__(self, app: ASGIApp, public_origin: str | None = None):
        self.app = app
        self.public_origin = public_origin

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        # Service callbacks use their provider/node credentials, never session cookies.
        if scope["method"] not in SAFE_METHODS and not SERVICE_ENDPOINT.fullmatch(scope["path"]):
            expected = self.public_origin or f'{scope["scheme"]}://{headers.get("host", "")}'
            supplied = headers.get("origin")
            foreign_origin = supplied is not None and (
                origin_key(supplied) is None or origin_key(supplied) != origin_key(expected)
            )
            foreign_site = headers.get("sec-fetch-site", "").lower() in ("cross-site", "same-site")
            if foreign_origin or foreign_site:
                await JSONResponse({"detail": "Unexpected request origin"}, status_code=403)(scope, receive, send)
                return

        length = headers.get("content-length")
        if length is not None:
            try:
                declared = int(length)
                if declared < 0:
                    raise ValueError
            except ValueError:
                await JSONResponse({"detail": "Invalid content length"}, status_code=400)(scope, receive, send)
                return
            if declared > MAX_BODY_BYTES:
                await JSONResponse({"detail": "Request too large"}, status_code=413)(scope, receive, send)
                return

        # Check actual bytes too: Content-Length may be absent or smaller than the
        # received body. Buffer at most 64 KiB before FastAPI parses any JSON.
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                # Complete the middleware response without reaching an endpoint.
                # An outer BaseHTTPMiddleware otherwise raises "No response returned".
                await JSONResponse({"detail": "Incomplete request body"}, status_code=400)(scope, receive, send)
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > MAX_BODY_BYTES:
                await JSONResponse({"detail": "Request too large"}, status_code=413)(scope, receive, send)
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break

        delivered = False

        async def bounded_receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, bounded_receive, send)
