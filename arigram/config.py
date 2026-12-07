import re
from urllib.parse import urlsplit


def https_origin(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", parsed.hostname or ""):
        raise ValueError("Expected an HTTPS public origin")
    port = parsed.port
    expected_host = parsed.hostname if port is None else f"{parsed.hostname}:{port}"
    if port == 0 or parsed.netloc.lower() != expected_host or value.rstrip("/") != f"https://{parsed.netloc}":
        raise ValueError("Expected an HTTPS public origin without credentials or a path")
    return f"https://{expected_host}"
