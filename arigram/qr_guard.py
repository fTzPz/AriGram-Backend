"""Local-only inspection of already decoded QR payloads.

No network, persistence, opening links, authentication, or raw data in results.
This is structural triage, not a QR image decoder or a reputation service.
"""
import ipaddress
import re
import unicodedata
from urllib.parse import unquote, urlsplit

from arigram.guard import inspect_message

MAX_PAYLOAD = 4000
SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
AUTH_PATH = re.compile(
    r"(?:^|/)(?:login|log-in|signin|sign-in|authorize|oauth2?|auth|authenticate|remote-auth)(?:/|$)",
    re.IGNORECASE,
)
HIGH = {
    "UNSAFE_SCHEME", "EMBEDDED_CREDENTIALS", "AUTHENTICATION_DESTINATION",
    "ONE_TIME_SECRET", "CONTROL_CHARACTER", "INVALID_URL",
}
CAUTION = {
    "NON_HTTPS", "IP_LITERAL", "INTERNATIONALIZED_HOST", "NONSTANDARD_PORT",
    "CUSTOM_SCHEME", "PRIVATE_PAYLOAD", "ENCODED_AUTHORITY", "BACKSLASH",
}
PRIVATE_PREFIXES = ("wifi:", "dpp:", "begin:vcard", "mecard:", "begin:vevent", "begin:vcalendar")
UNSAFE_SCHEMES = {"javascript", "data", "file", "content", "intent", "vbscript"}


def _result(kind, signals):
    unique = list(dict.fromkeys(signals))
    level = "HIGH" if HIGH.intersection(unique) else (
        "CAUTION" if unique else "NO_SIGNAL"
    )
    return {"kind": kind, "level": level, "signals": unique,
            "method": "QR_PAYLOAD_HEURISTICS_V1", "conclusive": False}


def inspect_payload(value: str) -> dict:
    """Inspect one user-selected, already decoded payload without side effects."""
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_PAYLOAD:
        raise ValueError("Provide 1 to 4000 characters")
    # Inspect before trimming so parser normalization cannot conceal controls.
    if any(unicodedata.category(ch) in {"Cc", "Cf", "Cs"} for ch in value):
        # Multiline plain text, Wi-Fi and contact data can legitimately contain
        # line breaks. Never pass a control-bearing string to a URL parser.
        if any(ch not in "\r\n\t" and unicodedata.category(ch) in {"Cc", "Cf", "Cs"} for ch in value):
            return _result("UNKNOWN", ["CONTROL_CHARACTER"])
        if SCHEME.match(value.strip()) and not value.strip().casefold().startswith(PRIVATE_PREFIXES):
            return _result("UNKNOWN", ["CONTROL_CHARACTER"])
    text = value.strip()
    lower = text.casefold()
    if lower.startswith(PRIVATE_PREFIXES):
        return _result("PRIVATE_DATA", ["PRIVATE_PAYLOAD"])
    if lower.startswith(("otpauth:", "otpauth-migration:")):
        return _result("AUTHENTICATION", ["ONE_TIME_SECRET"])
    if not SCHEME.match(text) and not text.startswith("//"):
        message = inspect_message(text)
        return {"kind": "TEXT", "level": message["level"],
                "signals": message["signals"], "method": "QR_PAYLOAD_HEURISTICS_V1",
                "conclusive": False}

    signals = []
    if "\\" in text:
        signals.append("BACKSLASH")
    try:
        # A scheme-relative URL is not safe to open or resolve automatically.
        parts = urlsplit(text)
        scheme = parts.scheme.lower()
        host = parts.hostname
        port = parts.port
    except (ValueError, UnicodeError):
        return _result("URL", signals + ["INVALID_URL"])
    if scheme in {"vless", "vmess", "ss", "wireguard", "trojan"}:
        return _result("PRIVATE_DATA", ["PRIVATE_PAYLOAD"])
    if any(unicodedata.category(ch) in {"Cc", "Cf", "Cs"} for ch in unquote(text)):
        signals.append("CONTROL_CHARACTER")
    if scheme in UNSAFE_SCHEMES:
        return _result("URL", signals + ["UNSAFE_SCHEME"])
    if scheme not in {"https", "http", ""}:
        signals.append("CUSTOM_SCHEME")
        destination = "/".join((host or "", unquote(parts.path)))
        if AUTH_PATH.search(destination):
            signals.append("AUTHENTICATION_DESTINATION")
        return _result("CUSTOM_URI", signals)
    if not host or not parts.netloc:
        return _result("URL", signals + ["INVALID_URL"])
    if scheme != "https":
        signals.append("NON_HTTPS")
    if parts.username is not None or parts.password is not None:
        signals.append("EMBEDDED_CREDENTIALS")
    if "%" in parts.netloc:
        signals.append("ENCODED_AUTHORITY")
    if port is not None and port != (443 if scheme == "https" else 80):
        signals.append("NONSTANDARD_PORT")
    try:
        ipaddress.ip_address(host.rstrip("."))
    except ValueError:
        if not host.isascii() or any(label.startswith("xn--") for label in host.lower().split(".")):
            signals.append("INTERNATIONALIZED_HOST")
        if any(ch.isspace() for ch in host) or "\\" in host:
            signals.append("INVALID_URL")
    else:
        signals.append("IP_LITERAL")
    decoded_path = unquote(parts.path)
    if any(unicodedata.category(ch) in {"Cc", "Cf", "Cs"} for ch in decoded_path):
        signals.append("CONTROL_CHARACTER")
    if AUTH_PATH.search(decoded_path) or AUTH_PATH.search(unquote(parts.fragment).partition('?')[0]):
        signals.append("AUTHENTICATION_DESTINATION")
    return _result("URL", signals)
