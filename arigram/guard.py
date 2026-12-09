"""Opt-in, offline text heuristics. No network, persistence or identity judgments."""
import re
import unicodedata

REQUEST = (
    r"\b(?:send|share|enter|provide|tell me|paste|forward|read out|пришли\w*|отправ\w*|введ\w*|"
    r"сообщ\w*|назови\w*|перешли\w*|продикту\w*|встав\w*)\s+"
    r"(?:(?:me|us|your|the|нам|мне|свой|ваш)\s+){0,3}"
)
CREDENTIAL = (
    r"(?:password|пароль|seed phrase|сид[- ]фраз\w*|recovery phrase|"
    r"session token|discord token|токен\s+(?:сессии|discord)|(?:login|verification|2fa|sms|otp|"
    r"one[- ]time)\s+code|otp|(?:одноразов\w+\s+)?код\s+(?:"
    r"из\s+(?:смс|sms|уведомления|telegram|телеграма)|"
    r"подтверждения|авторизации|для\s+входа|входа)|одноразов\w+\s+код|"
    r"(?:cvv2?|cvc2?)(?:[- ]код)?|card\s+security\s+code|код\s+безопасности\s+карты)\b"
)
REMOTE_ACCESS = (
    r"\\b(?:download|install|open|start|run|launch|скача\\w*|установ\\w*|открой\\w*|запусти\\w*)\\s+"
    r"(?:(?:the|app|application|приложение|программу)\\s+){0,3}"
    r"(?:anydesk|teamviewer|rustdesk|анидеск|тимвьювер|растдеск)\\b"
    r"|\\b(?:grant|give|allow|provide|предостав\\w*|разреш\\w*|открой\\w*)\\s+"
    r"(?:(?:me|us|your|the|нам|мне|свой|ваш)\\s+){0,3}"
    r"(?:remote\\s+access|удал[её]нн\\w*\\s+доступ)\\b"
)
# Only an immediately preceding explicit prohibition suppresses that one match.
# Other requests in the same message remain independently detectable.
DIRECT_PROHIBITION = re.compile(r"\b(?:do\s+not|don['’]t|never|не|никогда\s+не)\s+$")

RULES = (
    ("CREDENTIAL_REQUEST", REQUEST + CREDENTIAL),
    ("REMOTE_ACCESS_REQUEST", REMOTE_ACCESS),
    ("GIVEAWAY", r"\b(?:mr\.?\s*beast|мистер\s*бист|nitro|telegram\s+premium|розыгрыш\w*|giveaway|приз\w*|reward|prize|выиграл\w*|you\s+won)\b"),
    ("CLAIM_ACTION", r"\b(?:claim|redeem|забер\w*|получ\w*|активиру\w*|подтверд\w*)\b"),
    ("PAYMENT_REQUEST", r"\b(?:pay\s+(?:a\s+)?(?:fee|tax|deposit)|upfront\s+(?:fee|payment)|оплат\w*\s+(?:комисси\w*|налог\w*|депозит\w*)|предоплат\w*)\b"),
    ("URGENCY", r"\b(?:act\s+now|limited\s+time|last\s+chance|срочно|немедленно|последний\s+шанс|только\s+сегодня)\b"),
    ("EXECUTABLE_REQUEST", r"\b(?:download|install|run|скача\w*|установ\w*|запусти\w*)\b.{0,80}(?:\.exe\b|\.apk\b|\.msi\b|\.scr\b|\.bat\b|\.ps1\b)"),
    ("QR_LOGIN", r"(?:scan|сканиру\w*|отсканиру\w*).{0,35}\bqr\b.{0,45}(?:login|sign\s+in|вход\w*|авторизац\w*)"),
)
COMPILED = tuple((name, re.compile(pattern, re.IGNORECASE | re.DOTALL)) for name, pattern in RULES)
MAX_TEXT = 4000


def inspect_message(value: str) -> dict:
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_TEXT:
        raise ValueError("Provide 1 to 4000 characters")
    text = unicodedata.normalize("NFKC", value).casefold()
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    found = set()
    for name, pattern in COMPILED:
        for match in pattern.finditer(text):
            if name in {"CREDENTIAL_REQUEST", "REMOTE_ACCESS_REQUEST"} and DIRECT_PROHIBITION.search(text[max(0, match.start() - 48):match.start()]):
                continue
            found.add(name)
            break
    signals = []
    if "GIVEAWAY" in found and "CLAIM_ACTION" in found:
        signals.append("GIVEAWAY_CLAIM")
    for signal in ("CREDENTIAL_REQUEST", "PAYMENT_REQUEST", "URGENCY", "EXECUTABLE_REQUEST", "QR_LOGIN", "REMOTE_ACCESS_REQUEST"):
        if signal in found:
            signals.append(signal)
    strong = {"CREDENTIAL_REQUEST", "EXECUTABLE_REQUEST", "QR_LOGIN"}
    level = "HIGH" if strong.intersection(signals) or len(signals) >= 3 else (
        "CAUTION" if signals else "NO_SIGNAL"
    )
    return {"level": level, "signals": signals, "method": "RULE_HEURISTICS_V1",
            "conclusive": False}
