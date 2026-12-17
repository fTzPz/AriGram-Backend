"""Opt-in, offline text heuristics. No network, persistence or identity judgments."""
import re
import unicodedata

REMOTE_ACCESS = (
    r"\b(?:download|install|open|start|run|launch|скача\w*|скачива\w*|установ\w*|открой\w*|запусти\w*)\s+"
    r"(?:(?:the|app|application|приложение|программу)\s+){0,3}"
    r"(?:anydesk|teamviewer|rustdesk|анидеск|тимвьювер|растдеск)\b"
    r"|\b(?:grant|give|allow|provide|предостав\w*|разреш\w*|открой\w*)\s+"
    r"(?:(?:me|us|your|the|нам|мне|свой|ваш)\s+){0,3}"
    r"(?:remote\s+access|удал[её]нн\w*\s+доступ)\b"
)
# Only an immediately preceding explicit prohibition suppresses that one match.
# Other requests in the same message remain independently detectable.
DIRECT_PROHIBITION = re.compile(r"\b(?:do\s+not|don['’]t|never|не|никогда\s+не)\s+$")

RULES = (
    ("REMOTE_ACCESS_REQUEST", REMOTE_ACCESS),
    ("CREDENTIAL_REQUEST", r"\b(?:(?P<negated>never|do\s+not|don['’]t|никогда\s+не|не)\s+)?(?:send|share|enter|provide|tell\s+me|paste|forward|read\s+out|пришли\w*|отправ\w*|введ\w*|сообщ\w*|назови\w*|перешли\w*|продикту\w*|встав\w*)\s+(?:(?:me|us|your|the|нам|мне|свой|ваш)\s+){0,3}(?:password|пароль|seed phrase|сид[- ]фраз\w*|recovery phrase|(?:backup|recovery|authenticator|authentication)\s+codes?|резервн\w*\s+код\w*|код\w*\s+(?:восстановления|аутентификации)|код\s+(?:из\s+(?:смс|sms|telegram|телеграм\w*|уведомления)|подтверждения|входа|авторизации|для\s+входа)|одноразов\w*\s+код|(?:(?:telegram|account)\s+)?(?:login|verification|2fa|sms|one[- ]time)\s+code|otp|session token|discord\s+token|токен\s+(?:сессии|discord)|cvv2?|cvc2?|card(?:['’]s)?\s+security\s+code|код\s+безопасности\s+карты)\b"),
    ("GIVEAWAY", r"\b(?:mr\.?\s*beast|мистер\s*бист|nitro|telegram\s+premium|розыгрыш\w*|giveaway|приз\w*|reward|prize|выиграл\w*|you\s+won)\b"),
    ("CLAIM_ACTION", r"\b(?:claim|redeem|забер\w*|получ\w*|активиру\w*|подтверд\w*)\b"),
    ("PAYMENT_REQUEST", r"\b(?:pay\s+(?:a\s+)?(?:fee|tax|deposit)|upfront\s+(?:fee|payment)|оплат\w*\s+(?:комисси\w*|налог\w*|депозит\w*)|предоплат\w*)\b"),
    ("URGENCY", r"\b(?:act\s+now|limited\s+time|last\s+chance|срочно|немедленно|последний\s+шанс|только\s+сегодня)\b"),
    ("EXECUTABLE_REQUEST", r"\b(?:download|install|run|скача\w*|скачива\w*|установ\w*|устанавлива\w*|запуска\w*|запусти\w*)\b.{0,80}(?:\.exe\b|\.apk\b|\.msi\b|\.scr\b|\.bat\b|\.ps1\b)"),
    ("QR_LOGIN", r"\b(?:scan|сканиру\w*|отсканиру\w*).{0,35}\bqr\b.{0,45}(?:login|sign\s+in|вход\w*|авторизац\w*)"),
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
        if name == "CREDENTIAL_REQUEST":
            if any(match.group("negated") is None for match in pattern.finditer(text)):
                found.add(name)
        elif name in ("QR_LOGIN", "EXECUTABLE_REQUEST"):
            start = 0
            while match := pattern.search(text, start):
                if not DIRECT_PROHIBITION.search(text[max(0,match.start()-48):match.start()]):
                    found.add(name)
                    break
                start = match.start()+1
        elif name == "REMOTE_ACCESS_REQUEST":
            if any(not DIRECT_PROHIBITION.search(text[max(0, m.start() - 48):m.start()])
                   for m in pattern.finditer(text)):
                found.add(name)
        elif pattern.search(text):
            found.add(name)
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
