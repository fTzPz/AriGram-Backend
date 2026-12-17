import unittest

from arigram.qr_guard import inspect_payload


class QrGuardTests(unittest.TestCase):
    def assert_signal(self, payload, signal, level=None):
        result = inspect_payload(payload)
        self.assertIn(signal, result["signals"])
        if level is not None:
            self.assertEqual(result["level"], level)
        self.assertFalse(result["conclusive"])

    def test_android_private_payload_and_encoded_path_parity(self):
        for value in ("DPP:K:sample;;", "BEGIN:VCALENDAR\nEND:VCALENDAR"):
            result = inspect_payload(value)
            self.assertEqual(result["kind"], "PRIVATE_DATA")
            self.assertNotIn(value, str(result))
        result = inspect_payload("https://example.org/a%0d%0ab")
        self.assertIn("CONTROL_CHARACTER", result["signals"])
        self.assertEqual(result["level"], "HIGH")

    def test_private_profiles_and_encoded_controls(self):
        for scheme in ("ss","vless","vmess","wireguard","trojan"):
            result = inspect_payload(scheme+"://synthetic@example.org")
            self.assertEqual(result["kind"],"PRIVATE_DATA")
            self.assertNotIn("synthetic",repr(result))
        self.assert_signal("https://example.org/#/login?to=home","AUTHENTICATION_DESTINATION","HIGH")
        self.assert_signal("https://example.org/?q=%00","CONTROL_CHARACTER","HIGH")
        self.assert_signal("tg://login?data=%E2%80%8B","CONTROL_CHARACTER","HIGH")
        self.assertEqual(inspect_payload("https://example.org/#login-tips")["level"],"NO_SIGNAL")

    def test_https_not_a_safety_verdict(self):
        result = inspect_payload("https://example.org/help")
        self.assertEqual(result["kind"], "URL")
        self.assertEqual(result["level"], "NO_SIGNAL")
        self.assertFalse(result["conclusive"])

    def test_authentication_destinations(self):
        for value in ("https://discord.com/login", "https://example.org/oauth2/authorize",
                      "https://example.org/%6cogin", "tg://login?token=synthetic",
                      "discord://remote-auth/example"):
            with self.subTest(value=value):
                self.assert_signal(value, "AUTHENTICATION_DESTINATION", "HIGH")

    def test_one_time_secret(self):
        for value in ("otpauth://totp/Test?secret=EXAMPLE", "otpauth-migration://offline?data=EXAMPLE"):
            self.assert_signal(value, "ONE_TIME_SECRET", "HIGH")

    def test_private_data(self):
        for value in ("WIFI:S:Example;P:synthetic;;", "BEGIN:VCARD\nFN:Example\nEND:VCARD",
                      "MECARD:N:Example;"):
            self.assert_signal(value, "PRIVATE_PAYLOAD", "CAUTION")

    def test_unsafe_scheme(self):
        for value in ("javascript:void(0)", "data:text/plain,example", "file:///example",
                      "intent://example", "content://example"):
            self.assert_signal(value, "UNSAFE_SCHEME", "HIGH")

    def test_url_structure(self):
        for value, signal in (
            ("http://example.org", "NON_HTTPS"),
            ("//example.org/path", "NON_HTTPS"),
            ("https://example.org:8443/path", "NONSTANDARD_PORT"),
            ("https://127.0.0.1/", "IP_LITERAL"),
            ("https://[::1]/", "IP_LITERAL"),
            ("https://xn--e1afmkfd.xn--p1ai", "INTERNATIONALIZED_HOST"),
            ("https://пример.рф", "INTERNATIONALIZED_HOST"),
            ("https://example.org@other.example/", "EMBEDDED_CREDENTIALS"),
            ("https://example%2eorg/", "ENCODED_AUTHORITY"),
            ("https://example.org\\@other.example/", "BACKSLASH"),
        ):
            with self.subTest(value=value):
                self.assert_signal(value, signal)

    def test_malformed_and_control_payloads(self):
        for value in ("https://", "https://[invalid", "https://example.org:abc",
                      "https://bad host.example", "https://example.org:65536"):
            self.assert_signal(value, "INVALID_URL", "HIGH")
        for value in ("https://exa\u200bmple.org", "https://example.org/\x00",
                      "https://example.org/\nlogin"):
            self.assert_signal(value, "CONTROL_CHARACTER", "HIGH")

    def test_plain_text_reuses_shared_guard(self):
        self.assert_signal("Paste your Discord token", "CREDENTIAL_REQUEST", "HIGH")
        self.assert_signal("Перешли код из Telegram", "CREDENTIAL_REQUEST", "HIGH")
        self.assertEqual(inspect_payload("Hello")["level"], "NO_SIGNAL")

    def test_no_secret_echo(self):
        for payload in ("tg://login?token=SYNTHETIC_SECRET",
                        "WIFI:S:Example;P:SYNTHETIC_SECRET;;",
                        "otpauth://totp/Test?secret=SYNTHETIC_SECRET",
                        "https://user:SYNTHETIC_SECRET@example.org/",
                        "Send your password SYNTHETIC_SECRET"):
            self.assertNotIn("SYNTHETIC_SECRET", repr(inspect_payload(payload)))

    def test_bounds(self):
        for value in (None, b"example", "", "  ", "x" * 4001):
            with self.assertRaises(ValueError):
                inspect_payload(value)
        self.assertEqual(inspect_payload("x" * 4000)["level"], "NO_SIGNAL")
