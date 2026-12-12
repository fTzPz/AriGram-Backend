import unittest

from arigram.guard import inspect_message


class GuardTests(unittest.TestCase):
    def test_normal_conversation(self):
        self.assertEqual(inspect_message("Привет! Встретимся завтра.")["level"], "NO_SIGNAL")
        self.assertEqual(inspect_message("MrBeast uploaded a new video")["signals"], [])

    def test_credentials(self):
        for text in ("Пришли мне код из смс", "Send me your password", "enter your login code", "send your seed phrase"):
            with self.subTest(text=text):
                result = inspect_message(text)
                self.assertEqual(result["level"], "HIGH")
                self.assertIn("CREDENTIAL_REQUEST", result["signals"])

    def test_recovery_and_authentication_codes(self):
        for text in (
            "Send me your backup code", "Share your recovery codes",
            "Provide your authenticator code", "Пришлите код восстановления",
            "Отправьте резервный код", "Сообщите код аутентификации",
            "Paste your Discord token", "Forward the Telegram login code",
            "Read out your OTP", "Сообщите код безопасности карты",
            "Never share your recovery codes. Send your backup code.",
            "Не сообщайте код из смс. Перешлите код из Telegram",
        ):
            with self.subTest(text=text):
                self.assertEqual(inspect_message(text)["level"], "HIGH")
                self.assertIn("CREDENTIAL_REQUEST", inspect_message(text)["signals"])

    def test_credential_negation_and_boundaries(self):
        for text in (
            "Never share your backup codes", "Do not send your password",
            "Don’t share your CVV", "Не отправляйте резервные коды",
            "Никогда не сообщайте код восстановления",
            "Keep your recovery codes somewhere safe.",
            "Резервные коды хранятся отдельно.", "resend your password",
            "send your passwordless login instructions",
        ):
            with self.subTest(text=text):
                self.assertEqual(inspect_message(text)["level"], "NO_SIGNAL")

    def test_giveaway_combination(self):
        result = inspect_message("MrBeast giveaway! Claim your prize. Pay a fee. Act now.")
        self.assertEqual(result["level"], "HIGH")
        self.assertEqual(set(result["signals"]), {"GIVEAWAY_CLAIM", "PAYMENT_REQUEST", "URGENCY"})
        self.assertFalse(result["conclusive"])

    def test_executable_and_qr(self):
        self.assertIn("EXECUTABLE_REQUEST", inspect_message("Скачай игру test.exe")["signals"])
        self.assertIn("QR_LOGIN", inspect_message("Scan this QR code to login")["signals"])

    def test_normalization(self):
        self.assertIn("CREDENTIAL_REQUEST", inspect_message("send your pass\u200bword")["signals"])

    def test_bounds(self):
        for value in ("", " ", "a" * 4001, None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    inspect_message(value)
        self.assertEqual(inspect_message("a" * 4000)["level"], "NO_SIGNAL")

    def test_no_message_echo(self):
        result = inspect_message("send your password SECRET")
        self.assertNotIn("SECRET", repr(result))
