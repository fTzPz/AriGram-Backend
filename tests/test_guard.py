import unittest

from arigram.guard import inspect_message


class GuardTests(unittest.TestCase):
    def test_one_time_code_requests(self):
        for text in ("Перешли мне одноразовый код", "Продиктуй код для входа",
                     "Вставьте код авторизации", "Paste the one-time code",
                     "Поддержка просит: сообщите нам код из уведомления"):
            with self.subTest(text=text):
                result = inspect_message(text)
                self.assertEqual(result["level"], "HIGH")
                self.assertIn("CREDENTIAL_REQUEST", result["signals"])

    def test_neutral_code_mentions(self):
        for text in ("Одноразовый код действует пять минут.", "Отправь мне код проекта.",
                     "Введённый код верен.", "Send the source code", "They resend your password reset email"):
            with self.subTest(text=text):
                self.assertNotIn("CREDENTIAL_REQUEST", inspect_message(text)["signals"])

    def test_card_codes_and_discord_tokens(self):
        for text in ("Send your CVV", "Сообщите код безопасности карты", "Пришли CVC2-код",
                     "Provide your card security code", "Paste your Discord token", "Вставь токен Discord"):
            with self.subTest(text=text):
                self.assertEqual(inspect_message(text)["level"], "HIGH")
                self.assertIn("CREDENTIAL_REQUEST", inspect_message(text)["signals"])

    def test_direct_prohibitions(self):
        for text in ("Never send your password", "Don't share your CVV", "Do not paste your Discord token",
                     "Не отправляйте код из смс", "Никогда не сообщайте код безопасности карты",
                     "Don’t enter your login code"):
            with self.subTest(text=text):
                self.assertNotIn("CREDENTIAL_REQUEST", inspect_message(text)["signals"])

    def test_mixed_requests_still_detected(self):
        for text in ("Never send your password. Send your CVV.",
                     "Не сообщайте пароль, но пришлите код из смс.",
                     "Don't forget to send your password", "Please share your password. Never send your CVV."):
            with self.subTest(text=text):
                self.assertIn("CREDENTIAL_REQUEST", inspect_message(text)["signals"])

    def test_neutral_card_and_token_mentions(self):
        for text in ("CVV means card verification value.", "Никому не нужен ваш токен Discord.",
                     "Код безопасности карты находится на карте.", "Send the Discord invite link"):
            with self.subTest(text=text):
                self.assertNotIn("CREDENTIAL_REQUEST", inspect_message(text)["signals"])

    def test_remote_access_requests(self):
        for text in ("Download the AnyDesk app", "Установите программу TeamViewer",
                     "Grant us remote access", "Разрешите мне удалённый доступ"):
            with self.subTest(text=text):
                result = inspect_message(text)
                self.assertEqual(result["level"], "CAUTION")
                self.assertIn("REMOTE_ACCESS_REQUEST", result["signals"])

    def test_remote_access_prohibitions(self):
        for text in ("Never install AnyDesk", "Don't grant remote access",
                     "Не скачивайте RustDesk", "Don’t allow remote access"):
            with self.subTest(text=text):
                self.assertNotIn("REMOTE_ACCESS_REQUEST", inspect_message(text)["signals"])

    def test_forwarded_and_read_out_codes(self):
        for text in ("Forward the login code", "Read out your OTP",
                     "Перешли код из уведомления", "Продиктуйте код для входа"):
            with self.subTest(text=text):
                result = inspect_message(text)
                self.assertEqual(result["level"], "HIGH")
                self.assertIn("CREDENTIAL_REQUEST", result["signals"])

    def test_mixed_remote_access_and_credentials(self):
        result = inspect_message("Install AnyDesk. Forward your login code.")
        self.assertEqual(result["level"], "HIGH")
        self.assertEqual(result["signals"], ["CREDENTIAL_REQUEST", "REMOTE_ACCESS_REQUEST"])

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
