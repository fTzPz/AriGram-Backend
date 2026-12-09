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

    def test_giveaway_combination(self):
        result = inspect_message("MrBeast giveaway! Claim your prize. Pay a fee. Act now.")
        self.assertEqual(result["level"], "HIGH")
        self.assertEqual(set(result["signals"]), {"GIVEAWAY_CLAIM", "PAYMENT_REQUEST", "URGENCY"})
        self.assertFalse(result["conclusive"])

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
