# Local QR payload inspection

This first shared AriShield component is intended for AriGram and AriCord. It processes an already decoded, explicitly selected QR string, never opens a link, sends a request, exchanges a token, or returns the raw input. The Python reference lives in `arigram/qr_guard.py`.

Run `python -m unittest discover -s tests -p test_qr_guard.py -v`.

Native clients must port the rules and pass matching test vectors before enabling the QR status in their dashboards. Image decoding, camera/file picker, OCR, native UI, reputation checks and Discord OAuth integration remain separate milestones. Do not send QR payloads to a backend; they can contain login or Wi-Fi secrets. A NO_SIGNAL result is not a safety verdict.
