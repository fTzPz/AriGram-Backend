# Deployed pilot schema fixture

`pilot_ec1fec2_schema.sql` is an exact, unmodified copy of `arigram/schema.sql`
from the existing Render pilot's deployed source:

- Repository: <https://github.com/fTzPz/AriGram-Backend>
- Commit: `ec1fec2fd8aec4d53ad62aec54c6ef435121352c`
- Source: <https://github.com/fTzPz/AriGram-Backend/blob/ec1fec2fd8aec4d53ad62aec54c6ef435121352c/arigram/schema.sql>
- Git blob SHA-1: `978e9d743aaf95ec446aefe7ebdf3f1c9678b24d`
- UTF-8 bytes: `4931`
- Retrieved and matched to the Render deployed commit on 2026-12-08.

Keep this fixture frozen. It predates schema identity/version markers, native
VPN registration, Cloud, and the new billing ledgers. Rebuilding the fixture
from today's schema would stop testing the real upgrade boundary.

All data inserted by `test_pilot_upgrade.py` is synthetic. No live database,
Telegram user information, payment receipts, or server secrets are included.
