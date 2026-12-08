"""Rehearse the upgrade from the exact schema running on arigram-pilot.

The legacy SQL is frozen by its Git blob identity, not derived from the current
schema. Seeded rows are synthetic and exercise every legacy application table.
"""

from contextlib import closing
import hashlib
from pathlib import Path
import sqlite3
import tempfile
import unittest

from arigram.maintenance import open_read_only, restore_candidate, snapshot, verify
from arigram.schema import APPLICATION_ID, SCHEMA_VERSION, verify_schema
from arigram.store import Store


FIXTURE = Path(__file__).with_name("fixtures") / "pilot_ec1fec2_schema.sql"
LEGACY_BLOB = "978e9d743aaf95ec446aefe7ebdf3f1c9678b24d"
LEGACY_TRANSIENT = {"sessions", "login_challenges", "vpn_health"}


def application_rows(db):
    tables = [row[0] for row in db.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' "
        "AND name NOT LIKE 'sqlite_%' ORDER BY name"
    )]
    result = {}
    for table in tables:
        quoted = '"' + table.replace('"', '""') + '"'
        # A stable ordering also handles tables without an explicit primary key.
        result[table] = sorted(tuple(row) for row in db.execute(f"SELECT * FROM {quoted}"))
    return result


def seed_legacy(db):
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript(FIXTURE.read_text(encoding="utf-8"))
    db.executescript("""
        INSERT INTO users VALUES (42, 1000), (43, 1001);
        INSERT INTO login_challenges VALUES ('fixture-nonce-digest', 2000);
        INSERT INTO sessions VALUES ('fixture-session-digest', 42, 3000, 1500);
        INSERT INTO control_mfa VALUES (42, 1000, 2, 30);
        INSERT INTO control_audit VALUES (1, 42, 'fixture-audit', 1002);
        INSERT INTO orders VALUES
            ('fixture-paid', 42, 25, 30, 2000, 'checkout-paid', 1002),
            ('fixture-refunded', 42, 50, 60, 2000, 'checkout-refunded', 1003),
            ('fixture-pending', 43, 25, 30, 2000, NULL, NULL);
        INSERT INTO payments VALUES
            ('fixture-charge-paid', 'fixture-paid', 1004, NULL),
            ('fixture-charge-refunded', 'fixture-refunded', 1005, 1100);
        INSERT INTO rub_orders VALUES
            ('fixture-rub-paid', 'fixture-shop', 42, 19900, 30, 1000,
             'https://arigram.example/fixture', 'fixture-provider-paid',
             'succeeded', 1006, 5000),
            ('fixture-rub-canceled', 'fixture-shop', 43, 19900, 30, 1001,
             'https://arigram.example/fixture', 'fixture-provider-canceled',
             'canceled', NULL, 0);
        INSERT INTO rub_refunds VALUES ('fixture-partial-refund', 'fixture-rub-paid', 5000);
        INSERT INTO promotions VALUES ('fixture-promotion-digest', 7, 5, 4000);
        INSERT INTO redemptions VALUES ('fixture-promotion-digest', 42, 1007);
        INSERT INTO support_tickets VALUES
            (7, 42, 'PAYMENT', 'Проверка тестового платежа', 'ANSWERED',
             'Тестовый ответ сохранён', 1008, 1009),
            (8, 43, 'VPN', 'Fixture VPN question', 'OPEN', NULL, 1010, 1010);
        INSERT INTO vpn_health VALUES ('fixture-eu', 'fixture-generation', 1011, 1, 10);
        INSERT INTO personal_notes VALUES
            (42, 'fixture-note', 'Заметка', 'Сохраняем UTF-8 и перенос\nстроки', 3, 1012, 0),
            (43, 'fixture-deleted-note', 'Deleted', '', 4, 1013, 1);
        INSERT INTO ai_usage VALUES (20000, 42, 3);
    """)
    db.commit()


class DeployedPilotUpgradeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.source = self.directory / "legacy.sqlite3"
        with closing(sqlite3.connect(self.source)) as db:
            seed_legacy(db)
            self.before = application_rows(db)
            self.assertEqual(db.execute("PRAGMA application_id").fetchone()[0], 0)
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 0)

    def test_fixture_is_the_exact_deployed_git_blob(self):
        contents = FIXTURE.read_bytes()
        self.assertEqual(len(contents), 4931)
        identity = hashlib.sha1(b"blob " + str(len(contents)).encode() + b"\0" + contents).hexdigest()
        self.assertEqual(identity, LEGACY_BLOB)
        self.assertEqual(len(self.before), 15)
        self.assertTrue(all(self.before.values()))

    def test_actual_deployed_schema_upgrades_without_changing_any_legacy_rows(self):
        for _ in range(2):
            store = Store(self.source)
            with store.transaction() as db:
                verify_schema(db)
                verify(db)
                after = application_rows(db)
                self.assertEqual({name: after[name] for name in self.before}, self.before)
                self.assertEqual(db.execute("PRAGMA application_id").fetchone()[0], APPLICATION_ID)
                self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
                self.assertTrue(set(after) > set(self.before))
                # Upgrading a legacy purchase must not invent native grants or
                # consent records in any newly introduced application table.
                self.assertTrue(all(not rows for name, rows in after.items() if name not in self.before))

    def test_online_snapshot_includes_committed_rows_still_in_legacy_wal(self):
        destination = self.directory / "snapshots" / "legacy.sqlite3"
        with closing(sqlite3.connect(self.source)) as writer:
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("INSERT INTO personal_notes VALUES (42, 'fixture-wal-note', 'WAL', 'Latest', 1, 1014, 0)")
            writer.commit()
            self.assertGreater(Path(str(self.source) + "-wal").stat().st_size, 0)
            snapshot(self.source, destination)
            with closing(open_read_only(destination)) as copied:
                self.assertEqual(application_rows(copied), application_rows(writer))
                verify(copied)
        Store(destination)
        with closing(open_read_only(destination)) as upgraded:
            verify_schema(upgraded)
            self.assertEqual(upgraded.execute(
                "SELECT body FROM personal_notes WHERE id = 'fixture-wal-note'"
            ).fetchone(), ("Latest",))
        self.assertEqual(destination.stat().st_mode & 0o777, 0o600)

    def test_restore_rehearsal_preserves_ledger_and_notes_but_drops_old_auth_and_ack(self):
        backup = self.directory / "snapshots" / "before-upgrade.sqlite3"
        candidate = self.directory / "candidates" / "restored.sqlite3"
        snapshot(self.source, backup)
        immutable_backup = backup.read_bytes()
        restore_candidate(backup, candidate)
        self.assertEqual(backup.read_bytes(), immutable_backup)
        with closing(open_read_only(self.source)) as source:
            self.assertEqual(application_rows(source), self.before)
            self.assertEqual(source.execute("PRAGMA user_version").fetchone()[0], 0)
        with closing(open_read_only(candidate)) as restored:
            verify_schema(restored)
            verify(restored)
            actual = application_rows(restored)
            for name, expected in self.before.items():
                self.assertEqual(actual[name], [] if name in LEGACY_TRANSIENT else expected, name)
            self.assertEqual(restored.execute(
                "SELECT seq FROM sqlite_sequence WHERE name='support_tickets'"
            ).fetchone(), (8,))
            self.assertTrue(all(not rows for name, rows in actual.items() if name not in self.before))
        self.assertEqual(candidate.stat().st_mode & 0o777, 0o600)
        with Store(candidate).transaction(write=True) as db:
            cursor = db.execute(
                "INSERT INTO support_tickets (telegram_id, category, description, created_at, updated_at) "
                "VALUES (42, 'OTHER', 'Post-restore fixture', 1020, 1020)"
            )
            self.assertEqual(cursor.lastrowid, 9)

    def test_incompatible_legacy_columns_roll_back_all_added_tables_and_markers(self):
        malformed = self.directory / "incompatible.sqlite3"
        old_sql = FIXTURE.read_text(encoding="utf-8").replace(
            "created_at INTEGER NOT NULL", "created_at TEXT NOT NULL", 1
        )
        with closing(sqlite3.connect(malformed)) as db:
            db.executescript(old_sql)
            db.execute("INSERT INTO users VALUES (42, 'fixture')")
            db.commit()
            original_schema = db.execute("SELECT type, name, sql FROM sqlite_master ORDER BY type, name").fetchall()
            original_rows = application_rows(db)
        with self.assertRaisesRegex(ValueError, "schema is incomplete or incompatible"):
            Store(malformed)
        with closing(open_read_only(malformed)) as db:
            self.assertEqual(db.execute("SELECT type, name, sql FROM sqlite_master ORDER BY type, name").fetchall(), original_schema)
            self.assertEqual(application_rows(db), original_rows)
            self.assertEqual(db.execute("PRAGMA application_id").fetchone()[0], 0)
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
