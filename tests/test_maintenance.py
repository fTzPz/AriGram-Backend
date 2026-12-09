from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from arigram.maintenance import open_read_only, snapshot, verify
from arigram.store import Store


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.source = self.directory / "service.sqlite3"
        self.copy = self.directory / "snapshots" / "service.sqlite3"
        self.store = Store(self.source)

    def test_snapshot_preserves_data_and_restores_to_a_new_file(self):
        with self.store.transaction(write=True) as db:
            db.execute("INSERT INTO users VALUES (?, ?)", (42, 1000))
        snapshot(self.source, self.copy)
        self.assertEqual(self.copy.stat().st_mode & 0o777, 0o600)
        with self.store.transaction(write=True) as db:
            db.execute("INSERT INTO users VALUES (?, ?)", (43, 1001))
        restored = self.directory / "restore" / "service.sqlite3"
        snapshot(self.copy, restored)
        with closing(open_read_only(restored)) as db:
            verify(db)
            self.assertEqual(db.execute("SELECT telegram_id FROM users").fetchall(), [(42,)])

    def test_copy_does_not_replace_an_existing_snapshot(self):
        snapshot(self.source, self.copy)
        original = self.copy.read_bytes()
        with self.assertRaises(FileExistsError):
            snapshot(self.source, self.copy)
        self.assertEqual(self.copy.read_bytes(), original)

    def test_unrelated_or_missing_sources_do_not_publish_a_snapshot(self):
        invalid = self.directory / "other.sqlite3"
        with closing(sqlite3.connect(invalid)) as db:
            db.execute("CREATE TABLE unrelated (id INTEGER)")
        with self.assertRaisesRegex(ValueError, "AriGram database"):
            snapshot(invalid, self.copy)
        with self.assertRaises(FileNotFoundError):
            snapshot(self.directory / "missing.sqlite3", self.copy)
        self.assertFalse(self.copy.exists())
        self.assertEqual(list(self.copy.parent.iterdir()), [])
