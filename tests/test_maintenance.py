import base64
from contextlib import closing
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile
import unittest

from cryptography.fernet import Fernet

from arigram.maintenance import open_read_only, snapshot, verify
from arigram.store import Store, digest
from arigram.vpn_access import InvalidSubscription, ManagedVPN, NodeAck, Unavailable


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

    def test_vpn_restore_keeps_the_credential_and_requires_its_separate_key(self):
        now = 1_800_000_000
        key = Fernet.generate_key().decode()
        active_token, revoked_token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        nodes = json.dumps([{
            "id": "free-eu", "name": "Restore fixture", "country": "DE", "tier": "FREE",
            "host": "vpn.example", "port": 443, "server_name": "target.example",
            "public_key": base64.urlsafe_b64encode(bytes(range(1, 33))).decode().rstrip("="),
            "short_id": "aabbccdd", "token_digest": digest(secrets.token_urlsafe(32)),
        }])
        original = ManagedVPN(self.store, nodes, key, "https://arigram.example", None)
        node = original.nodes["free-eu"]
        for user, token in ((42, active_token), (43, revoked_token)):
            self.store.open_session(user, now, None)
            with self.store.transaction(write=True) as db:
                original.register_native(db, user, "Restore device", "android", digest(token), now)
        original.revoke_native(revoked_token, now)
        lease = original.lease(node, now)
        self.assertEqual(len(lease["clients"]), 1)
        original_ack = NodeAck(revision=lease["revision"], lease_id=lease["lease_id"],
                               expires_at=lease["expires_at"], ready=True)
        self.assertTrue(original.acknowledge(node, original_ack, now))
        credential = original.native_subscription(active_token, now)["servers"][0]["uuid"]

        snapshot(self.source, self.copy)
        snapshot_bytes = self.copy.read_bytes()
        for secret in (key, active_token, revoked_token, credential):
            self.assertFalse(secret.encode() in snapshot_bytes)
        restored_path = self.directory / "restore" / "service.sqlite3"
        snapshot(self.copy, restored_path)
        restored = Store(restored_path)
        with self.assertRaises(ValueError):
            ManagedVPN(restored, nodes, None, "https://arigram.example", None)
        wrong_key = ManagedVPN(restored, nodes, Fernet.generate_key().decode(), "https://arigram.example", None)
        with self.assertRaises(Unavailable):
            wrong_key.lease(node, lease["expires_at"])

        vpn = ManagedVPN(restored, nodes, key, "https://arigram.example", None)
        resumed_at = lease["expires_at"]
        with self.assertRaises(Unavailable):
            vpn.native_subscription(active_token, resumed_at)
        fresh = vpn.lease(node, resumed_at)
        self.assertEqual(fresh["clients"], lease["clients"])
        ack = NodeAck(revision=fresh["revision"], lease_id=fresh["lease_id"],
                      expires_at=fresh["expires_at"], ready=True)
        self.assertTrue(vpn.acknowledge(node, ack, resumed_at))
        self.assertEqual(vpn.native_subscription(active_token, resumed_at)["servers"][0]["uuid"], credential)
        with self.assertRaises(InvalidSubscription):
            vpn.native_subscription(revoked_token, resumed_at)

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
