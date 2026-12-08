from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from arigram.deployment import configuration, inspect_database, live_readiness, verify_credentials
from arigram.main import create_app
from arigram.maintenance import open_read_only, restore_candidate, snapshot, verify
from arigram.schema import APPLICATION_ID, SCHEMA_PATH, SCHEMA_VERSION, verify_schema
from arigram.store import Store


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.path = self.directory / "arigram.sqlite3"
        self.pilot = {
            "ARIGRAM_DEPLOYMENT_MODE": "pilot", "ARIGRAM_DB": str(self.path),
            "ARIGRAM_PUBLIC_ORIGIN": "https://arigram.example", "ARIGRAM_TELEGRAM_CLIENT_ID": "123456",
            "ARIGRAM_FOUNDER_TELEGRAM_ID": "12345", "ARIGRAM_CONTROL_TOTP_SECRET": "A" * 32,
        }

    def test_pilot_rejects_missing_partial_configuration_without_creating_database(self):
        with patch.dict(os.environ, {"ARIGRAM_DEPLOYMENT_MODE": "pilot", "ARIGRAM_DB": str(self.path)}, clear=True):
            with self.assertRaisesRegex(ValueError, "required_login_unconfigured"):
                create_app()
        self.assertFalse(self.path.exists())
        self.assertTrue(configuration(self.pilot)["configuration_valid"])
        for change, code in (
            ({"ARIGRAM_DB": "relative.sqlite3"}, "database_absolute_path_required"),
            ({"ARIGRAM_PUBLIC_ORIGIN": "http://arigram.example"}, "public_origin_invalid"),
            ({"ARIGRAM_REQUIRED_CAPABILITIES": "payments_live"}, "required_capability_unknown"),
            ({"ARIGRAM_TELEGRAM_OIDC_CLIENT_SECRET": "A" * 32}, "separate_secrets_required"),
            ({"ARIGRAM_TEST_WEBHOOK_SECRET": "S" * 40}, "stars_test_configuration_incomplete"),
            ({"ARIGRAM_YOOKASSA_TEST_SECRET": "unknown-shop-secret"}, "rub_test_configuration_incomplete"),
            ({"ARIGRAM_DEPLOYMENT_MODE": "production"}, "deployment_mode_invalid"),
            ({"FORWARDED_ALLOW_IPS": "*"}, "trusted_proxy_ips_invalid"),
        ):
            with self.subTest(code=code):
                self.assertIn(code, configuration(self.pilot | change)["errors"])
        report = configuration(self.pilot | {"ARIGRAM_REQUIRED_CAPABILITIES": "", "ARIGRAM_CONTROL_TOTP_SECRET": ""})
        self.assertIn("required_control_unconfigured", report["errors"])

    def test_trusted_proxy_cannot_cover_all_addresses_of_an_ip_family(self):
        for proxies in ("*", "0.0.0.0/0", "::/0", "127.0.0.1,::/0",
                        "0.0.0.0/1,128.0.0.0/1", "::/1,8000::/1"):
            with self.subTest(proxies=proxies):
                report = configuration(self.pilot | {"FORWARDED_ALLOW_IPS": proxies})
                self.assertIn("trusted_proxy_ips_invalid", report["errors"])
                with patch.dict(os.environ, self.pilot | {"FORWARDED_ALLOW_IPS": proxies}, clear=True):
                    with self.assertRaisesRegex(ValueError, "trusted_proxy_ips_invalid"):
                        create_app()
                self.assertFalse(self.path.exists())
        report = configuration(self.pilot | {"FORWARDED_ALLOW_IPS": "127.0.0.1,::1,10.42.0.0/24"})
        self.assertTrue(report["configuration_valid"])

    def test_preflight_is_local_redacted_and_does_not_create_database(self):
        env = self.pilot | {
            "PATH": os.environ.get("PATH", ""),
            "ARIGRAM_TEST_BOT_TOKEN": "1:" + secrets.token_urlsafe(32),
            "ARIGRAM_TEST_WEBHOOK_SECRET": secrets.token_urlsafe(32),
            "ARIGRAM_TEST_30_DAY_PRICE_XTR": "25",
        }
        output = subprocess.run([sys.executable, "-m", "arigram.deployment", "--configuration-only"],
                                env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(output.returncode, 0, output.stderr)
        report = json.loads(output.stdout)
        self.assertEqual(report["scope"], "configuration_only")
        self.assertFalse(report["external_services_verified"])
        self.assertEqual(report["payments_mode"], "test_only")
        self.assertTrue(report["configured_capabilities"]["stars_test"])
        self.assertFalse(self.path.exists())
        for key in ("ARIGRAM_CONTROL_TOTP_SECRET", "ARIGRAM_TEST_BOT_TOKEN", "ARIGRAM_TEST_WEBHOOK_SECRET"):
            self.assertNotIn(env[key], output.stdout + output.stderr)
        output = subprocess.run([sys.executable, "-m", "arigram.deployment"], env=env,
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(output.returncode, 1, output.stderr)
        self.assertFalse(json.loads(output.stdout)["database"]["database_ready"])
        self.assertFalse(self.path.exists())

    def test_schema_upgrade_preserves_data_and_is_idempotent(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(SCHEMA_PATH.read_text())
            db.execute("INSERT INTO users VALUES (42, 1000)")
            db.execute("DROP TABLE vpn_pairing_outcomes")
            db.commit()
        store = Store(self.path)
        with store.transaction() as db:
            verify_schema(db)
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            self.assertEqual(db.execute("PRAGMA application_id").fetchone()[0], APPLICATION_ID)
            self.assertEqual([tuple(row) for row in db.execute("SELECT * FROM users")], [(42, 1000)])
        Store(self.path)
        with store.transaction() as db:
            verify_schema(db)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM users").fetchone()[0], 1)

    def test_failed_upgrade_rolls_back_ddl_and_schema_markers(self):
        malformed = SCHEMA_PATH.read_text().replace("created_at INTEGER NOT NULL", "created_at TEXT NOT NULL", 1)
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(malformed)
            db.execute("DROP TABLE vpn_pairing_outcomes")
            db.commit()
        with self.assertRaisesRegex(ValueError, "schema is incomplete"):
            Store(self.path)
        with closing(open_read_only(self.path)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 0)
            self.assertEqual(db.execute("PRAGMA application_id").fetchone()[0], 0)
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='vpn_pairing_outcomes'").fetchone())

    def test_unrelated_future_and_symlink_databases_are_refused(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("CREATE TABLE unrelated (id INTEGER)")
        with self.assertRaisesRegex(ValueError, "unrelated"):
            Store(self.path)
        self.path.unlink()
        store = Store(self.path)
        with store.transaction(write=True) as db:
            db.execute(f"PRAGMA user_version={SCHEMA_VERSION + 1}")
        with self.assertRaisesRegex(ValueError, "newer"):
            Store(self.path)
        linked = self.directory / "linked.sqlite3"
        linked.symlink_to(self.path)
        with self.assertRaisesRegex(ValueError, "symbolic link"):
            Store(linked)

    def test_schema_without_unique_token_constraints_is_rejected(self):
        malformed = SCHEMA_PATH.read_text().replace("token_digest TEXT NOT NULL UNIQUE", "token_digest TEXT NOT NULL")
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(malformed)
        with self.assertRaisesRegex(ValueError, "schema is incomplete"):
            Store(self.path)

    def test_database_permissions_missing_file_and_health_are_fail_closed(self):
        with patch.dict(os.environ, self.pilot, clear=True):
            app = create_app()
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        with TestClient(app) as client:
            self.assertEqual(client.get("/health").json(), {"ok": True})
            self.assertEqual(client.get("/ready").json(), {"ready": True})
            self.path.chmod(0o644)
            self.assertEqual(client.get("/ready").status_code, 503)
            with patch.dict(os.environ, self.pilot, clear=True):
                with self.assertRaisesRegex(ValueError, "permissions"):
                    create_app()
            self.path.chmod(0o600)
            self.path.unlink()
            self.assertEqual(client.get("/health").json(), {"ok": False})
            self.assertEqual(client.get("/health").status_code, 503)
            self.assertEqual(client.get("/ready").status_code, 503)
            self.assertFalse(self.path.exists())

    def test_current_schema_is_required_for_readiness(self):
        store = Store(self.path)
        report = configuration(self.pilot)
        self.assertTrue(live_readiness(store, report, []))
        with store.transaction(write=True) as db:
            db.execute("DROP INDEX vpn_pairing_outcome_expiry")
        self.assertFalse(live_readiness(store, report, []))
        self.assertFalse(inspect_database(self.path, None)["database_ready"])

    def test_required_vpn_needs_fresh_ack_and_does_not_reuse_unknown_nodes(self):
        store = Store(self.path)
        report = configuration(self.pilot)
        report["required_capabilities"].append("vpn")
        now = int(time.time())
        self.assertFalse(live_readiness(store, report, ["eu-1"]))
        with store.transaction(write=True) as db:
            db.execute("INSERT INTO vpn_access_leases VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                       ("eu-1", "a" * 32, "b" * 64, now + 90, "b" * 64, now, now + 90, 1))
        self.assertTrue(live_readiness(store, report, ["eu-1"]))
        self.assertFalse(live_readiness(store, report, ["unregistered"]))
        with store.transaction(write=True) as db:
            db.execute("UPDATE vpn_access_leases SET ack_expires_at = ?", (now,))
        self.assertFalse(live_readiness(store, report, ["eu-1"]))

    def test_wrong_credential_key_is_detected_before_pilot_accepts_traffic(self):
        store = Store(self.path)
        key = Fernet.generate_key()
        device, node = "a" * 32, "eu-1"
        payload = {"device_id": device, "node_id": node, "id": "bbd2f73e-8eef-4e16-89a8-45721f5c2d4d"}
        with store.transaction(write=True) as db:
            db.execute("INSERT INTO users VALUES (42, 1000)")
            db.execute("INSERT INTO vpn_access_devices VALUES (?, 42, 'Test', 'android', 1000, NULL)", (device,))
            db.execute("INSERT INTO vpn_access_credentials VALUES (?, ?, ?, 0)",
                       (device, node, Fernet(key).encrypt(json.dumps(payload).encode())))
        self.assertTrue(inspect_database(self.path, key.decode())["database_ready"])
        for invalid in (None, Fernet.generate_key().decode()):
            self.assertFalse(inspect_database(self.path, invalid)["database_ready"])
            with patch.dict(os.environ, self.pilot | {"ARIGRAM_VPN_CREDENTIAL_KEY": invalid or ""}, clear=True):
                with self.assertRaisesRegex(ValueError, "vpn_credentials_unreadable"):
                    create_app()
        with store.transaction() as db:
            verify_credentials(db, key.decode())

    def test_restore_candidate_resets_transient_access_and_preserves_owned_data(self):
        store = Store(self.path)
        token = store.open_session(42, 1000, None)
        with store.transaction(write=True) as db:
            db.execute("INSERT INTO premium_trials VALUES (42, 1000, 605800)")
            db.execute("INSERT INTO orders VALUES ('order', 42, 25, 30, 2000, NULL, NULL)")
            db.execute("INSERT INTO payments VALUES ('charge', 'order', 1001, NULL)")
            db.execute("INSERT INTO vpn_health VALUES ('eu-1', 'generation', 1000, 1, 0)")
            db.execute("INSERT INTO vpn_access_leases VALUES ('eu-1', 'lease', 'revision', 1090, 'revision', 1000, 1090, 1)")
        restored = self.directory / "candidates" / "restored.sqlite3"
        restore_candidate(self.path, restored)
        with closing(open_read_only(restored)) as db:
            verify_schema(db)
            verify(db)
            self.assertEqual(db.execute("SELECT telegram_id FROM users").fetchall(), [(42,)])
            self.assertEqual(db.execute("SELECT charge_id FROM payments").fetchall(), [("charge",)])
            for table in ("sessions", "vpn_health", "vpn_access_leases"):
                self.assertEqual(db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0)
        self.assertIsNotNone(store.session(token, 1001))
        before = restored.read_bytes()
        with self.assertRaises(FileExistsError):
            restore_candidate(self.path, restored)
        self.assertEqual(before, restored.read_bytes())
        self.assertEqual(restored.stat().st_mode & 0o777, 0o600)

    def test_broken_foreign_keys_are_rejected_by_snapshot(self):
        Store(self.path)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("INSERT INTO sessions VALUES ('orphan', 999, 3000, 0)")
            db.commit()
        destination = self.directory / "bad-snapshot.sqlite3"
        with self.assertRaisesRegex(ValueError, "foreign key"):
            snapshot(self.path, destination)
        self.assertFalse(destination.exists())


if __name__ == "__main__":
    unittest.main()
