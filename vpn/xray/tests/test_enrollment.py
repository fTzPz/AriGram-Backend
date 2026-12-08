import base64
import hashlib
import json
import os
import stat
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from arigram.vpn_profiles import configuration_digest
from vpn.xray.config import load_settings
from vpn.xray.enroll import create_enrollment, write_enrollment


class EnrollmentTests(unittest.TestCase):
    def enrollment(self):
        return create_enrollment(
            node_id="test-01", name="Test node", country="DE", tier="FREE",
            host="node.example", port=443, backend_origin="https://control.example",
            server_name="target.example", target="target.example:443",
        )

    def test_enrollment_keys_and_catalog_are_bound_without_private_material(self):
        settings, node = self.enrollment()
        private = X25519PrivateKey.from_private_bytes(
            base64.urlsafe_b64decode(settings.reality_private_key + "="),
        )
        public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.assertEqual(node.public_key, base64.urlsafe_b64encode(public).decode().rstrip("="))
        self.assertEqual(node.token_digest, hashlib.sha256(settings.node_token.encode()).hexdigest())
        self.assertEqual(settings.catalog_digest, configuration_digest(node))
        self.assertNotIn(settings.node_token, node.model_dump_json())
        self.assertNotIn(settings.reality_private_key, node.model_dump_json())
        self.assertNotIn(settings.node_token, repr(settings))
        self.assertNotIn(settings.reality_private_key, repr(settings))

    def test_files_are_private_loadable_and_never_overwritten(self):
        settings, node = self.enrollment()
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work) / "enrollment"
            node_path, catalog_path = write_enrollment(directory, settings, node)
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            for path in (node_path, catalog_path):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(load_settings(node_path), settings)
            self.assertEqual(json.loads(catalog_path.read_text()), node.model_dump())
            initial = node_path.read_bytes()
            with self.assertRaises(FileExistsError):
                write_enrollment(directory, *self.enrollment())
            self.assertEqual(node_path.read_bytes(), initial)
            link = Path(work) / "link"
            link.symlink_to(directory, target_is_directory=True)
            with self.assertRaises(FileExistsError):
                write_enrollment(link, settings, node)

    def test_invalid_configuration_is_not_written(self):
        settings, node = self.enrollment()
        changed = node.model_copy(update={"host": "changed.example"})
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work) / "bad"
            with self.assertRaises(ValueError):
                write_enrollment(directory, settings, changed)
            self.assertFalse(directory.exists())

    def test_nodes_receive_distinct_credentials(self):
        first, _ = self.enrollment()
        second, _ = self.enrollment()
        self.assertNotEqual(first.node_token, second.node_token)
        self.assertNotEqual(first.reality_private_key, second.reality_private_key)
        self.assertNotEqual(first.reality_short_id, second.reality_short_id)

    def test_changed_secret_settings_cannot_keep_a_stale_catalog_digest(self):
        settings, node = self.enrollment()
        other, _ = self.enrollment()
        changes = (
            {"node_token": other.node_token},
            {"reality_private_key": other.reality_private_key},
            {"reality_server_name": "different.example"},
            {"reality_short_id": other.reality_short_id},
            {"listen_port": 8443},
        )
        with tempfile.TemporaryDirectory() as work:
            for change in changes:
                with self.subTest(field=next(iter(change))):
                    directory = Path(work) / "changed"
                    with self.assertRaises(ValueError):
                        write_enrollment(directory, replace(settings, **change), node)
                    self.assertFalse(directory.exists())


if __name__ == "__main__":
    unittest.main()
