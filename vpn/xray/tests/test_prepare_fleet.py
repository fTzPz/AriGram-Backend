import json
import os
from pathlib import Path
import tempfile
import unittest

from vpn.xray.prepare_fleet import prepare, public_host


class PrepareFleetTests(unittest.TestCase):
    def fixture(self):
        return {"backend_origin": "https://control.example.com", "nodes": [
            {"country": "DE", "host": "de.example.com", "ssh_host": "ssh-de.example.com",
             "server_name": "cover.example.com", "target": "cover.example.com:443", "tier": "FREE"},
            {"country": "NL", "host": "nl.example.com", "ssh_host": "ssh-nl.example.com",
             "server_name": "cover.example.com", "target": "cover.example.com:443", "tier": "PREMIUM"},
        ]}

    def test_prepare_private_files_and_no_replacement(self):
        with tempfile.TemporaryDirectory() as root:
            out = Path(root) / "fleet"
            self.assertEqual(prepare(self.fixture(), out, authorized=True), 2)
            self.assertEqual(out.stat().st_mode & 0o777, 0o700)
            catalog = json.loads((out / "catalog.json").read_text())
            self.assertEqual([x["country"] for x in catalog], ["DE", "NL"])
            self.assertNotIn("reality_private_key", catalog[0])
            self.assertEqual((out / "catalog.json").stat().st_mode & 0o777, 0o600)
            self.assertEqual((out / "arinode-de-001" / "node.json").stat().st_mode & 0o777, 0o600)
            inventory = json.loads((out / "inventory.json").read_text())
            self.assertEqual(len(inventory["all"]["children"]["arivpn_xray"]["hosts"]), 2)
            with self.assertRaises(FileExistsError):
                prepare(self.fixture(), out, authorized=True)

    def test_reject_duplicate_and_unapproved(self):
        with tempfile.TemporaryDirectory() as root:
            out = Path(root) / "fleet"
            with self.assertRaises(ValueError):
                prepare(self.fixture(), out, authorized=False)
            for field in ("country", "host", "ssh_host"):
                document = self.fixture()
                document["nodes"][1][field] = document["nodes"][0][field]
                with self.assertRaises(ValueError):
                    prepare(document, out, authorized=True)
            self.assertFalse(out.exists())

    def test_reject_nonpublic_and_placeholder(self):
        for bad in ("127.0.0.1", "10.0.0.1", "192.0.2.1", "localhost", "vpn.invalid", "host/path"):
            with self.assertRaises(ValueError):
                public_host(bad)

    def test_first_node_guard(self):
        from vpn.xray.prepare_fleet import check_first_node
        first = self.fixture()
        with self.assertRaises(ValueError):
            check_first_node(first, [])
        first["nodes"].pop()
        check_first_node(first, [])
        with tempfile.TemporaryDirectory() as root:
            out = Path(root) / "one"
            prepare(first, out, authorized=True)
            current = json.loads((out / "catalog.json").read_text())
            with self.assertRaises(ValueError):
                check_first_node(first, current)
            first["nodes"][0]["country"] = "SE"
            with self.assertRaises(ValueError):
                check_first_node(first, current)
            first["nodes"][0]["host"] = "se.example.com"
            check_first_node(first, current)
            first["nodes"][0]["tier"] = "PREMIUM"
            with self.assertRaises(ValueError):
                check_first_node(first, current)
