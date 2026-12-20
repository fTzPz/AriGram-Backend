import base64
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.fernet import Fernet
from arigram.catalog import Catalog, Report
from arigram.store import Store
from arigram.vpn_access import ManagedVPN, NodeAck
from vpn.snapshot_status import inspect


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "backup.sqlite"
        self.store = Store(self.path)
        self.now = 1800000000
        self.node = dict(id="fr-001", country="FR", tier="FREE", host="node.example",
                         port=443, token_digest="f" * 64)
        self.catalog = self.path.with_suffix(".json")
        self.catalog.write_text(json.dumps([dict(self.node, pool="EUROPE")]))
        self.config = dict(self.node, name="Test", public_key=base64.urlsafe_b64encode(bytes(range(1, 33))).decode().rstrip("="), short_id="aabb",
                           server_name="example.org")
        self.env = dict(ARIGRAM_VPN_ACCESS_NODES=json.dumps([self.config]),
                        ARIGRAM_VPN_CATALOG=str(self.catalog),
                        ARIGRAM_VPN_CREDENTIAL_KEY=Fernet.generate_key().decode(),
                        ARIGRAM_PUBLIC_ORIGIN="https://portal.example")
        self.access = ManagedVPN(self.store, self.env["ARIGRAM_VPN_ACCESS_NODES"],
                                 self.env["ARIGRAM_VPN_CREDENTIAL_KEY"],
                                 self.env["ARIGRAM_PUBLIC_ORIGIN"], None)

    def test_inventory_is_not_availability(self):
        state = inspect(self.path, self.env, self.now)
        self.assertEqual(state["MK-001"]["lease"], "unconfigured")
        self.assertEqual(state["FR-001"]["lease"], "awaiting_lease")
        self.assertEqual(state["FR-001"]["catalog"], "UNKNOWN")
        self.assertNotIn("node.example", json.dumps(state))

    def test_ack_expiry_and_changed_config(self):
        node = self.access.nodes["fr-001"]
        lease = self.access.lease(node, self.now)
        self.assertEqual(inspect(self.path, self.env, self.now)["FR-001"]["lease"], "awaiting_ack")
        ack = NodeAck(ready=True, **{k: lease[k] for k in ("lease_id", "revision", "expires_at")})
        self.assertTrue(self.access.acknowledge(node, ack, self.now))
        before = self.path.read_bytes()
        result = inspect(self.path, self.env, self.now)["FR-001"]
        self.assertEqual(result["lease"], "confirmed")
        self.assertEqual(result["tunnel"], "NOT_RUN")
        self.assertEqual(inspect(self.path, self.env, lease["expires_at"])["FR-001"]["lease"], "expired")
        changed = dict(self.env, ARIGRAM_VPN_ACCESS_NODES=json.dumps([dict(self.config, port=8443)]))
        self.assertEqual(inspect(self.path, changed, self.now)["FR-001"]["lease"], "revision_changed")
        self.assertEqual(self.path.read_bytes(), before)

    def test_health_is_time_bound(self):
        catalog = Catalog(str(self.catalog))
        catalog.record(self.store, catalog.nodes["fr-001"],
                       Report(observed_at=self.now, load_percent=10, ready=True), self.now)
        for offset, state in ((-100, "UNKNOWN"), (0, "READY"), (120, "UNKNOWN")):
            self.assertEqual(inspect(self.path, self.env, self.now + offset)["FR-001"]["catalog"], state)

    def test_require_closed_standalone_backup(self):
        Path(str(self.path) + "-wal").touch()
        with self.assertRaises(ValueError):
            inspect(self.path, self.env, self.now)
