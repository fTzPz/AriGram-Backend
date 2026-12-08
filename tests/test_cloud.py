import json
import os
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from arigram.cloud import Preferences
from arigram.main import SESSION, create_app
from arigram.maintenance import restore_candidate, snapshot
from arigram.store import Store

PATH = "/v1/cloud/settings"


class CloudTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "arigram.sqlite3"
        self.store = Store(self.path)
        self.env = {"ARIGRAM_DB": str(self.path), "ARIGRAM_PUBLIC_ORIGIN": "https://arigram.example"}
        self.owner = self.client(12)
        self.second = self.client(12)
        self.stranger = self.client(42)
        self.anonymous = self.client()
        self.document = Preferences(theme="amoled", compact=True).model_dump()

    def client(self, user_id=None, **extra):
        with patch.dict(os.environ, self.env | extra, clear=True):
            client = TestClient(create_app(), base_url="https://arigram.example")
        self.addCleanup(client.close)
        if user_id is not None:
            now = int(time.time())
            token = self.store.sign_in(self.store.create_nonce(now), user_id, now)
            client.cookies.set(SESSION, token)
        return client

    def body(self, revision=0, **preferences):
        return {"revision": revision, "consent": True, "preferences": self.document | preferences}

    def test_explicit_consent_two_sessions_and_no_entitlement_changes(self):
        before = self.owner.get("/v1/subscription").json()
        empty = self.owner.get(PATH).json()
        self.assertEqual(empty["revision"], 0)
        self.assertFalse(empty["enabled"])
        self.assertIsNone(empty["preferences"])
        self.assertEqual(self.owner.put(PATH, json=self.body() | {"consent": False}).status_code, 422)
        self.assertEqual(self.owner.get(PATH).json()["revision"], 0)
        created = self.owner.put(PATH, json=self.body())
        self.assertEqual(created.status_code, 200)
        self.assertEqual(created.json()["revision"], 1)
        self.assertEqual(self.second.get(PATH).json()["preferences"], self.document)
        self.assertEqual(self.owner.get("/v1/subscription").json(), before)
        self.assertEqual(created.headers["cache-control"], "no-store")

    def test_lost_save_response_retries_are_idempotent(self):
        saved = self.owner.put(PATH, json=self.body()).json()
        self.assertEqual(self.owner.put(PATH, json=self.body()).json(), saved)
        self.assertEqual(self.owner.put(PATH, json=self.body(1)).json(), saved)
        updated = self.second.put(PATH, json=self.body(1, theme="light")).json()
        self.assertEqual(updated["revision"], 2)
        self.assertEqual(self.owner.put(PATH, json=self.body()).status_code, 409)
        self.assertEqual(self.owner.put(PATH, json=self.body(1)).status_code, 409)

    def test_atomic_conflicting_writes_only_one_wins(self):
        self.owner.put(PATH, json=self.body())
        with ThreadPoolExecutor(max_workers=2) as pool:
            calls = [pool.submit(client.put, PATH, json=self.body(1, theme=theme))
                     for client, theme in ((self.owner, "light"), (self.second, "dark"))]
            self.assertEqual(sorted(call.result().status_code for call in calls), [200, 409])
        self.assertEqual(self.owner.get(PATH).json()["revision"], 2)

    def test_pause_blocks_stale_save_and_preserves_export(self):
        self.owner.put(PATH, json=self.body())
        paused = self.second.post(PATH + "/pause", json={"revision": 1})
        self.assertEqual(paused.status_code, 200)
        self.assertEqual(paused.json()["revision"], 2)
        self.assertFalse(paused.json()["enabled"])
        self.assertEqual(self.second.post(PATH + "/pause", json={"revision": 1}).json(), paused.json())
        self.assertEqual(self.owner.put(PATH, json=self.body(1)).status_code, 409)
        exported = self.owner.get("/v1/privacy/export").json()["cloud_preferences"]
        self.assertEqual(exported["preferences"], self.document)
        self.assertFalse(exported["enabled"])
        resumed = self.owner.put(PATH, json=self.body(2))
        self.assertTrue(resumed.json()["enabled"])
        self.assertEqual(resumed.json()["revision"], 3)

    def test_delete_removes_document_and_prevents_offline_resurrection(self):
        self.owner.put(PATH, json=self.body())
        self.assertEqual(self.owner.delete(PATH, params={"revision": 0}).status_code, 409)
        deleted = self.second.delete(PATH, params={"revision": 1})
        self.assertEqual(deleted.status_code, 200)
        self.assertFalse(deleted.json()["enabled"])
        self.assertIsNone(deleted.json()["preferences"])
        self.assertEqual(self.second.delete(PATH, params={"revision": 1}).json(), deleted.json())
        self.assertEqual(self.owner.put(PATH, json=self.body(1)).status_code, 409)
        self.assertEqual(self.owner.put(PATH, json=self.body()).status_code, 409)
        with self.store.transaction() as db:
            self.assertIsNone(db.execute("SELECT document FROM cloud_preferences").fetchone()[0])
        self.assertIsNone(self.owner.get("/v1/privacy/export").json()["cloud_preferences"]["preferences"])
        self.assertEqual(self.owner.put(PATH, json=self.body(2)).status_code, 200)

    def test_terminal_actions_create_tombstones_before_initial_save_arrives(self):
        for action in ("pause", "delete"):
            with self.subTest(action=action):
                client = self.client(501 if action == "pause" else 502)
                def stop(revision):
                    if action == "pause":
                        return client.post(PATH + "/pause", json={"revision": revision})
                    return client.delete(PATH, params={"revision": revision})
                stopped = stop(0)
                self.assertEqual(stopped.status_code, 200)
                self.assertEqual(stopped.json()["revision"], 1)
                self.assertFalse(stopped.json()["enabled"])
                self.assertIsNone(stopped.json()["preferences"])
                self.assertEqual(stop(0).json(), stopped.json())
                self.assertEqual(client.put(PATH, json=self.body()).status_code, 409)
                self.assertEqual(stop(1).json()["revision"], 2)
                self.assertEqual(client.put(PATH, json=self.body(1)).status_code, 409)
                self.assertEqual(client.put(PATH, json=self.body(2)).status_code, 200)

    def test_restore_keeps_recoverable_preferences_but_requires_fresh_consent(self):
        self.owner.put(PATH, json=self.body())
        backup = self.path.parent / "backup.sqlite3"
        restored = self.path.parent / "restored.sqlite3"
        snapshot(self.path, backup)
        restore_candidate(backup, restored)
        candidate = self.client(12, ARIGRAM_DB=str(restored))
        # Existing sessions were deliberately invalidated in the restored copy.
        self.assertEqual(candidate.get(PATH).status_code, 401)
        store = Store(restored)
        now = int(time.time())
        token = store.sign_in(store.create_nonce(now), 12, now)
        candidate.cookies.set(SESSION, token)
        cloud = candidate.get(PATH).json()
        self.assertFalse(cloud["enabled"])
        self.assertEqual(cloud["revision"], 2)
        self.assertEqual(cloud["preferences"], self.document)
        self.assertEqual(candidate.put(PATH, json=self.body(1)).status_code, 409)
        self.assertEqual(candidate.put(PATH, json=self.body(2) | {"consent": False}).status_code, 422)
        self.assertEqual(candidate.put(PATH, json=self.body(2)).status_code, 200)
        self.assertTrue(self.owner.get(PATH).json()["enabled"], "Restoring a candidate must not mutate the source")

    def test_owner_is_taken_only_from_session_and_projects_are_not_interchangeable(self):
        self.owner.put(PATH, json=self.body())
        self.assertIsNone(self.stranger.get(PATH).json()["preferences"])
        self.assertIsNone(self.stranger.get("/v1/privacy/export").json()["cloud_preferences"]["preferences"])
        self.assertEqual(self.stranger.delete(PATH, params={"revision": 0}).status_code, 200)
        self.assertEqual(self.stranger.put(PATH, json=self.body()).status_code, 409)
        for extra in ({"telegram_id": 12}, {"project": "aricord"}, {"role": "FOUNDER"}):
            self.assertEqual(self.stranger.put(PATH, json=self.body() | extra).status_code, 422)
        self.assertEqual(self.owner.get(PATH).json()["preferences"], self.document)

    def test_unauthenticated_and_cross_origin_requests_are_rejected(self):
        for method, suffix, kwargs in (
            ("get", "", {}), ("put", "", {"json": self.body()}),
            ("post", "/pause", {"json": {"revision": 0}}),
            ("delete", "", {"params": {"revision": 0}}),
        ):
            self.assertEqual(getattr(self.anonymous, method)(PATH + suffix, **kwargs).status_code, 401)
        self.assertEqual(self.owner.put(PATH, json=self.body(), headers={
            "Origin": "https://other.example", "Sec-Fetch-Site": "cross-site",
        }).status_code, 403)
        self.assertEqual(self.owner.get(PATH).json()["revision"], 0)

    def test_only_safe_strict_fields_and_known_node_ids_are_accepted(self):
        secret = "private-subscription-token-do-not-echo"
        invalid = [self.body() | {"consent": 1}, self.body() | {"revision": True},
                   self.body() | {"revision": "0"}, self.body() | {"revision": -1},
                   self.body() | {"revision": 2**53}, self.body(compact=1),
                   self.body(theme="javascript:alert(1)"), self.body(accent="url(https://example.test)"),
                   self.body(private_key=secret), self.body(subscription_url="https://example.test/" + secret),
                   self.body(favorite_node_ids=[secret]), self.body(favorite_node_ids=["absent-node"]),
                   self.body(favorite_node_ids=["same", "same"]),
                   self.body(favorite_node_ids=["x" + str(i) for i in range(101)])]
        for body in invalid:
            with self.subTest(body=body):
                response = self.owner.put(PATH, json=body)
                self.assertEqual(response.status_code, 422)
                self.assertNotIn(secret, response.text)
        self.assertEqual(self.owner.get(PATH).json()["revision"], 0)

    def test_favorites_only_store_configured_ids_and_export_no_node_secrets(self):
        catalog = Path(self.path.parent) / "nodes.json"
        catalog.write_text(json.dumps([{"id": "own-eu", "pool": "EUROPE", "country": "DE",
            "host": "own.example", "port": 443, "tier": "FREE", "token_digest": "b" * 64}]))
        client = self.client(12, ARIGRAM_VPN_CATALOG=str(catalog))
        self.assertEqual(client.get(PATH).json()["available_node_ids"], ["own-eu"])
        response = client.put(PATH, json=self.body(favorite_node_ids=["own-eu"]))
        self.assertEqual(response.status_code, 200)
        exported = client.get("/v1/privacy/export").text
        self.assertNotIn("own.example", exported)
        self.assertNotIn("b" * 64, exported)
        self.assertEqual(client.get("/v1/vpn/catalog").json(), {"servers": []})

    def test_existing_users_upgrade_and_fresh_store_preserves_cloud_data(self):
        self.owner.put(PATH, json=self.body())
        Store(self.path)
        restarted = self.client(12)
        self.assertEqual(restarted.get(PATH).json()["preferences"], self.document)
        self.assertEqual(restarted.get("/cloud.js").status_code, 200)


if __name__ == "__main__":
    unittest.main()
