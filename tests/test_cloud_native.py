import secrets
import unittest
from concurrent.futures import ThreadPoolExecutor

from arigram.cloud import Preferences
from arigram.cloud_native import MAX_RECENT_PER_PEER, REQUEST_TTL
from arigram.maintenance import restore_candidate, snapshot
from arigram.store import Store, digest
from tests import test_vpn_access as vpn_fixture

OTHER, USER = vpn_fixture.OTHER, vpn_fixture.USER

ROOT = "/v1/cloud/native"
SETTINGS = ROOT + "/settings"


class NativeCloudTests(unittest.TestCase):
    setUp = vpn_fixture.ManagedVPNTests.setUp
    new_app = vpn_fixture.ManagedVPNTests.new_app
    client_for = vpn_fixture.ManagedVPNTests.client_for
    start_pairing = vpn_fixture.ManagedVPNTests.start_pairing

    def native(self, owner=None):
        client = self.client_for(None)
        pairing, proof, token = self.start_pairing(client)
        response = (owner or self.client).post("/v1/vpn/pairings/approve", json={"code": pairing.json()["code"]})
        self.assertEqual(response.status_code, 204, response.text)
        result = client.post("/v1/vpn/pairings/exchange", json={"proof": proof})
        self.assertEqual(result.status_code, 200, result.text)
        return client, token, result.json()["device_id"]

    def start(self, client, native, token=None):
        token = token or secrets.token_urlsafe(32)
        response = client.post(ROOT + "/requests", json={"token_digest": digest(token)}, headers=self.auth(native))
        self.assertEqual(response.status_code, 201, response.text)
        return token, response.json()

    @staticmethod
    def auth(token):
        return {"Authorization": "Bearer " + token}

    def approve(self, request, owner=None):
        response = (owner or self.client).post(ROOT + "/requests/approve", json={"code": request["code"], "consent": True})
        self.assertEqual(response.status_code, 204, response.text)

    def granted(self):
        client, vpn, device = self.native()
        token, request = self.start(client, vpn)
        self.approve(request)
        return client, vpn, device, token

    @staticmethod
    def body(revision=0, **prefs):
        return {"revision": revision, "consent": True, "preferences": Preferences(**prefs).model_dump()}

    def test_explicit_owner_scoped_grant_cannot_enable_cloud(self):
        native, vpn, _ = self.native()
        token, request = self.start(native, vpn)
        self.assertEqual(request["verification_url"], "https://arigram.example/#cloud-native")
        self.assertNotIn(token, str(request))
        self.assertNotIn(vpn, str(request))
        self.assertEqual(native.get(ROOT + "/access", headers=self.auth(token)).status_code, 202)
        for key in (vpn, token):
            self.assertEqual(native.get(SETTINGS, headers=self.auth(key)).status_code, 401)
        foreign = self.client_for(OTHER)
        code = {"code": request["code"]}
        self.assertEqual(foreign.post(ROOT + "/requests/inspect", json=code).status_code, 404)
        self.assertEqual(native.post(ROOT + "/requests/inspect", json=code).status_code, 401)
        preview = self.client.post(ROOT + "/requests/inspect", json=code)
        self.assertEqual(preview.json()["account_id"], USER)
        self.assertEqual(preview.json()["scopes"], ["settings:read", "settings:write"])
        self.assertEqual(self.client.post(ROOT + "/requests/approve", json=code | {"consent": False}).status_code, 422)
        self.approve(request)
        self.assertEqual(self.client.post(ROOT + "/requests/approve", json=code | {"consent": True}).status_code, 404)
        state = native.get(SETTINGS, headers=self.auth(token)).json()
        self.assertFalse(state["enabled"])
        self.assertEqual(state["revision"], 0)
        self.assertEqual(native.get(SETTINGS, headers=self.auth(vpn)).status_code, 401)

    def test_pause_delete_and_grant_approval_are_distinct_consents(self):
        native, vpn, _, token = self.granted()
        before = self.client.get("/v1/subscription").json()
        self.assertEqual(native.put(SETTINGS, json=self.body() | {"consent": False}, headers=self.auth(token)).status_code, 422)
        self.assertEqual(native.put(SETTINGS, json=self.body(), headers=self.auth(token)).status_code, 200)
        self.client.post("/v1/cloud/settings/pause", json={"revision": 1})
        replacement, request = self.start(native, vpn)
        self.approve(request)
        state = native.get(SETTINGS, headers=self.auth(replacement)).json()
        self.assertFalse(state["enabled"])
        self.assertEqual(state["revision"], 2)
        self.assertEqual(native.put(SETTINGS, json=self.body(1), headers=self.auth(replacement)).status_code, 409)
        self.assertEqual(native.put(SETTINGS, json=self.body(2) | {"consent": False}, headers=self.auth(replacement)).status_code, 422)
        self.client.delete("/v1/cloud/settings", params={"revision": 2})
        self.assertEqual(native.put(SETTINGS, json=self.body(2), headers=self.auth(replacement)).status_code, 409)
        self.assertEqual(native.put(SETTINGS, json=self.body(3), headers=self.auth(replacement)).status_code, 200)
        self.assertEqual(self.client.get("/v1/subscription").json(), before)

    def test_lost_start_approval_and_save_responses_retry_without_escalation(self):
        native, vpn, _ = self.native()
        token, request = self.start(native, vpn)
        self.now += 7
        retry = native.post(ROOT + "/requests", json={"token_digest": digest(token)}, headers=self.auth(vpn)).json()
        self.assertEqual(retry["code"], request["code"])
        self.assertEqual(retry["expires_in"], request["expires_in"] - 7)
        self.approve(request)
        confirmed = native.get(ROOT + "/access", headers=self.auth(token))
        self.assertEqual(confirmed.json()["state"], "active")
        retry = native.post(ROOT + "/requests", json={"token_digest": digest(token)}, headers=self.auth(vpn))
        self.assertEqual(retry.status_code, 200)
        self.assertEqual(retry.json(), confirmed.json())
        saved = native.put(SETTINGS, json=self.body(theme="light"), headers=self.auth(token))
        self.assertEqual(saved.status_code, 200)
        self.assertEqual(native.put(SETTINGS, json=self.body(theme="light"), headers=self.auth(token)).json(), saved.json())
        self.assertEqual(self.client.put("/v1/cloud/settings", json=self.body(1, theme="amoled")).status_code, 200)
        self.assertEqual(native.put(SETTINGS, json=self.body(theme="light"), headers=self.auth(token)).status_code, 409)

    def test_scope_and_identity_injection_are_rejected_without_echo(self):
        native, vpn, _, token = self.granted()
        for fields in ({"scopes": ["admin"]}, {"telegram_id": OTHER}, {"consent": True}):
            response = native.post(ROOT + "/requests", json={"token_digest": digest(secrets.token_urlsafe(32)), **fields}, headers=self.auth(vpn))
            self.assertEqual(response.status_code, 422)
        self.assertEqual(native.post(ROOT + "/requests", json={"token_digest": digest(vpn)}, headers=self.auth(vpn)).status_code, 409)
        for path in ("/v1/privacy/export", "/v1/subscription", "/v1/cloud/settings", ROOT + "/grants"):
            self.assertEqual(native.get(path, headers=self.auth(token)).status_code, 401, path)
        self.assertEqual(native.get("/v1/vpn/native/subscription", headers=self.auth(token)).status_code, 401)
        self.assertEqual(native.delete(SETTINGS, headers=self.auth(token)).status_code, 405)
        payload = self.body()
        payload["preferences"]["vpn_private_key"] = "DO_NOT_ECHO_THIS_SECRET"
        response = native.put(SETTINGS, json=payload, headers=self.auth(token))
        self.assertEqual(response.status_code, 422)
        self.assertNotIn("DO_NOT_ECHO_THIS_SECRET", response.text)

    def test_pending_cancel_before_start_and_after_approval_remain_closed(self):
        native, vpn, _ = self.native()
        token = secrets.token_urlsafe(32)
        for _ in range(2):
            self.assertEqual(native.delete(ROOT + "/access", headers=self.auth(token)).status_code, 202)
        self.assertEqual(native.post(ROOT + "/requests", json={"token_digest": digest(token)}, headers=self.auth(vpn)).status_code, 409)
        token, request = self.start(native, vpn)
        self.assertEqual(native.delete(ROOT + "/access", headers=self.auth(token)).status_code, 202)
        self.assertEqual(self.client.post(ROOT + "/requests/approve", json={"code": request["code"], "consent": True}).status_code, 404)
        token, request = self.start(native, vpn)
        self.approve(request)
        native.delete(ROOT + "/access", headers=self.auth(token))
        self.assertEqual(native.get(SETTINGS, headers=self.auth(token)).status_code, 401)

    def test_browser_lists_only_owned_live_grants_and_revokes_idempotently(self):
        native, _, _, token = self.granted()
        grants = self.client.get(ROOT + "/grants").json()["grants"]
        self.assertEqual(len(grants), 1)
        self.assertNotIn(digest(token), str(grants))
        foreign = self.client_for(OTHER)
        self.assertEqual(foreign.get(ROOT + "/grants").json()["grants"], [])
        path = ROOT + "/grants/" + grants[0]["id"] + "/revoke"
        self.assertEqual(foreign.post(path).status_code, 404)
        for _ in range(2):
            self.assertEqual(self.client.post(path).status_code, 204)
        self.assertEqual(native.get(SETTINGS, headers=self.auth(token)).status_code, 401)
        self.assertEqual(self.client.get(ROOT + "/grants").json()["grants"], [])

    def test_replacement_revokes_previous_grant_for_same_device(self):
        native, vpn, _, old = self.granted()
        new, request = self.start(native, vpn)
        self.assertEqual(native.get(SETTINGS, headers=self.auth(old)).status_code, 200)
        self.approve(request)
        self.assertEqual(native.get(SETTINGS, headers=self.auth(old)).status_code, 401)
        self.assertEqual(native.get(SETTINGS, headers=self.auth(new)).status_code, 200)
        self.assertEqual(len(self.client.get(ROOT + "/grants").json()["grants"]), 1)

    def test_expired_pending_and_grant_are_invalid(self):
        native, vpn, _ = self.native()
        token, request = self.start(native, vpn)
        self.now += REQUEST_TTL
        self.assertEqual(native.get(ROOT + "/access", headers=self.auth(token)).status_code, 401)
        self.assertEqual(self.client.post(ROOT + "/requests/inspect", json={"code": request["code"]}).status_code, 404)
        token, request = self.start(native, vpn)
        self.approve(request)
        expires = native.get(ROOT + "/access", headers=self.auth(token)).json()["expires_at"]
        self.now = expires
        self.assertEqual(native.get(SETTINGS, headers=self.auth(token)).status_code, 401)

    def test_parent_revoke_expiry_and_account_switch_close_native_cloud(self):
        for mutate in ("revoke", "expire_native", "expire_subscription", "switch"):
            with self.subTest(mutate=mutate):
                # Isolated fixtures avoid device/pairing quotas obscuring this permission check.
                self.setUp()
                native, _, device, token = self.granted()
                with self.store.transaction(write=True) as db:
                    if mutate == "revoke":
                        db.execute("UPDATE vpn_access_devices SET revoked_at = ? WHERE id = ?", (self.now, device))
                    elif mutate == "expire_native":
                        db.execute("UPDATE vpn_native_subscriptions SET expires_at = ? WHERE device_id = ?", (self.now, device))
                    elif mutate == "expire_subscription":
                        db.execute("UPDATE vpn_access_subscriptions SET expires_at = ? WHERE device_id = ?", (self.now, device))
                    else:
                        db.execute("UPDATE vpn_native_subscriptions SET token_digest = ? WHERE device_id = ?", (digest(secrets.token_urlsafe(32)), device))
                self.assertEqual(native.get(SETTINGS, headers=self.auth(token)).status_code, 401)
                self.assertEqual(native.put(SETTINGS, json=self.body(), headers=self.auth(token)).status_code, 401)

    def test_conflicting_native_and_browser_writes_are_atomic(self):
        native, _, _, token = self.granted()
        with ThreadPoolExecutor(max_workers=2) as pool:
            one = pool.submit(native.put, SETTINGS, json=self.body(theme="light"), headers=self.auth(token))
            two = pool.submit(self.client.put, "/v1/cloud/settings", json=self.body(theme="amoled"))
            self.assertEqual(sorted([one.result().status_code, two.result().status_code]), [200, 409])

    def test_bounded_cancel_journals_and_favorite_allowlist(self):
        native, _, _, token = self.granted()
        self.assertEqual(native.put(SETTINGS, json=self.body(favorite_node_ids=["unknown-node"]), headers=self.auth(token)).status_code, 422)
        for _ in range(MAX_RECENT_PER_PEER):
            self.assertEqual(native.delete(ROOT + "/access", headers=self.auth(secrets.token_urlsafe(32))).status_code, 202)
        self.assertEqual(native.delete(ROOT + "/access", headers=self.auth(secrets.token_urlsafe(32))).status_code, 429)
        self.now += REQUEST_TTL
        self.assertEqual(native.delete(ROOT + "/access", headers=self.auth(secrets.token_urlsafe(32))).status_code, 202)

    def test_restore_drops_all_cloud_capabilities_without_touching_source(self):
        native, _, _, token = self.granted()
        native.put(SETTINGS, json=self.body(), headers=self.auth(token))
        backup, target = self.path.parent / "backup.sqlite3", self.path.parent / "restored.sqlite3"
        snapshot(self.path, backup)
        restore_candidate(backup, target)
        with Store(target).transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM cloud_native_access").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT enabled FROM cloud_preferences").fetchone()[0], 0)
        self.assertEqual(native.get(SETTINGS, headers=self.auth(token)).status_code, 200)


if __name__ == "__main__":
    unittest.main()
