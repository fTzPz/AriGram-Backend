import base64
import json
import os
import secrets
import tempfile
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlsplit

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from arigram.main import SESSION, create_app
from arigram.network_checks import GAMES_ACCEPT, MAX_AGE, ORBIT_ACCEPT, SERVICES_ACCEPT, STREAM_ACCEPT
from arigram.store import Store, digest
from arigram.subscriptions import authorize_checkout, create_order, record_payment
from arigram.vpn_access import GRANT_SECONDS, LEASE_SECONDS
from arigram.vpn_pairing import CANCEL_RECOVERY_TTL, MAX_PENDING_PER_PEER, PAIRING_TTL, POLL_INTERVAL
from arigram.vpn_profiles import VlessNode, configuration_digest

ORIGIN = "https://arigram.example"
USER = 101
OTHER = 102
FOUNDER = 999
NODE_TOKENS = {"free-eu": "F" * 43, "premium-eu": "P" * 43}


def node(node_id="free-eu", tier="FREE", **changes):
    return {
        "id": node_id, "name": "AriVPN 🇩🇪 / " + tier, "country": "DE", "tier": tier,
        "host": "vpn.example", "port": 443, "server_name": "target.example",
        "public_key": base64.urlsafe_b64encode(bytes(range(1, 33))).decode().rstrip("="),
        "short_id": "aabbccdd", "token_digest": digest(NODE_TOKENS[node_id]), **changes,
    }


class ManagedVPNTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "data.sqlite3"
        self.now = 1_800_000_000
        clock = patch("arigram.main.time.time", side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.nodes = [node(), node("premium-eu", "PREMIUM")]
        self.env = {
            "ARIGRAM_DB": str(self.path), "ARIGRAM_PUBLIC_ORIGIN": ORIGIN,
            "ARIGRAM_FOUNDER_TELEGRAM_ID": str(FOUNDER),
            "ARIGRAM_VPN_ACCESS_NODES": json.dumps(self.nodes),
            "ARIGRAM_VPN_CREDENTIAL_KEY": Fernet.generate_key().decode(),
        }
        self.app = self.new_app()
        self.store = Store(self.path)
        self.client = self.client_for(USER)

    def new_app(self, **overrides):
        with patch.dict(os.environ, self.env | overrides, clear=True):
            return create_app()

    def client_for(self, user, app=None):
        client = TestClient(app or self.app, base_url=ORIGIN)
        self.addCleanup(client.close)
        if user is not None:
            token = self.store.sign_in(self.store.create_nonce(self.now), user, self.now)
            client.cookies.set(SESSION, token)
        return client

    def create(self, client=None, name="My phone"):
        response = (client or self.client).post("/v1/vpn/devices", json={"name": name, "platform": "android"})
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()

    def link(self, device_id, client=None):
        response = (client or self.client).post(f"/v1/vpn/devices/{device_id}/subscription-link")
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def lease(self, node_id="free-eu", client=None):
        response = (client or self.client).get(f"/v1/vpn/nodes/{node_id}/lease", headers={
            "Authorization": "Bearer " + NODE_TOKENS[node_id],
        })
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def ack(self, lease, ready=True):
        return self.client.post(f"/v1/vpn/nodes/{lease['node_id']}/ack", json={
            "revision": lease["revision"], "lease_id": lease["lease_id"], "expires_at": lease["expires_at"], "ready": ready,
        }, headers={"Authorization": "Bearer " + NODE_TOKENS[lease["node_id"]],
                    "Origin": "https://node.example", "Sec-Fetch-Site": "cross-site"})

    def premium(self, user=USER, days=1):
        key = digest(f"fixture-premium-{user}")
        with self.store.transaction(write=True) as db:
            db.execute("INSERT INTO promotions VALUES (?, ?, ?, ?)", (key, days, 1, self.now + 86400))
            db.execute("INSERT INTO redemptions VALUES (?, ?, ?)", (key, user, self.now))

    def start_pairing(self, native, *, platform="android", expected=201):
        proof, token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        requested = native.post("/v1/vpn/pairings", json={
            "name": "Pairing phone <test>", "platform": platform,
            "proof_digest": digest(proof), "token_digest": digest(token),
        })
        self.assertEqual(requested.status_code, expected, requested.text)
        return requested, proof, token

    def test_guarded_first_activation(self):
        item = self.create()
        url = "/v1/vpn/devices/" + item["id"] + "/activate"
        self.assertEqual(self.client.post(url).status_code, 503)
        self.assertEqual(self.client_for(OTHER).post(url).status_code, 404)
        self.ack(self.lease())
        for _ in range(2):
            pending = self.client.post(url)
            self.assertEqual(pending.status_code, 202)
            self.assertNotIn("url", pending.json())
        self.ack(self.lease(), False)
        self.assertEqual(self.client.post(url).status_code, 202)
        self.ack(self.lease())
        self.now += LEASE_SECONDS + 1
        self.assertEqual(self.client.post(url).status_code, 202)
        self.ack(self.lease())
        ready = self.client.post(url)
        self.assertEqual(ready.status_code, 200)
        self.assertIn("no-store", ready.headers["cache-control"])
        self.assertEqual(self.client.post(url).status_code, 409)
        self.assertEqual(self.client.get(ready.json()["url"]).status_code, 200)
        self.client.delete("/v1/vpn/devices/" + item["id"])
        self.assertEqual(self.client.get(ready.json()["url"]).status_code, 401)

    def test_private_status_and_expiring_reservation(self):
        from arigram.vpn_access import ManagedVPN
        service = ManagedVPN(self.store, json.dumps(self.nodes), self.env["ARIGRAM_VPN_CREDENTIAL_KEY"], ORIGIN, FOUNDER)
        path = "/v1/control/vpn/managed"
        self.assertIn(self.client.get(path).status_code, [401,403])
        status = lambda: service.node_status(self.now)[0]
        self.assertEqual(set(status()), {"id", "tier", "country", "phase"})
        self.assertEqual(status()["phase"], "awaiting_lease")
        lease = self.lease()
        self.assertEqual(status()["phase"], "awaiting_ack")
        self.ack(lease)
        self.assertEqual(status()["phase"], "confirmed")
        url = "/v1/vpn/devices/" + self.create()["id"] + "/activate"
        self.assertEqual(self.client.post(url).status_code, 202)
        self.assertEqual(status()["phase"], "revision_changed")
        self.now += 601
        self.assertEqual(status()["phase"], "expired")
        self.assertEqual(self.client.post(url).status_code, 503)

    def test_native_pairing_proof_browser_owner_and_node_ack(self):
        native = self.client_for(None)
        other = self.client_for(OTHER)
        pairing, proof, token = self.start_pairing(native)
        config = pairing.json()
        approval = {"code": config["code"].lower()}
        self.assertEqual(config["verification_url"], ORIGIN + "/#vpn-pairing")
        self.assertEqual(config["expires_in"], PAIRING_TTL)
        self.assertEqual(pairing.headers["cache-control"], "no-store")
        self.assertNotIn(proof, pairing.text)
        self.assertNotIn(token, pairing.text)
        headers = {"Authorization": f"Bearer {token}"}
        path = "/v1/vpn/native/subscription"
        exchange_path = "/v1/vpn/pairings/exchange"
        self.assertEqual(native.get(path, headers=headers).status_code, 401)
        self.assertEqual(native.post(exchange_path, json={"proof": token}).status_code, 404)
        pending = native.post(exchange_path, json={"proof": proof})
        self.assertEqual(pending.status_code, 202)
        self.assertEqual(pending.json(), {"state": "awaiting_approval"})
        self.assertEqual(pending.headers["retry-after"], str(POLL_INTERVAL))
        self.assertEqual(native.post("/v1/vpn/pairings/inspect", json=approval).status_code, 401)
        self.assertEqual(native.post("/v1/vpn/pairings/approve", json=approval).status_code, 401)
        self.assertEqual(self.client.post("/v1/vpn/pairings/approve", json=approval, headers={
            "Origin": "https://different.example", "Sec-Fetch-Site": "same-site",
        }).status_code, 403)
        preview = self.client.post("/v1/vpn/pairings/inspect", json=approval)
        self.assertEqual(preview.json(), {"name": "Pairing phone <test>", "platform": "android", "telegram_id": USER})
        self.assertEqual(self.client.post("/v1/vpn/pairings/approve", json=approval).status_code, 204)
        self.assertEqual(other.post("/v1/vpn/pairings/approve", json=approval).status_code, 404)
        self.assertEqual(other.post("/v1/vpn/pairings/inspect", json=approval).status_code, 404)

        def finish(_):
            with TestClient(self.app, base_url=ORIGIN) as client:
                return client.post(exchange_path, json={"proof": proof})

        with ThreadPoolExecutor(max_workers=4) as executor:
            exchanges = list(executor.map(finish, range(4)))
        self.assertEqual(sorted(response.status_code for response in exchanges), [200, 404, 404, 404])
        claimed = next(response.json() for response in exchanges if response.status_code == 200)
        self.assertEqual(set(claimed), {"device_id", "state", "expires_at"})
        self.assertEqual(claimed["state"], "pending")
        device_id = claimed["device_id"]
        devices = self.client.get("/v1/vpn/devices").json()["devices"]
        self.assertEqual([device["id"] for device in devices], [device_id])
        self.assertEqual(devices[0]["native_subscription_expires_at"], claimed["expires_at"])
        self.assertFalse(devices[0]["has_subscription_link"])
        self.assertEqual(other.get("/v1/vpn/devices").json()["devices"], [])
        self.assertEqual(other.delete(f"/v1/vpn/devices/{device_id}").status_code, 404)
        self.assertEqual(native.get(path, headers=headers).status_code, 503)
        self.assertEqual(native.get(f"/v1/vpn/sub/{token}").status_code, 401)
        self.assertEqual(native.get(path, headers={"Authorization": f"Bearer {proof}"}).status_code, 401)
        lease = self.lease()
        self.assertEqual(self.ack(lease).status_code, 200)
        manifest = native.get(path, headers=headers)
        self.assertEqual(manifest.status_code, 200, manifest.text)
        self.assertEqual(manifest.headers["cache-control"], "no-store")
        self.assertEqual(manifest.json()["expires_at"], claimed["expires_at"])
        server = manifest.json()["servers"][0]
        self.assertEqual(server["uuid"], lease["clients"][0]["id"])
        self.assertEqual(server["transport"], "vless_reality")
        self.assertEqual(server["flow"], "xtls-rprx-vision")
        self.assertNotIn("uri", server)
        self.assertNotIn("token_digest", server)
        self.now += 1
        web_link = self.link(device_id)
        self.assertGreater(web_link["expires_at"], claimed["expires_at"])
        self.assertEqual(native.get(path, headers=headers).json()["expires_at"], claimed["expires_at"])
        self.assertTrue(self.client.get("/v1/vpn/devices").json()["devices"][0]["has_subscription_link"])
        self.assertEqual(self.client.post("/v1/logout").status_code, 200)
        self.assertEqual(native.get(path, headers=headers).status_code, 200)
        self.assertEqual(native.delete(path, headers=headers).status_code, 202)
        self.assertEqual(native.get(path, headers=headers).status_code, 401)
        self.assertEqual(self.lease()["clients"], [])

    def test_native_pairing_rolls_back_quota_and_web_revocation_waits_for_ack(self):
        native = self.client_for(None)
        occupied = self.create()
        pairing, proof, token = self.start_pairing(native, platform="windows")
        approval = {"code": pairing.json()["code"]}
        self.assertEqual(self.client.post("/v1/vpn/pairings/approve", json=approval).status_code, 204)
        exchange = "/v1/vpn/pairings/exchange"
        body = {"proof": proof}
        self.assertEqual(native.post(exchange, json=body).status_code, 409)
        self.assertEqual(len(self.client.get("/v1/vpn/devices").json()["devices"]), 1)
        self.assertEqual(self.client.delete(f"/v1/vpn/devices/{occupied['id']}").status_code, 202)
        registered = native.post(exchange, json=body)
        self.assertEqual(registered.status_code, 200, registered.text)
        device_id = registered.json()["device_id"]
        self.assertEqual(self.ack(self.lease()).status_code, 200)
        self.assertEqual(self.client.delete(f"/v1/vpn/devices/{device_id}").status_code, 202)
        self.assertEqual(native.get("/v1/vpn/native/subscription", headers={
            "Authorization": f"Bearer {token}",
        }).status_code, 401)
        devices = self.client.get("/v1/vpn/devices").json()["devices"]
        self.assertEqual(next(row["state"] for row in devices if row["id"] == device_id), "revocation_pending")
        self.assertEqual(self.ack(self.lease()).status_code, 200)
        devices = self.client.get("/v1/vpn/devices").json()["devices"]
        self.assertEqual(next(row["state"] for row in devices if row["id"] == device_id), "revoked")

    def test_native_pairing_logout_expiration_rate_and_redacted_validation(self):
        native = self.client_for(None)
        pairing, proof, token = self.start_pairing(native)
        approval = {"code": pairing.json()["code"]}
        self.assertEqual(self.client.post("/v1/vpn/pairings/approve", json=approval).status_code, 204)
        self.assertEqual(self.client.post("/v1/logout").status_code, 200)
        self.assertEqual(native.post("/v1/vpn/pairings/exchange", json={"proof": proof}).status_code, 404)
        self.assertEqual(native.get("/v1/vpn/native/subscription", headers={
            "Authorization": f"Bearer {token}",
        }).status_code, 401)
        self.client = self.client_for(USER)
        for _ in range(MAX_PENDING_PER_PEER):
            pairing, proof, _ = self.start_pairing(native)
        blocked, _, _ = self.start_pairing(native, expected=429)
        self.assertEqual(blocked.headers["retry-after"], str(PAIRING_TTL))
        code = pairing.json()["code"]
        self.now += PAIRING_TTL
        self.assertEqual(self.client.post("/v1/vpn/pairings/approve", json={"code": code}).status_code, 404)
        self.assertEqual(native.post("/v1/vpn/pairings/exchange", json={"proof": proof}).status_code, 404)
        self.start_pairing(native)
        invalid = native.post("/v1/vpn/pairings/exchange", json={"proof": "not-valid-sensitive-proof"})
        self.assertEqual(invalid.status_code, 422)
        self.assertNotIn("not-valid-sensitive-proof", invalid.text)

    def cancel_pairing(self, native, proof, expected=202):
        response = native.post("/v1/vpn/pairings/cancel", json={"proof": proof})
        self.assertEqual(response.status_code, expected, response.text)
        if expected == 202:
            self.assertEqual(response.json(), {"state": "canceled"})
            self.assertNotIn(proof, response.text)
        return response

    def test_cancel_pending_pairing_invalidates_approval_without_touching_other_access(self):
        native = self.client_for(None)
        original = self.create()
        original_link = self.link(original["id"])["url"]
        self.assertEqual(self.ack(self.lease()).status_code, 200)
        pairing, proof, token = self.start_pairing(native)
        self.cancel_pairing(native, proof)
        self.cancel_pairing(native, proof)
        for action in ("inspect", "approve"):
            self.assertEqual(self.client.post("/v1/vpn/pairings/" + action,
                                             json={"code": pairing.json()["code"]}).status_code, 404)
        self.assertEqual(native.post("/v1/vpn/pairings/exchange", json={"proof": proof}).status_code, 404)
        self.assertEqual(native.get("/v1/vpn/native/subscription", headers={
            "Authorization": "Bearer " + token,
        }).status_code, 401)
        self.assertEqual(self.client.get(original_link).status_code, 200)
        self.assertEqual([row["id"] for row in self.client.get("/v1/vpn/devices").json()["devices"]],
                         [original["id"]])
        # Neither the proof nor the native token is persisted in clear text.
        with self.store.transaction() as db:
            rows = str([tuple(row) for row in db.execute("SELECT * FROM vpn_pairing_outcomes")])
        self.assertNotIn(proof, rows)
        self.assertNotIn(token, rows)

    def test_cancel_after_lost_exchange_revokes_only_its_profile_and_waits_for_node_ack(self):
        native = self.client_for(None)
        self.premium()
        original = self.create()
        original_link = self.link(original["id"])["url"]
        pairing, proof, token = self.start_pairing(native)
        self.assertEqual(self.client.post("/v1/vpn/pairings/approve", json={
            "code": pairing.json()["code"],
        }).status_code, 204)
        completed = native.post("/v1/vpn/pairings/exchange", json={"proof": proof})
        self.assertEqual(completed.status_code, 200, completed.text)
        canceled_id = completed.json()["device_id"]
        active = self.lease()
        self.assertEqual(len(active["clients"]), 2)
        self.assertEqual(self.ack(active).status_code, 200)
        native_path = "/v1/vpn/native/subscription"
        auth = {"Authorization": "Bearer " + token}
        self.assertEqual(native.get(native_path, headers=auth).status_code, 200)
        self.cancel_pairing(native, proof)
        self.cancel_pairing(native, proof)
        self.assertEqual(native.get(native_path, headers=auth).status_code, 401)
        devices = {row["id"]: row for row in self.client.get("/v1/vpn/devices").json()["devices"]}
        self.assertEqual(devices[canceled_id]["state"], "revocation_pending")
        replacement = self.lease()
        self.assertEqual(len(replacement["clients"]), 1)
        self.assertEqual(self.ack(replacement).status_code, 200)
        self.assertEqual(self.client.get(original_link).status_code, 200)
        devices = {row["id"]: row for row in self.client.get("/v1/vpn/devices").json()["devices"]}
        self.assertEqual(devices[canceled_id]["state"], "revoked")
        self.assertEqual(devices[original["id"]]["state"], "ready")

    def test_cancel_and_exchange_serialize_without_leaving_active_access(self):
        native = self.client_for(None)
        pairing, proof, token = self.start_pairing(native)
        self.assertEqual(self.client.post("/v1/vpn/pairings/approve", json={
            "code": pairing.json()["code"],
        }).status_code, 204)
        barrier = threading.Barrier(2)

        def call(action):
            with TestClient(self.app, base_url=ORIGIN) as concurrent:
                barrier.wait(timeout=5)
                return concurrent.post("/v1/vpn/pairings/" + action, json={"proof": proof})

        with ThreadPoolExecutor(max_workers=2) as executor:
            exchange, canceled = list(executor.map(call, ("exchange", "cancel")))
        self.assertIn(exchange.status_code, (200, 404), exchange.text)
        self.assertEqual(canceled.status_code, 202, canceled.text)
        self.assertEqual(native.post("/v1/vpn/pairings/exchange", json={"proof": proof}).status_code, 404)
        self.assertEqual(native.get("/v1/vpn/native/subscription", headers={
            "Authorization": "Bearer " + token,
        }).status_code, 401)
        self.assertEqual(self.lease()["clients"], [])
        with self.store.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM vpn_access_devices WHERE revoked_at IS NULL").fetchone()[0], 0)

    def test_cancel_before_start_prevents_a_delayed_request_and_is_bounded(self):
        native = self.client_for(None)
        proof, token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        self.cancel_pairing(native, proof)
        start = {"name": "Late request", "platform": "windows", "proof_digest": digest(proof),
                 "token_digest": digest(token)}
        self.assertEqual(native.post("/v1/vpn/pairings", json=start).status_code, 409)
        for _ in range(MAX_PENDING_PER_PEER - 1):
            self.cancel_pairing(native, secrets.token_urlsafe(32))
        blocked = self.cancel_pairing(native, secrets.token_urlsafe(32), expected=429)
        self.assertEqual(blocked.headers["retry-after"], str(CANCEL_RECOVERY_TTL))
        self.cancel_pairing(native, proof)  # Known cancellations work even at capacity.
        with self.store.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM vpn_pairing_outcomes").fetchone()[0], MAX_PENDING_PER_PEER)
        self.now += CANCEL_RECOVERY_TTL
        self.start_pairing(native)
        with self.store.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM vpn_pairing_outcomes").fetchone()[0], 0)

    def test_pending_cancel_is_allowed_at_capacity_and_does_not_free_unlimited_slots(self):
        native = self.client_for(None)
        attempts = [self.start_pairing(native) for _ in range(MAX_PENDING_PER_PEER)]
        for _, proof, _ in attempts:
            self.cancel_pairing(native, proof)
        self.start_pairing(native, expected=429)
        with self.store.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM vpn_pairings").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM vpn_pairing_outcomes").fetchone()[0], MAX_PENDING_PER_PEER)

    def test_late_cancellation_uses_native_revoke_after_receipt_expiry(self):
        native = self.client_for(None)
        pairing, proof, token = self.start_pairing(native)
        self.assertEqual(self.client.post("/v1/vpn/pairings/approve", json={
            "code": pairing.json()["code"],
        }).status_code, 204)
        self.assertEqual(native.post("/v1/vpn/pairings/exchange", json={"proof": proof}).status_code, 200)
        self.now += CANCEL_RECOVERY_TTL
        self.cancel_pairing(native, proof)
        auth = {"Authorization": "Bearer " + token}
        self.assertEqual(native.delete("/v1/vpn/native/subscription", headers=auth).status_code, 202)
        self.assertEqual(native.get("/v1/vpn/native/subscription", headers=auth).status_code, 401)
        self.assertEqual(self.lease()["clients"], [])
        invalid = native.post("/v1/vpn/pairings/cancel", json={"proof": "sensitive-invalid-proof"})
        self.assertEqual(invalid.status_code, 422)
        self.assertNotIn("sensitive-invalid-proof", invalid.text)
        self.assertEqual(native.post("/v1/vpn/pairings/cancel", json={"proof": proof},
                                     headers={"Origin": "https://unrelated.example"}).status_code, 403)

    def test_configuration_is_off_by_default_and_legacy_catalog_is_unchanged(self):
        client = self.client_for(USER, self.new_app(ARIGRAM_VPN_ACCESS_NODES="[]", ARIGRAM_VPN_CREDENTIAL_KEY=""))
        self.assertEqual(client.get("/v1/vpn/devices").status_code, 503)
        self.assertEqual(client.post("/v1/vpn/devices", json={"name": "Phone", "platform": "android"}).status_code, 503)
        self.assertEqual(self.client.get("/v1/vpn/catalog").json(), {"servers": []})

    def test_login_owner_isolation_and_strict_device_fields(self):
        anon = self.client_for(None)
        self.assertEqual(anon.get("/v1/vpn/devices").status_code, 401)
        self.assertEqual(anon.post("/v1/vpn/devices", json={"name": "Phone", "platform": "android"}).status_code, 401)
        for body in ({"name": " ", "platform": "android"}, {"name": "a" * 65, "platform": "windows"},
                     {"name": "Phone\nextra", "platform": "android"}, {"name": "Phone", "platform": "ios"},
                     {"name": "Phone", "platform": "android", "telegram_id": OTHER}):
            self.assertEqual(self.client.post("/v1/vpn/devices", json=body).status_code, 422)
        device = self.create()
        other = self.client_for(OTHER)
        self.assertEqual(other.get("/v1/vpn/devices").json()["devices"], [])
        self.assertEqual(other.post(f"/v1/vpn/devices/{device['id']}/subscription-link").status_code, 404)
        self.assertEqual(other.delete(f"/v1/vpn/devices/{device['id']}").status_code, 404)
        self.assertEqual(len(self.client.get("/v1/vpn/devices").json()["devices"]), 1)

    def test_device_rename_is_owner_only_and_preserves_the_active_subscription(self):
        device = self.create()
        path = f"/v1/vpn/devices/{device['id']}"
        link = self.link(device["id"])["url"]
        lease = self.lease()
        self.assertEqual(self.ack(lease).status_code, 200)
        before = self.client.get(link).text
        self.assertEqual(self.client_for(None).patch(path, json={"name": "New"}).status_code, 401)
        self.assertEqual(self.client_for(OTHER).patch(path, json={"name": "New"}).status_code, 404)
        self.assertEqual(self.client.patch(path, json={"name": "New"}, headers={
            "Origin": "https://different.example",
        }).status_code, 403)
        self.assertEqual(self.client.patch(path, json={"name": "\n"}).status_code, 422)
        self.assertEqual(self.client.patch(path, json={"name": "New", "platform": "windows"}).status_code, 422)
        renamed = self.client.patch(path, json={"name": "  Мой телефон  "})
        self.assertEqual(renamed.json(), {"id": device["id"], "name": "Мой телефон"})
        current = self.client.get("/v1/vpn/devices").json()["devices"][0]
        self.assertEqual(current["name"], "Мой телефон")
        self.assertEqual(current["state"], "ready")
        self.assertEqual(self.lease()["revision"], lease["revision"])
        self.assertEqual(self.client.get(link).text, before)
        self.assertEqual(self.client.delete(path).status_code, 202)
        self.assertEqual(self.client.patch(path, json={"name": "Old phone"}).status_code, 404)

    def test_free_quota_is_atomic_and_premium_and_founder_have_separate_limits(self):
        def create_one(_):
            return self.client.post("/v1/vpn/devices", json={"name": "Phone", "platform": "android"}).status_code
        with ThreadPoolExecutor(max_workers=4) as executor:
            codes = list(executor.map(create_one, range(4)))
        self.assertEqual(sorted(codes), [201, 409, 409, 409])
        self.premium()
        self.assertEqual(self.client.get("/v1/vpn/devices").json()["limit"], 3)
        self.create(name="Second")
        self.create(name="Third")
        self.assertEqual(create_one(None), 409)
        founder = self.client_for(FOUNDER)
        for index in range(5):
            self.create(founder, f"Founder device {index}")
        self.assertIsNone(founder.get("/v1/vpn/devices").json()["limit"])
        self.assertEqual(founder.post("/v1/vpn/devices", json={"name": "Sixth", "platform": "other"}).status_code, 201)
        devices = founder.get("/v1/vpn/devices").json()["devices"]
        self.assertEqual(len(devices), 6)
        self.assertTrue(all(d["can_issue_link"] for d in devices))
        self.assertEqual(self.client.get("/v1/vpn/devices").json()["limit"], 3)
        self.assertEqual(founder.post("/v1/vpn/devices", json={
            "name": "Invalid", "platform": "other", "role": "FOUNDER"
        }).status_code, 422)

    def test_refund_quota_and_premium_founder_restoration_preserve_link_expiry(self):
        def pay(label):
            payload = create_order(self.store, USER, 100, self.now)
            self.assertTrue(authorize_checkout(self.store, USER, payload, 100, "XTR", label, self.now))
            record_payment(self.store, USER, payload, 100, "XTR", label, self.now)
            return payload

        def confirm_nodes():
            for node_id in NODE_TOKENS:
                self.assertEqual(self.ack(self.lease(node_id)).status_code, 200)

        first = pay("initial-payment")
        devices, expiries = [], []
        for index in range(3):
            self.now += 1
            devices.append(self.create(name=f"Paid device {index}"))
            expiries.append(self.link(devices[-1]["id"])["expires_at"])
        confirm_nodes()
        self.assertEqual([row["state"] for row in self.client.get("/v1/vpn/devices").json()["devices"]], ["ready"] * 3)

        record_payment(self.store, USER, first, 100, "XTR", "initial-payment", self.now, refund=True)
        confirm_nodes()
        downgraded = self.client.get("/v1/vpn/devices").json()
        self.assertEqual(downgraded["limit"], 1)
        self.assertEqual([row["state"] for row in downgraded["devices"]], ["ready", "quota_limited", "quota_limited"])
        self.assertEqual([row["can_issue_link"] for row in downgraded["devices"]], [True, False, False])
        with self.store.transaction(write=True) as db:
            db.execute("UPDATE vpn_access_subscriptions SET expires_at = ? WHERE device_id = ?", (self.now, devices[-1]["id"]))
        expiries[-1] = self.now
        self.assertEqual(self.client.get("/v1/vpn/devices").json()["devices"][-1]["state"], "expired")
        self.assertFalse(self.client.get("/v1/vpn/devices").json()["devices"][-1]["can_issue_link"])

        renewal = pay("renewal-payment")
        restored = self.client.get("/v1/vpn/devices").json()
        self.assertEqual(restored["limit"], 3)
        self.assertEqual([row["state"] for row in restored["devices"]], ["pending", "pending", "expired"])
        self.assertTrue(all(row["can_issue_link"] for row in restored["devices"]))
        self.assertEqual([row["subscription_expires_at"] for row in restored["devices"]], expiries)
        confirm_nodes()
        self.assertEqual([row["state"] for row in self.client.get("/v1/vpn/devices").json()["devices"]], ["ready", "ready", "expired"])

        record_payment(self.store, USER, renewal, 100, "XTR", "renewal-payment", self.now, refund=True)
        confirm_nodes()
        self.assertEqual(self.client.get("/v1/vpn/devices").json()["devices"][1]["state"], "quota_limited")
        self.client = self.client_for(USER, self.new_app(ARIGRAM_FOUNDER_TELEGRAM_ID=str(USER)))
        founder = self.client.get("/v1/vpn/devices").json()
        self.assertIsNone(founder["limit"])
        self.assertEqual([row["state"] for row in founder["devices"]], ["pending", "pending", "expired"])
        self.assertEqual([row["subscription_expires_at"] for row in founder["devices"]], expiries)
        confirm_nodes()
        self.assertEqual([row["state"] for row in self.client.get("/v1/vpn/devices").json()["devices"]], ["ready", "ready", "expired"])

    def test_plan_unavailable_restores_after_upgrade_and_expiry_keeps_priority(self):
        self.client = self.client_for(USER, self.new_app(ARIGRAM_VPN_ACCESS_NODES=json.dumps([self.nodes[1]])))
        device = self.create()
        self.assertEqual(device["state"], "plan_unavailable")
        self.assertFalse(device["can_issue_link"])
        self.assertEqual(self.client.post(f"/v1/vpn/devices/{device['id']}/subscription-link").status_code, 503)
        self.premium()
        upgraded = self.client.get("/v1/vpn/devices").json()["devices"][0]
        self.assertEqual(upgraded["state"], "pending")
        self.assertTrue(upgraded["can_issue_link"])
        link = self.link(device["id"])
        self.assertEqual(self.ack(self.lease("premium-eu")).status_code, 200)
        self.assertEqual(self.client.get("/v1/vpn/devices").json()["devices"][0]["state"], "ready")
        self.now += 86400
        self.client = self.client_for(USER, self.new_app(ARIGRAM_VPN_ACCESS_NODES=json.dumps([self.nodes[1]])))
        unavailable = self.client.get("/v1/vpn/devices").json()["devices"][0]
        self.assertEqual(unavailable["state"], "plan_unavailable")
        self.assertFalse(unavailable["can_issue_link"])
        self.assertEqual(unavailable["subscription_expires_at"], link["expires_at"])
        self.now = link["expires_at"]
        self.client = self.client_for(USER, self.new_app(ARIGRAM_VPN_ACCESS_NODES=json.dumps([self.nodes[1]])))
        expired = self.client.get("/v1/vpn/devices").json()["devices"][0]
        self.assertEqual(expired["state"], "expired")
        self.assertFalse(expired["can_issue_link"])

    def test_pending_subscription_waits_for_ack_and_serializes_correct_uri(self):
        device = self.create()
        self.assertEqual(device["state"], "pending")
        self.assertEqual(self.lease()["clients"], [])
        link = self.link(device["id"])
        self.assertEqual(link["state"], "pending")
        self.assertEqual(link["expires_at"], self.now + GRANT_SECONDS)
        self.assertEqual(self.client.get(link["url"]).status_code, 503)
        lease = self.lease()
        self.assertEqual(set(lease), {"version", "node_id", "configuration_digest", "lease_id", "revision", "issued_at", "expires_at", "clients"})
        self.assertRegex(lease["lease_id"], r"^[a-f0-9]{32}$")
        self.assertEqual(lease["issued_at"], self.now)
        self.assertEqual(lease["expires_at"], self.now + LEASE_SECONDS)
        self.assertEqual(lease["configuration_digest"], configuration_digest(VlessNode(**self.nodes[0])))
        self.assertEqual(len(lease["clients"]), 1)
        self.assertEqual(uuid.UUID(lease["clients"][0]["id"]).version, 4)
        self.assertEqual(set(lease["clients"][0]), {"id", "flow"})
        self.assertEqual(self.lease("premium-eu")["clients"], [])
        self.assertEqual(self.ack(lease).status_code, 200)
        result = self.client.get(link["url"])
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.headers["cache-control"], "no-store")
        self.assertEqual(result.headers["profile-title"], "base64:QXJpVlBO")
        self.assertEqual(result.headers["profile-update-interval"], "1")
        self.assertNotIn("subscription-userinfo", result.headers)
        self.assertEqual(result.headers["x-arivpn-expires-at"], str(link["expires_at"]))
        plain = self.client.get(link["url"], params={"format": "plain"})
        self.assertEqual(plain.status_code, 200)
        self.assertEqual(plain.text.encode(), base64.b64decode(result.text, validate=True))
        self.assertEqual(plain.headers["cache-control"], "no-store")
        self.assertEqual(plain.headers["x-arivpn-expires-at"], str(link["expires_at"]))
        self.assertNotIn("subscription-userinfo", plain.headers)
        uri = base64.b64decode(result.text, validate=True).decode().strip()
        parsed = urlsplit(uri)
        self.assertEqual((parsed.scheme, parsed.hostname, parsed.port), ("vless", "vpn.example", 443))
        self.assertEqual(parsed.username, lease["clients"][0]["id"])
        self.assertEqual(unquote(parsed.fragment), self.nodes[0]["name"])
        self.assertEqual(parse_qs(parsed.query), {
            "type": ["tcp"], "security": ["reality"], "pbk": [self.nodes[0]["public_key"]],
            "sni": ["target.example"], "sid": ["aabbccdd"], "fp": ["chrome"],
            "flow": ["xtls-rprx-vision"], "encryption": ["none"],
        })
        structured = self.client.get(link["url"], params={"format": "arigram"}).json()
        self.assertEqual(set(structured), {"version", "title", "expires_at", "servers"})
        self.assertEqual(structured["servers"][0]["uri"], uri)
        self.assertEqual(structured["servers"][0]["transport"], "vless_reality")
        orbit = self.client.get(link["url"], params={"format": "arigram"}, headers={"Accept": ORBIT_ACCEPT}).json()
        self.assertEqual(orbit["version"], 2)
        self.assertEqual(orbit["servers"][0]["checks"], {})
        self.assertEqual(orbit["servers"][0]["checks_until"], 0)
        report = self.path.with_name("network-checks.json")
        observation = {"node_id": "free-eu", "revision": lease["configuration_digest"], "network": "wifi",
                       "scenario": "youtube", "observed_at": self.now - 1, "passed": True}
        report.write_text(json.dumps([
            observation,
            {**observation, "scenario": "chatgpt"},
            {**observation, "scenario": "tiktok"},
            {**observation, "scenario": "discord", "passed": False},
            {**observation, "network": "t2_mobile", "scenario": "telegram"},
            {**observation, "network": "t2_mobile", "scenario": "gaming", "observed_at": self.now - MAX_AGE},
            {**observation, "network": "t2_mobile", "scenario": "fast", "revision": "0" * 64},
            {**observation, "network": "mts_mobile"},
            {**observation, "network": "mts_mobile", "observed_at": self.now, "passed": False},
        ]))
        checked = self.client_for(USER, self.new_app(ARIVPN_NETWORK_CHECKS_FILE=str(report)))
        qualified = checked.get(link["url"], params={"format": "arigram"}, headers={"Accept": ORBIT_ACCEPT})
        self.assertEqual(qualified.status_code, 200)
        self.assertEqual(qualified.json()["servers"][0]["checks"], {"wifi": ["youtube"]})
        services = checked.get(link["url"], params={"format": "arigram"}, headers={"Accept": SERVICES_ACCEPT})
        self.assertEqual(services.status_code, 200)
        self.assertEqual(services.json()["version"], 3)
        self.assertEqual(services.json()["servers"][0]["checks"], {"wifi": ["chatgpt", "tiktok", "youtube"], "t2_mobile": ["telegram"]})
        self.assertEqual(qualified.json()["servers"][0]["checks_until"], self.now - 1 + MAX_AGE)
        self.assertEqual(checked.get(link["url"], params={"format": "arigram"}).json(), structured)
        self.assertEqual(checked.get(link["url"], headers={"Accept": ORBIT_ACCEPT}).text, result.text)
        self.assertEqual(self.client.get(link["url"], params={"format": "html"}).status_code, 422)
        self.assertEqual(self.client.get("/v1/vpn/devices").json()["devices"][0]["state"], "ready")

    def test_games_require_independent_fresh_results_for_the_current_node_and_network(self):
        link = self.link(self.create()["id"])
        lease = self.lease()
        self.assertEqual(self.ack(lease).status_code, 200)
        report = self.path.with_name("games.json")
        base = {"node_id": "free-eu", "revision": lease["configuration_digest"], "network": "wifi",
                "scenario": "minecraft", "observed_at": self.now - 2, "passed": True}
        report.write_text(json.dumps([
            base,
            {**base, "network": "mts_mobile", "scenario": "microsoft"},
            {**base, "scenario": "streaming"},
            {**base, "network": "t2_mobile", "scenario": "streaming", "passed": False},
            {**base, "scenario": "microsoft", "passed": False},
            {**base, "network": "yota_mobile", "observed_at": self.now - MAX_AGE},
            {**base, "network": "t2_mobile", "revision": "0"*64},
            {**base, "network": "beeline_mobile", "observed_at": self.now + 1},
            {**base, "network": "megafon_mobile", "scenario": "gaming"},
            {**base, "network": "other_mobile"},
            {**base, "network": "other_mobile", "passed": False},
            {**base, "scenario": "discord"},
        ]))
        client = self.client_for(USER, self.new_app(ARIVPN_NETWORK_CHECKS_FILE=str(report)))
        def get(accept):
            return client.get(link["url"], params={"format": "arigram"}, headers={"Accept": accept}).json()
        current = get(", ".join((GAMES_ACCEPT, SERVICES_ACCEPT, ORBIT_ACCEPT, "application/json")))
        self.assertEqual(current["version"], 4)
        self.assertEqual(current, get(GAMES_ACCEPT))
        streaming = get(STREAM_ACCEPT)
        self.assertEqual(streaming["version"], 5)
        self.assertEqual(streaming["servers"][0]["checks"]["wifi"], ["discord", "minecraft", "streaming"])
        self.assertNotIn("t2_mobile", streaming["servers"][0]["checks"])
        self.assertEqual(current["servers"][0]["checks"], {
            "wifi": ["discord", "minecraft"], "mts_mobile": ["microsoft"], "megafon_mobile": ["gaming"]})
        self.assertEqual(current["servers"][0]["checks_until"], self.now - 2 + MAX_AGE)
        self.assertEqual(get(SERVICES_ACCEPT)["servers"][0]["checks"],
                         {"wifi": ["discord"], "megafon_mobile": ["gaming"]})
        self.assertEqual(get(ORBIT_ACCEPT)["servers"][0]["checks"], {"megafon_mobile": ["gaming"]})
        self.assertNotIn("checks", get("application/json")["servers"][0])

    def test_node_authorization_ack_bounds_and_csrf_scope(self):
        lease = self.lease()
        path = "/v1/vpn/nodes/free-eu/ack"
        body = {"revision": lease["revision"], "lease_id": lease["lease_id"], "expires_at": lease["expires_at"], "ready": True}
        self.assertEqual(self.client.get("/v1/vpn/nodes/free-eu/lease").status_code, 401)
        self.assertEqual(self.client.post(path, json=body).status_code, 401)
        self.assertEqual(self.client.post(path, json=body, headers={
            "Authorization": "Bearer " + NODE_TOKENS["premium-eu"],
        }).status_code, 401)
        headers = {"Authorization": "Bearer " + NODE_TOKENS["free-eu"]}
        for invalid in (body | {"ready": 1}, body | {"extra": "untrusted"}, body | {"revision": "f" * 65}):
            self.assertEqual(self.client.post(path, json=invalid, headers=headers).status_code, 422)
        self.assertEqual(self.client.post(path, content=b"x" * 65537, headers=headers).status_code, 413)
        self.assertEqual(self.client.post(path, json=body | {"revision": "f" * 64}, headers=headers).status_code, 409)
        self.assertEqual(self.ack(lease).status_code, 200)
        self.assertEqual(self.client.post(path + "/extra", json=body, headers=headers | {
            "Origin": "https://node.example",
        }).status_code, 403)

    def test_metadata_and_storage_do_not_contain_plaintext_credentials_or_tokens(self):
        device = self.create()
        link = self.link(device["id"])
        token = urlsplit(link["url"]).path.rsplit("/", 1)[1]
        lease = self.lease()
        credential = lease["clients"][0]["id"]
        metadata = self.client.get("/v1/vpn/devices").text
        for secret in (credential, token, NODE_TOKENS["free-eu"], self.env["ARIGRAM_VPN_CREDENTIAL_KEY"]):
            self.assertNotIn(secret, metadata)
        self.assertNotIn("token_digest", metadata)
        exported = self.client.get("/v1/privacy/export")
        self.assertEqual(exported.status_code, 200)
        self.assertEqual(exported.json()["vpn_devices"], [{
            "id": device["id"], "name": "My phone", "platform": "android",
            "created_at": self.now, "revoked_at": None, "subscription_expires_at": link["expires_at"],
        }])
        self.assertNotIn(credential, exported.text)
        self.assertNotIn(token, exported.text)
        self.assertNotIn(NODE_TOKENS["free-eu"], exported.text)
        self.assertEqual(self.client_for(OTHER).get("/v1/privacy/export").json()["vpn_devices"], [])
        with self.store.transaction() as db:
            grant = db.execute("SELECT * FROM vpn_access_subscriptions").fetchone()
            self.assertEqual(grant["token_digest"], digest(token))
            ciphertext = db.execute("SELECT ciphertext FROM vpn_access_credentials").fetchone()[0]
            self.assertNotIn(credential.encode(), ciphertext)
            decoded = json.loads(Fernet(self.env["ARIGRAM_VPN_CREDENTIAL_KEY"]).decrypt(ciphertext))
            self.assertEqual(decoded, {"device_id": device["id"], "node_id": "free-eu", "id": credential})
            dump = "\n".join(db.iterdump())
            self.assertNotIn(token, dump)
            self.assertNotIn(credential, dump)
        wrong_key_app = self.new_app(ARIGRAM_VPN_CREDENTIAL_KEY=Fernet.generate_key().decode())
        wrong_key = self.client_for(USER, wrong_key_app)
        result = wrong_key.get("/v1/vpn/nodes/free-eu/lease", headers={"Authorization": "Bearer " + NODE_TOKENS["free-eu"]})
        self.assertEqual(result.status_code, 503)
        self.assertNotIn(credential, result.text)

    def test_reset_profiles_rotates_credentials_only_for_owned_device(self):
        first = self.create()
        original = self.link(first["id"])
        other = self.client_for(OTHER)
        other_link = self.link(self.create(other)["id"], other)
        lease = self.lease()
        self.assertEqual(self.ack(lease).status_code, 200)
        def identity(link):
            response = self.client.get(link["url"], params={"format": "plain"})
            self.assertEqual(response.status_code, 200)
            return urlsplit(response.text.strip()).username
        before, unaffected = identity(original), identity(other_link)
        path = f"/v1/vpn/devices/{first['id']}/reset-profiles"
        self.assertEqual(other.post(path).status_code, 404)
        self.assertEqual(self.client.post(path, headers={"Origin": "https://different.example"}).status_code, 403)
        self.assertEqual(identity(original), before)
        result = self.client.post(path)
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.headers["cache-control"], "no-store")
        self.assertNotIn(before, result.text)
        self.assertEqual(result.json()["state"], "pending")
        self.assertEqual(self.client.get(original["url"]).status_code, 401)
        self.assertEqual(self.client.get(result.json()["url"]).status_code, 503)
        self.assertEqual(self.ack(lease).status_code, 409)
        updated = self.lease()
        self.assertNotIn(before, str(updated["clients"]))
        self.assertEqual(self.ack(updated).status_code, 200)
        self.assertNotEqual(identity(result.json()), before)
        self.assertEqual(identity(other_link), unaffected)

    def test_reset_then_revoke_remembers_outstanding_lease(self):
        device = self.create()["id"]
        self.link(device)
        self.ack(self.lease())
        path = f"/v1/vpn/devices/{device}"
        self.assertEqual(self.client.post(path + "/reset-profiles").status_code, 200)
        self.assertEqual(self.client.delete(path).status_code, 202)
        self.assertEqual(self.client.post(path + "/reset-profiles").status_code, 404)
        self.assertEqual(self.client.get("/v1/vpn/devices").json()["devices"][0]["state"], "revocation_pending")
        self.now += LEASE_SECONDS
        self.assertEqual(self.client.get("/v1/vpn/devices").json()["devices"][0]["state"], "revoked")

    def test_rotation_invalidates_old_url_and_preserves_device_credential(self):
        device = self.create()
        old = self.link(device["id"])
        lease = self.lease()
        self.ack(lease)
        new = self.link(device["id"])
        self.assertNotEqual(old["url"], new["url"])
        self.assertEqual(new["state"], "ready")
        self.assertEqual(self.client.get(old["url"]).status_code, 401)
        self.assertEqual(self.client.get(new["url"]).status_code, 200)
        self.assertEqual(self.lease()["clients"], lease["clients"])
        self.assertEqual(self.lease()["revision"], lease["revision"])

    def test_revocation_invalidates_url_and_waits_for_node_ack_or_lease_expiry(self):
        device = self.create()
        link = self.link(device["id"])
        original = self.lease()
        self.ack(original)
        result = self.client.delete(f"/v1/vpn/devices/{device['id']}")
        self.assertEqual((result.status_code, result.json()), (202, {"state": "revocation_pending"}))
        self.assertEqual(self.client.get(link["url"]).status_code, 401)
        self.assertEqual(self.client.get("/v1/vpn/devices").json()["devices"][0]["state"], "revocation_pending")
        self.assertEqual(self.client.post(f"/v1/vpn/devices/{device['id']}/subscription-link").status_code, 404)
        self.assertEqual(self.ack(original).status_code, 409)
        removal = self.lease()
        self.assertEqual(removal["clients"], [])
        self.assertNotEqual(removal["revision"], original["revision"])
        self.assertEqual(self.ack(removal).status_code, 200)
        self.assertEqual(self.client.get("/v1/vpn/devices").json()["devices"][0]["state"], "revoked")
        next_device = self.create()
        self.link(next_device["id"])
        self.ack(self.lease())
        self.client.delete(f"/v1/vpn/devices/{next_device['id']}")
        self.now += LEASE_SECONDS
        states = {item["id"]: item["state"] for item in self.client.get("/v1/vpn/devices").json()["devices"]}
        self.assertEqual(states[next_device["id"]], "revoked")

    def test_expired_grant_stops_profiles_and_future_leases_and_can_be_renewed(self):
        device = self.create()
        link = self.link(device["id"])
        lease = self.lease()
        self.ack(lease)
        self.now = link["expires_at"]
        self.assertEqual(self.client.get(link["url"]).status_code, 401)
        self.assertEqual(self.lease()["clients"], [])
        self.client = self.client_for(USER)
        self.assertEqual(self.client.get("/v1/vpn/devices").json()["devices"][0]["state"], "expired")
        renewed = self.link(device["id"])
        self.assertEqual(renewed["state"], "pending")
        self.assertEqual(self.client.get(renewed["url"]).status_code, 503)
        self.ack(self.lease())
        self.assertEqual(self.client.get(renewed["url"]).status_code, 200)

    def test_expired_premium_removes_premium_nodes_and_enforces_reduced_device_limit(self):
        self.premium()
        devices = []
        links = []
        for index in range(3):
            self.now += 1
            devices.append(self.create(name=f"Premium {index}"))
            links.append(self.link(devices[-1]["id"]))
        for node_id in NODE_TOKENS:
            before = self.lease(node_id)
            self.assertEqual(len(before["clients"]), 3)
            self.ack(before)
        self.assertEqual(len(self.client.get(links[0]["url"], params={"format": "arigram"}).json()["servers"]), 2)
        self.now += 86400
        self.assertEqual(self.lease("premium-eu")["clients"], [])
        free = self.lease()
        self.assertEqual(len(free["clients"]), 1)
        self.ack(free)
        self.assertEqual(self.client.get(links[0]["url"]).status_code, 200)
        self.assertEqual(self.client.get(links[1]["url"]).status_code, 503)
        self.client = self.client_for(USER)
        self.assertEqual(self.client.post(f"/v1/vpn/devices/{devices[1]['id']}/subscription-link").status_code, 409)

    def test_node_lease_cannot_outlive_grant_or_premium_device_quota(self):
        device = self.create()
        link = self.link(device["id"])
        self.now = link["expires_at"] - 5
        lease = self.lease()
        self.assertEqual(lease["expires_at"], link["expires_at"])
        self.assertEqual(len(lease["clients"]), 1)
        self.now = link["expires_at"]
        self.assertEqual(self.lease()["clients"], [])
        self.client = self.client_for(USER)
        self.premium()
        premium_expires_at = self.now + 86400
        self.link(device["id"])
        for index in range(2):
            self.now += 1
            extra = self.create(name=f"Extra {index}")
            self.link(extra["id"])
        self.now = premium_expires_at - 7
        for node_id in NODE_TOKENS:
            lease = self.lease(node_id)
            self.assertEqual(len(lease["clients"]), 3)
            self.assertEqual(lease["expires_at"], premium_expires_at)

    def test_readiness_requires_ack_of_current_membership_and_unexpired_confirmed_lease(self):
        self.premium()
        first = self.create()
        link = self.link(first["id"])
        initial = self.lease()
        self.ack(initial)
        self.now += 60
        renewed = self.lease()
        self.assertEqual(initial["revision"], renewed["revision"])
        self.assertEqual(self.ack(initial).status_code, 409)
        self.now += 31
        self.assertEqual(self.client.get(link["url"]).status_code, 503)
        self.assertEqual(self.ack(renewed).status_code, 200)
        self.assertEqual(self.client.get(link["url"]).status_code, 200)
        second = self.create(name="Second")
        self.link(second["id"])
        self.assertEqual(self.client.get(link["url"]).status_code, 503)
        self.assertEqual(self.ack(renewed).status_code, 409)
        latest = self.lease()
        self.assertEqual(len(latest["clients"]), 2)
        self.assertEqual(self.ack(latest, ready=False).status_code, 200)
        self.assertEqual(self.client.get(link["url"]).status_code, 503)
        self.ack(latest)
        self.assertEqual(self.client.get(link["url"]).status_code, 200)
        self.now += LEASE_SECONDS
        self.assertEqual(self.ack(latest).status_code, 409)
        self.assertEqual(self.client.get(link["url"]).status_code, 503)

    def test_revocation_remembers_longer_previously_issued_lease_after_lost_shorter_renewal(self):
        device = self.create()
        self.link(device["id"])
        longer = self.lease()
        self.ack(longer)
        other = self.client_for(OTHER)
        extra = self.create(other, "About to expire")
        self.link(extra["id"], other)
        with self.store.transaction(write=True) as db:
            db.execute("UPDATE vpn_access_subscriptions SET expires_at = ? WHERE device_id = ?",
                       (self.now + 10, extra["id"]))
        shorter = self.lease()
        self.assertLess(shorter["expires_at"], longer["expires_at"])
        # The shorter response is lost; the node can still be running the old
        # acknowledged configuration until the longer deadline.
        self.client.delete(f"/v1/vpn/devices/{device['id']}")
        self.now = shorter["expires_at"] + 1
        records = self.client.get("/v1/vpn/devices").json()["devices"]
        self.assertEqual(records[0]["state"], "revocation_pending")
        self.now = longer["expires_at"]
        self.assertEqual(self.client.get("/v1/vpn/devices").json()["devices"][0]["state"], "revoked")

    def test_old_empty_membership_ack_cannot_reappear_after_a_lost_client_ack(self):
        initial_empty = self.lease()
        self.ack(initial_empty)
        device = self.create()
        self.link(device["id"])
        occupied = self.lease()
        self.assertNotEqual(occupied["revision"], initial_empty["revision"])
        # The node applied the occupied lease, but its ACK was lost. Revoking
        # the only device returns to the initial empty membership hash.
        self.client.delete(f"/v1/vpn/devices/{device['id']}")
        self.now += 1
        empty_again = self.lease()
        self.assertEqual(empty_again["revision"], initial_empty["revision"])
        self.assertEqual(self.client.get("/v1/vpn/devices").json()["devices"][0]["state"], "revocation_pending")
        self.assertEqual(self.ack(initial_empty).status_code, 409)
        self.ack(empty_again)
        self.assertEqual(self.client.get("/v1/vpn/devices").json()["devices"][0]["state"], "revoked")

    def test_old_ack_is_rejected_when_membership_and_capped_expiry_both_return_to_old_values(self):
        first = self.create()
        self.link(first["id"])
        with self.store.transaction(write=True) as db:
            db.execute("UPDATE vpn_access_subscriptions SET expires_at = ? WHERE device_id = ?",
                       (self.now + 50, first["id"]))
        original = self.lease()
        self.ack(original)
        self.now += 1
        other = self.client_for(OTHER)
        second = self.create(other)
        self.link(second["id"], other)
        self.lease()  # Applied by the node, but its ACK is lost.
        other.delete(f"/v1/vpn/devices/{second['id']}")
        self.now += 1
        current = self.lease()
        self.assertEqual(current["revision"], original["revision"])
        self.assertEqual(current["expires_at"], original["expires_at"])
        self.assertNotEqual(current["lease_id"], original["lease_id"])
        self.assertEqual(self.ack(original).status_code, 409)
        self.assertEqual(other.get("/v1/vpn/devices").json()["devices"][0]["state"], "revocation_pending")
        self.assertEqual(self.ack(current).status_code, 200)
        self.assertEqual(other.get("/v1/vpn/devices").json()["devices"][0]["state"], "revoked")

    def test_changed_node_transport_invalidates_ack_but_display_name_does_not(self):
        device = self.create()
        link = self.link(device["id"])
        original = self.lease()
        self.ack(original)
        renamed_nodes = [self.nodes[0] | {"name": "New display name"}, self.nodes[1]]
        renamed = self.client_for(USER, self.new_app(ARIGRAM_VPN_ACCESS_NODES=json.dumps(renamed_nodes)))
        self.assertEqual(renamed.get(link["url"]).status_code, 200)
        changed_nodes = [self.nodes[0] | {"server_name": "other.example"}, self.nodes[1]]
        changed = self.client_for(USER, self.new_app(ARIGRAM_VPN_ACCESS_NODES=json.dumps(changed_nodes)))
        self.assertEqual(changed.get(link["url"]).status_code, 503)
        latest = self.lease(client=changed)
        self.assertNotEqual(latest["configuration_digest"], original["configuration_digest"])
        self.assertNotEqual(latest["revision"], original["revision"])

    def test_invalid_configuration_fails_without_echoing_credentials(self):
        examples = [
            [node(port=True)], [node(port=65536)], [node(host="bad.example/path")],
            [node(host="fe80::1%eth0")], [node(server_name="127.0.0.1")],
            [node(public_key="A" * 43)], [node(short_id="abc")], [node(short_id="AB")],
            [node(token_digest="SECRET")], [node(private_key="SECRET")],
            [self.nodes[0] | {"name": "Node\u202ehidden"}],
            [self.nodes[0] | {"name": "\U0001f600" * 41}],
            [node(), node()], {"nodes": [node()]},
        ]
        for nodes in examples:
            with self.subTest(nodes=repr(nodes)[:80]), self.assertRaises(ValueError) as error:
                self.new_app(ARIGRAM_VPN_ACCESS_NODES=json.dumps(nodes))
            self.assertNotIn("SECRET", str(error.exception))
        for overrides in ({"ARIGRAM_VPN_CREDENTIAL_KEY": "SECRET"},
                          {"ARIGRAM_VPN_CREDENTIAL_KEY": ""}, {"ARIGRAM_PUBLIC_ORIGIN": "http://example.com"}):
            with self.assertRaises(ValueError) as error:
                self.new_app(**overrides)
            self.assertNotIn("SECRET", str(error.exception))


if __name__ == "__main__":
    unittest.main()
