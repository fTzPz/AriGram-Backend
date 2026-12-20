import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from arigram.main import create_app, SESSION
from arigram.store import Store
from arigram.maintenance import restore_candidate

ORIGIN = "https://portal.example"
LINK = "/v1/native/links"
ACCOUNT = "/v1/native/account"


class MessengerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "account.sqlite"
        self.now = 1800000000
        self.enterContext(patch("arigram.messenger.time.time", side_effect=lambda:self.now))
        self.env = dict(ARIGRAM_DB=str(self.db), ARIGRAM_PUBLIC_ORIGIN=ORIGIN, ARIGRAM_FOUNDER_TELEGRAM_ID="246")
        with patch.dict(os.environ, self.env, clear=True):
            self.app = create_app()
        self.store = Store(self.db)
        self.native = TestClient(self.app, base_url=ORIGIN)
        self.browser = self.web(246)

    def web(self, owner):
        client = TestClient(self.app, base_url=ORIGIN)
        with self.store.transaction(write=True) as db:
            client.cookies.set(SESSION, self.store._insert_session(db, owner, self.now))
        return client

    def request(self, owner=246):
        resp = self.native.post(LINK, json={"expected_id":owner,"platform":"android"})
        self.assertEqual(resp.status_code,201)
        self.assertEqual(resp.headers["cache-control"],"no-store")
        result = resp.json()
        self.token = {"Authorization":"Bearer "+result["token"]}
        self.body = {"code":result["code"],"platform":"android","consent":True}
        return result

    def approve(self, client=None):
        self.assertEqual((client or self.browser).post(LINK+"/confirm",json=self.body).status_code,204)

    def check(self, status):
        r = self.native.get(ACCOUNT, headers=self.token)
        self.assertEqual(r.status_code,status)
        return r.json()

    def test_scoped_consent_and_no_control(self):
        result = self.request()
        self.assertEqual(self.check(202),{"state":"pending"})
        self.assertEqual(self.native.post(LINK+"/confirm",json=self.body).status_code,401)
        self.assertEqual(self.web(450).post(LINK+"/confirm",json=self.body).status_code,404)
        for changes,code in ((dict(platform="windows"),404),(dict(consent=False),422),(dict(role="FOUNDER"),422)):
            self.assertEqual(self.browser.post(LINK+"/confirm",json=self.body|changes).status_code,code)
        self.assertEqual(self.browser.post(LINK+"/confirm",json=self.body,headers={"Origin":"https://other.example"}).status_code,403)
        self.approve()
        self.assertEqual(self.browser.post(LINK+"/confirm",json=self.body).status_code,404)
        self.assertEqual(self.check(200)["plan"],"LIFETIME_PREMIUM")
        for path in ("/v1/control/summary","/v1/subscription","/v1/privacy/export","/v1/vpn/native/subscription"):
            self.assertIn(self.native.get(path,headers=self.token).status_code,(401,503))
        with self.store.transaction() as db:
            row = tuple(db.execute("SELECT * FROM messenger_links").fetchone())
            self.assertNotIn(result["token"],row)
            self.assertNotIn(result["code"],row)
        self.assertEqual(self.native.delete(ACCOUNT,headers=self.token).status_code,204)
        self.check(401)

    def test_browser_logout_cascades_and_foreign_revoke_cannot_affect_owner(self):
        self.request()
        self.approve()
        self.assertEqual(self.web(450).delete(LINK).status_code,204)
        self.check(200)
        self.browser.post("/v1/logout")
        self.check(401)

    def test_owner_revoke_and_no_client_claim(self):
        self.request(450)
        owner = self.web(450)
        self.approve(owner)
        self.assertEqual(self.check(200)["plan"],"FREE")
        owner.delete(LINK)
        self.check(401)

    def test_expiry_capacity_and_recovery(self):
        for i in range(8):
            self.request()
        self.assertEqual(self.native.post(LINK,json={"expected_id":246,"platform":"android"}).status_code,429)
        self.now+=300
        self.check(401)
        self.request()
        self.approve()
        self.now+=86400
        self.check(401)

    def test_retry_after_tracks_remaining_lifetime(self):
        self.request()
        self.now += 75
        for _ in range(7):
            self.request()
        body = {"expected_id": 246, "platform": "windows"}
        response = self.native.post(LINK, json=body)
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.headers["retry-after"], "225")
        self.now += 225
        self.assertEqual(self.native.post(LINK, json=body).status_code, 201)

    def test_plan_and_device_expiry_are_independent(self):
        self.request()
        self.approve()
        founder = self.check(200)
        self.assertEqual(founder["role"], "FOUNDER")
        self.assertIsNone(founder["premium_until"])
        self.assertEqual(founder["expires_at"], self.now + 86400)
        self.request(450)
        owner = self.web(450)
        self.approve(owner)
        basic = self.check(200)
        self.assertEqual((basic["role"], basic["plan"]), ("USER", "FREE"))
        self.assertEqual(owner.post("/v1/subscription/trial").status_code, 200)
        paid = self.check(200)
        self.assertEqual((paid["role"], paid["plan"]), ("USER", "PREMIUM"))
        self.assertGreater(paid["premium_until"], self.now)
        self.assertEqual(paid["expires_at"], basic["expires_at"])

    def test_unconfigured_and_invalid(self):
        with patch.dict(os.environ,{"ARIGRAM_DB":str(self.db)},clear=True):
            client = TestClient(create_app(),base_url=ORIGIN)
        self.assertEqual(client.post(LINK,json={"expected_id":246,"platform":"windows"}).status_code,503)
        self.assertEqual(self.native.post(LINK,json={"expected_id":True,"platform":"windows"}).status_code,422)
        self.assertEqual(self.native.get(ACCOUNT,headers={"Authorization":"Bearer "+"B"*43}).status_code,401)
        self.assertEqual(self.browser.get(ACCOUNT).status_code,401)

    def test_restore_clears_grants(self):
        self.request()
        self.approve()
        self.request()
        candidate = self.db.with_name("restored.db")
        restore_candidate(self.db,candidate)
        with Store(candidate).transaction() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM messenger_links").fetchone()[0],0)

    def test_contract_matches_routes(self):
        import json
        from arigram.contract import schema
        self.assertEqual(schema(self.app), json.loads((Path(__file__).parents[1]/"docs/openapi-v1.json").read_text()))
        self.assertEqual(self.native.get("/openapi.json").status_code,404)
