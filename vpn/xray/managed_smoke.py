"""Offline test harness. Run in the Backend checkout. Never uses the operator's database."""
from copy import deepcopy
import json
import os
import secrets
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit, parse_qs

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from arigram.main import create_app,SESSION
from arigram.store import Store,digest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from vpn.xray.tests import test_reality_smoke as local


class ManagedPath(local.RealitySmokeTest):
    @classmethod
    def _spawn(cls,config,port,label):
        if label=="server":
            cls.template=deepcopy(config)
        return super()._spawn(config,port,label)

    def test_device_lifecycle(self):
        origin="https://account.example"
        secret=secrets.token_urlsafe(32)
        node={"id":"smoke-node","name":"Loopback","host":"127.0.0.1","port":self.server_port,
              "country":"DE","tier":"FREE","server_name":"cover.arivpn.test",
              "public_key":self.reality_public,"short_id":self.short_id,"token_digest":digest(secret)}
        path=self.work/"managed.sqlite3"
        config={"ARIGRAM_DB":str(path),"ARIGRAM_PUBLIC_ORIGIN":origin,
                "ARIGRAM_VPN_ACCESS_NODES":json.dumps([node]),
                "ARIGRAM_VPN_CREDENTIAL_KEY":Fernet.generate_key().decode()}
        with patch.dict(os.environ, config, clear=True):
            app=create_app()
        api=self.enterContext(TestClient(app,base_url=origin))
        db=Store(path)
        now=int(time.time())
        api.cookies.set(SESSION,db.sign_in(db.create_nonce(now),131,now))
        agent=self.enterContext(TestClient(app,base_url=origin))
        auth={"Authorization":"Bearer "+secret}
        def sync(count):
            lease=agent.get("/v1/vpn/nodes/smoke-node/lease",headers=auth).json()
            self.assertEqual(len(lease["clients"]),count)
            if getattr(self,"running",None):
                self._stop(self.running)
            server=deepcopy(self.template)
            server["inbounds"][0]["settings"]["clients"]=lease["clients"]
            self.running=self._spawn(server,self.server_port,"managed")
            ack={k:lease[k] for k in ("lease_id","revision","expires_at")}
            self.assertEqual(agent.post("/v1/vpn/nodes/smoke-node/ack",headers=auth,json={**ack,"ready":True}).status_code,200)
        dev=api.post("/v1/vpn/devices",json={"name":"Test","platform":"android"}).json()["id"]
        device="/v1/vpn/devices/"+dev
        self.assertEqual(api.post(device+"/activate").status_code,503)
        sync(0)
        pending=api.post(device+"/activate")
        self.assertEqual(pending.status_code,202)
        self.assertTrue("url" not in pending.json())
        sync(1)
        link=api.post(device+"/activate").json()["url"]
        def fetch(address):
            res=api.get(address,params={"format":"arigram"})
            self.assertEqual(res.status_code,200)
            uri=urlsplit(res.json()["servers"][0]["uri"])
            q=parse_qs(uri.query)
            self.assertEqual(q["flow"],["xtls-rprx-vision"])
            self.assertEqual(uri.hostname,"127.0.0.1")
            return uri.username,q["pbk"][0],uri.port
        def delivered(profile):
            port=self._client(*profile)
            response=self._https_through_socks(port)
            self.assertTrue(response.split(b"\r\n\r\n",1)[1]==self.origin.payload)
        def refused(profile):
            before=self.origin.requests
            port=self._client(*profile)
            with self.assertRaises((ConnectionError, OSError, TimeoutError)):
                self._https_through_socks(port)
            self.assertEqual(self.origin.requests,before)
        old=fetch(link)
        delivered(old)
        print("PASS first activation, device lease, VLESS Vision and authenticated TLS content")
        rotated=api.post(device+"/subscription-link").json()["url"]
        self.assertEqual(api.get(link).status_code,401)
        self.assertTrue(fetch(rotated)==old)
        reset=api.post(device+"/reset-profiles").json()["url"]
        self.assertEqual(api.get(rotated).status_code,401)
        self.assertEqual(api.get(reset).status_code,503)
        sync(1)
        newer=fetch(reset)
        self.assertTrue(newer!=old)
        refused(old)
        delivered(newer)
        print("PASS URL rotation, profile rotation and rejection of former profile")
        self.assertEqual(api.delete(device).status_code,202)
        self.assertEqual(api.get(reset).status_code,401)
        sync(0)
        refused(newer)
        print("PASS revoked grant and no further TLS request after node resynchronization")


if __name__=="__main__":
    if not os.getenv("ARIGRAM_XRAY_BINARY"):
        raise SystemExit("Set ARIGRAM_XRAY_BINARY to pinned Xray")
    result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([ManagedPath("test_device_lifecycle")]))
    sys.exit(0 if result.wasSuccessful() and not result.skipped else 1)
