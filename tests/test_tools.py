import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from arigram.ari_ai import AssistantInput, generate
from arigram.main import SESSION, create_app
from arigram.releases import load as load_releases
from arigram.store import Store

NOTE_ID = "a" * 32
NOTE = {"title": "Свой текст", "body": "Черновик", "revision": 0}
RELEASES = '[{"platform":"windows","version":"7.4.6","url":"https://example.test/a.exe","sha256":"' + "a" * 64 + '"}]'


class ToolTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "arigram.sqlite3"
        self.store = Store(self.path)
        self.env = {"ARIGRAM_DB": str(self.path)}
        self.client = self.make_client()
        self.sign_in(self.client, 12)

    def make_client(self, **env):
        with patch.dict(os.environ, self.env | env, clear=True):
            client = TestClient(create_app(), base_url="https://arigram.example")
        self.addCleanup(client.close)
        return client

    def sign_in(self, client, account):
        now = int(time.time())
        token = self.store.sign_in(self.store.create_nonce(now), account, now)
        client.cookies.set(SESSION, token)

    def test_notes_sync_across_sessions_and_reject_stale_writes(self):
        other_device = self.make_client()
        self.sign_in(other_device, 12)
        path = f"/v1/notes/{NOTE_ID}"

        created = self.client.put(path, json=NOTE)
        self.assertEqual(created.status_code, 200)
        self.assertEqual(created.json()["revision"], 1)
        self.assertEqual(self.client.put(path, json=NOTE).json(), created.json())
        self.assertEqual(other_device.get("/v1/notes").json()["notes"], [created.json()])

        edited = other_device.put(path, json=NOTE | {"body": "Изменения", "revision": 1})
        self.assertEqual(edited.json()["revision"], 2)
        self.assertEqual(self.client.put(path, json=NOTE | {"title": "Устаревший", "revision": 1}).status_code, 409)
        self.assertEqual(self.client.delete(path, params={"revision": 1}).status_code, 409)
        self.assertEqual(self.client.get("/v1/privacy/export").json()["personal_notes"], [edited.json()])

        self.assertEqual(self.client.delete(path, params={"revision": 2}).status_code, 204)
        self.assertEqual(self.client.delete(path, params={"revision": 2}).status_code, 204)
        self.assertEqual(self.client.put(path, json=NOTE).status_code, 404)
        self.assertEqual(other_device.get("/v1/notes").json()["notes"], [])
        with self.store.transaction() as db:
            row = db.execute("SELECT title, body FROM personal_notes").fetchone()
        self.assertEqual(tuple(row), ("", ""))

    def test_other_accounts_cannot_read_or_change_notes_or_revoke_sessions(self):
        owner_other_device = self.make_client()
        self.sign_in(owner_other_device, 12)
        stranger = self.make_client()
        anon = self.make_client()
        self.sign_in(stranger, 42)
        note_path = f"/v1/notes/{NOTE_ID}"
        self.assertEqual(anon.get("/v1/notes").status_code, 401)
        self.assertEqual(self.client.put(note_path, json=NOTE).status_code, 200)
        self.assertEqual(stranger.get("/v1/notes").json()["notes"], [])
        self.assertEqual(stranger.get("/v1/privacy/export").json()["personal_notes"], [])
        self.assertEqual(stranger.put(note_path, json=NOTE | {"revision": 1}).status_code, 404)
        self.assertEqual(stranger.delete(note_path, params={"revision": 1}).status_code, 204)
        self.assertEqual(self.client.get("/v1/notes").json()["notes"][0]["body"], NOTE["body"])

        response = self.client.delete("/v1/privacy/sessions/others")
        self.assertEqual(response.json(), {"revoked": 1})
        self.assertEqual(owner_other_device.get("/v1/notes").status_code, 401)
        self.assertEqual(self.client.get("/v1/notes").status_code, 200)
        self.assertEqual(stranger.get("/v1/notes").status_code, 200)

    def test_ai_checks_consent_account_and_shared_quota(self):
        prompt = {"task": "rewrite", "text": "Мой текст", "own_text": True}
        route = "/v1/ai/assist"
        self.assertEqual(self.client.post(route, json=prompt).status_code, 503)
        settings = {"ARIGRAM_OPENAI_API_KEY": "test-key", "ARIGRAM_AI_DAILY_LIMIT": "1"}
        enabled = self.make_client(**settings)
        self.assertEqual(enabled.post(route, json=prompt).status_code, 401)
        self.sign_in(enabled, 12)
        with patch("arigram.ari_ai.generate", return_value="Отредактировано") as model:
            self.assertEqual(enabled.post(route, json=prompt | {"own_text": False}).status_code, 422)
            self.assertEqual(enabled.post(route, json=prompt | {"own_text": 1}).status_code, 422)
            model.assert_not_called()
            self.assertEqual(enabled.post(route, json=prompt).json(), {"text": "Отредактировано"})
            self.assertEqual(enabled.get("/v1/privacy/export").json()["ai_daily_usage"][0]["calls"], 1)
            self.sign_in(enabled, 42)
            self.assertEqual(enabled.post(route, json=prompt).status_code, 429)
            self.assertEqual(enabled.get("/v1/privacy/export").json()["ai_daily_usage"], [])
            model.assert_called_once()

    def test_ai_provider_request_contains_only_prompt_and_model_settings(self):
        prompt = AssistantInput(task="rewrite", text="Черновик", own_text=True)
        payload = {"status": "completed", "output": [
            {"type": "reasoning"},
            {"type": "message", "content": [{"type": "output_text", "text": "Готово"}]},
        ]}
        response = httpx.Response(200, json=payload, request=httpx.Request("POST", "https://api.openai.com/v1/responses"))
        with patch("arigram.ari_ai.httpx.post", return_value=response) as post:
            self.assertEqual(generate("test-key", "gpt-5.4-mini", prompt), "Готово")
        self.assertEqual(post.call_args.args[0], "https://api.openai.com/v1/responses")
        sent = post.call_args.kwargs["json"]
        self.assertEqual(set(sent), {"model", "instructions", "input", "max_output_tokens", "store"})
        self.assertFalse(sent["store"])
        self.assertEqual(sent["input"], "Черновик")

    def test_public_releases_and_configuration_validate_urls_and_hide_secrets(self):
        client = self.make_client(ARIGRAM_RELEASES_JSON=RELEASES, ARIGRAM_OPENAI_API_KEY="test-key")
        response = client.get("/v1/tools")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["ai_available"])
        self.assertEqual(response.json()["releases"][0]["platform"], "windows")
        self.assertNotIn("test-key", response.text)
        self.assertEqual(client.get("/tools.js").status_code, 200)
        for url in ("javascript:alert(1)", "http://example.test/a.exe", "https://user@example.test/a.exe"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                load_releases(RELEASES.replace("https://example.test/a.exe", url))
