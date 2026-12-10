import concurrent.futures
from pathlib import Path
import sqlite3
import tempfile
import unittest
from urllib.parse import parse_qs, urlsplit

from aricord.oauth import DiscordConfig, OAuthChallenges, TTL_SECONDS


class AriCordOAuthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "aricord.sqlite3"
        self.now = 10000
        self.config = DiscordConfig("123456789012345678", "https://example.org/aricord/callback")
        self.store = OAuthChallenges(self.path, self.config, clock=lambda: self.now)
        self.binding = self.store.new_binding()

    def start(self, binding=None):
        url = urlsplit(self.store.start(binding or self.binding))
        return url, parse_qs(url.query)

    def test_authorize_uses_minimal_scope(self):
        url, params = self.start()
        self.assertEqual((url.scheme, url.hostname, url.path),
                         ("https", "discord.com", "/oauth2/authorize"))
        self.assertEqual(params["scope"], ["identify"])
        self.assertEqual(params["response_type"], ["code"])
        self.assertEqual(params["redirect_uri"], [self.config.redirect_uri])
        self.assertEqual(params["client_id"], [self.config.client_id])

    def test_one_use_and_browser_binding(self):
        _, params = self.start()
        state = params["state"][0]
        self.assertFalse(self.store.consume(state, self.store.new_binding()))
        self.assertTrue(self.store.consume(state, self.binding))
        self.assertFalse(self.store.consume(state, self.binding))

    def test_expiry_boundary(self):
        _, params = self.start()
        self.now += TTL_SECONDS
        self.assertFalse(self.store.consume(params["state"][0], self.binding))

    def test_restart_and_supersession(self):
        _, old = self.start()
        _, new = self.start()
        reopened = OAuthChallenges(self.path, self.config, clock=lambda: self.now)
        self.assertFalse(reopened.consume(old["state"][0], self.binding))
        self.assertTrue(reopened.consume(new["state"][0], self.binding))

    def test_parallel_replay(self):
        _, params = self.start()
        state = params["state"][0]
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(lambda _: self.store.consume(state, self.binding), range(8)))
        self.assertEqual(outcomes.count(True), 1)

    def test_raw_challenges_not_persisted(self):
        _, params = self.start()
        with sqlite3.connect(self.path) as db:
            stored = db.execute("SELECT * FROM aricord_oauth_challenges").fetchall()
        self.assertNotIn(params["state"][0], repr(stored))
        self.assertNotIn(self.binding, repr(stored))

    def test_invalid_input(self):
        for value in (None, "", "x" * 100, "x" * 42, "a" * 43 + "\n"):
            self.assertFalse(self.store.consume(value, self.binding))
            with self.assertRaises(ValueError):
                self.store.start(value)

    def test_invalid_redirects(self):
        for uri in (
            "http://example.org/callback", "https://user@example.org/callback",
            "https://example.org/callback?next=1", "https://example.org/callback#frag",
            "https://example.org:8443/callback", "https://example.org\\callback",
            "https://example.org/call\nback", "https://example.org",
            "https://example.org/callback?", "https://example%2eorg/callback",
        ):
            with self.subTest(uri=uri), self.assertRaises(ValueError):
                DiscordConfig(self.config.client_id, uri)
