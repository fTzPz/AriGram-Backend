import unittest

import httpx

from arigram.check_native import CheckFailed, check_routes, client_origin


ORIGIN = "https://portal.example"


class NativePreflightTests(unittest.TestCase):
    def probe(self, account, health=None):
        requests = []

        def respond(request):
            self.assertEqual(request.method, "GET")
            self.assertNotIn("authorization", request.headers)
            self.assertNotIn("cookie", request.headers)
            self.assertFalse(request.content)
            requests.append(str(request.url))
            if request.url.path == "/health":
                if health is not None:
                    return health
                return httpx.Response(200, json={"ok": True}, headers={"Set-Cookie": "example=1"})
            return account

        with httpx.Client(base_url=ORIGIN, transport=httpx.MockTransport(respond),
                          follow_redirects=True, cookies={"previous": "1"}) as client:
            check_routes(client)
        self.assertEqual(requests, [ORIGIN + "/health", ORIGIN + "/v1/native/account"])

    def test_anonymous_route_contract(self):
        self.probe(httpx.Response(401, json={"detail": "AriGram device access required"},
                                  headers={"cache-control": "private, no-store"}))

    def test_no_paths_credentials_or_ports(self):
        self.assertEqual(client_origin("https://Portal.Example"), ORIGIN)
        for value in ("", "http://host", ORIGIN + "/", ORIGIN + ":443", ORIGIN + "?x=y",
                      "https://user@portal.example", ORIGIN + "#x", ORIGIN + "\n"):
            with self.subTest(value=value), self.assertRaises(CheckFailed):
                client_origin(value)

    def test_missing_route_login_page_redirect_or_unprotected_endpoint_fails(self):
        for status in (200, 202, 302, 403, 404, 429, 500):
            with self.subTest(status=status), self.assertRaisesRegex(CheckFailed, f"HTTP {status}"):
                self.probe(httpx.Response(status, headers={"Location": "https://other.example/"}))

    def test_unauthorized_must_be_specific_noncacheable_json(self):
        headers = {"Cache-Control": "no-store", "Content-Type": "application/json"}
        for response in (
            httpx.Response(401, json={"detail": "AriGram device access required"}),
            httpx.Response(401, headers=headers, content=b"broken"),
            httpx.Response(401, headers=headers, content=b" " * 2049),
            httpx.Response(401, headers=headers, json={"detail": "other service"}),
            httpx.Response(401, text="Access denied"),
        ):
            with self.subTest(response=response), self.assertRaises(CheckFailed):
                self.probe(response)

    def test_failing_health_rejects_misleading_values(self):
        for value in (False, 1, None, "true"):
            with self.subTest(value=value), self.assertRaisesRegex(CheckFailed, "/health"):
                self.probe(None, httpx.Response(200, json={"ok": value}))
