import base64
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from dataclasses import asdict
from email.message import Message
from pathlib import Path
from unittest.mock import Mock, call, patch

from vpn.xray.config import ConfigurationError, NodeSettings, compile_server_config, load_settings, strict_json
from vpn.xray.node_agent import (
    BackendTransport, EngineError, InvalidLease, NodeAgent, SystemClock,
    TransportError, WorkerTimeout, XrayProcess, bounded_operation, run,
)


FIRST = "9a449d0b-2532-42d2-b7c8-d8789ddc5f4d"
SECOND = "c8cc80ab-6591-4863-8ccd-6ed62db7f5ab"
TOKEN = base64.urlsafe_b64encode(b"T" * 32).rstrip(b"=").decode("ascii")
PRIVATE = base64.urlsafe_b64encode(b"K" * 32).rstrip(b"=").decode("ascii")


def settings(**changes):
    values = {
        "backend_origin": "https://backend.example.invalid", "node_id": "test-node", "node_token": TOKEN,
        "reality_private_key": PRIVATE, "reality_server_name": "cover.example.invalid",
        "reality_short_id": "0123456789abcdef", "reality_target": "cover.example.invalid:443",
        "catalog_digest": "c" * 64, "listen_port": 8443,
    }
    values.update(changes)
    return NodeSettings(**values)


class FakeClock:
    def __init__(self):
        self.utc, self.elapsed = 1700000000.0, 10.0

    def wall(self):
        return self.utc

    def monotonic(self):
        return self.elapsed

    def advance(self, seconds):
        self.utc += seconds
        self.elapsed += seconds


class FakeEngine:
    def __init__(self, clock):
        self.running = False
        self.clock = clock
        self.events = []
        self.document = None
        self.fail_install = False
        self.fail_start = False
        self.install_delay = 0

    def is_running(self):
        return self.running

    def stop(self):
        self.events.append("stop")
        self.running = False

    def install_config(self, document, local_settings):
        assert not self.running
        self.events.append("test-and-install")
        self.clock.advance(self.install_delay)
        if self.fail_install:
            raise EngineError("engine_config_test_failed")
        self.document = document

    def start(self, deadline):
        self.events.append("start")
        if self.fail_start or self.clock.monotonic() >= deadline:
            raise EngineError("engine_not_ready")
        self.running = True


def lease(clock, **changes):
    document = {
        "version": 1, "node_id": "test-node", "configuration_digest": "c" * 64,
        "issued_at": int(clock.wall()),
        "lease_id": "a" * 32,
        "revision": "d" * 64, "expires_at": int(clock.wall() + 90),
        "clients": [{"id": FIRST, "flow": "xtls-rprx-vision"}],
    }
    document.update(changes)
    return document


class ConfigurationTests(unittest.TestCase):
    def test_valid_config_separates_node_api_token_from_engine_credentials(self):
        local = settings()
        compiled = compile_server_config(local, [
            {"id": SECOND, "flow": "xtls-rprx-vision"},
            {"id": FIRST, "flow": "xtls-rprx-vision"},
        ])
        self.assertEqual(compiled["inbounds"][0]["settings"]["clients"][0]["id"], FIRST)
        self.assertEqual(compiled["inbounds"][0]["streamSettings"]["network"], "raw")
        self.assertNotIn(TOKEN, json.dumps(compiled))
        self.assertNotIn(PRIVATE, repr(local))
        self.assertNotIn(TOKEN, repr(local))
        private_rule = compiled["routing"]["rules"][0]
        self.assertEqual(private_rule["outboundTag"], "block")
        self.assertIn("169.254.0.0/16", private_rule["ip"])
        self.assertIn("fc00::/7", private_rule["ip"])

    def test_local_file_must_be_exactly_0600_regular_and_not_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "node.json"
            path.write_text(json.dumps(asdict(settings())))
            path.chmod(0o600)
            self.assertEqual(load_settings(path), settings())
            path.chmod(0o640)
            with self.assertRaises(ConfigurationError):
                load_settings(path)
            path.chmod(0o600)
            alias = Path(directory) / "alias.json"
            alias.symlink_to(path)
            with self.assertRaises(OSError):
                load_settings(alias)

    def test_unknown_duplicate_and_nonfinite_json_are_rejected(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}', b'\xff', b'1' * (1024 * 1024 + 1)):
            with self.subTest(raw=raw[:30]), self.assertRaises(ConfigurationError):
                strict_json(raw)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "node.json"
            path.write_text(json.dumps({**asdict(settings()), "disable_tls_verification": True}))
            path.chmod(0o600)
            with self.assertRaises(ConfigurationError):
                load_settings(path)

    @unittest.skipUnless(sys.platform == "linux", "Production node settings are Linux-only")
    def test_fifo_settings_rejected_before_a_blocking_read(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "node.json"
            os.mkfifo(path, 0o600)
            code = (
                "import sys\n"
                "from vpn.xray.config import ConfigurationError, load_settings\n"
                "try:\n"
                "    load_settings(sys.argv[1])\n"
                "except ConfigurationError:\n"
                "    raise SystemExit(0)\n"
                "raise SystemExit(1)\n"
            )
            result = subprocess.run(
                [sys.executable, "-c", code, str(path)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2, check=False,
            )
            self.assertEqual(result.returncode, 0, "FIFO must be rejected without waiting for a writer")

    def test_rejects_unsafe_or_ambiguous_local_configuration(self):
        cases = [
            {"backend_origin": "http://backend.example.invalid"},
            {"backend_origin": "https://user@backend.example.invalid"},
            {"backend_origin": "https://backend.example.invalid/path"},
            {"backend_origin": "https://backend.example.invalid/?token=secret"},
            {"backend_origin": "\x00https://backend.example.invalid"},
            {"backend_origin": "https://backend.example.invalid:"},
            {"node_id": "../other"}, {"node_token": "B" * 43},
            {"listen_port": True}, {"listen_port": 65536}, {"listen_address": "all"},
            {"reality_server_name": "cover.invalid\r\nheader:bad"},
            {"reality_short_id": "abc"}, {"reality_target": "host:443/path"},
            {"reality_private_key": "secret"}, {"catalog_digest": "c" * 63},
        ]
        for values in cases:
            with self.subTest(fields=list(values)), self.assertRaises(ConfigurationError):
                settings(**values)

    def test_clients_must_be_unique_canonical_uuid4_with_exact_flow(self):
        client = {"id": FIRST, "flow": "xtls-rprx-vision"}
        cases = [[client, client], [{**client, "id": FIRST.upper()}],
                 [{**client, "flow": ""}], [{**client, "level": 0}],
                 [{**client, "id": "00000000-0000-1000-8000-000000000001"}]]
        for clients in cases:
            with self.subTest(clients=clients), self.assertRaises(ConfigurationError):
                compile_server_config(settings(), clients)


class LeaseLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.engine = FakeEngine(self.clock)
        self.events = []
        self.agent = NodeAgent(settings(), self.engine, self.clock, self.events.append)

    def accept(self, document, request_started=None):
        return self.agent.accept_lease(document, self.clock.monotonic() if request_started is None else request_started)

    def test_start_requires_fresh_valid_lease_and_renewal_does_not_restart(self):
        self.assertFalse(self.agent.ready)
        self.assertEqual(self.accept(lease(self.clock)), ("d" * 64, True))
        first_events = list(self.engine.events)
        first_deadline = self.agent.lease.deadline
        self.clock.advance(20)
        self.accept(lease(self.clock, lease_id="b" * 32))
        self.assertEqual(self.engine.events, first_events)
        self.assertEqual(self.agent.lease.deadline, first_deadline + 20)
        self.assertEqual(self.agent.lease.lease_id, "b" * 32)

    def test_membership_change_stops_existing_streams_before_test_and_install(self):
        self.accept(lease(self.clock))
        self.engine.events.clear()
        # Even a server that accidentally reuses a revision cannot hide a
        # membership change from the local compiled-config fingerprint.
        self.accept(lease(self.clock, clients=[{"id": SECOND, "flow": "xtls-rprx-vision"}]))
        self.assertEqual(self.engine.events, ["stop", "test-and-install", "start"])
        self.assertEqual(self.engine.document["inbounds"][0]["settings"]["clients"][0]["id"], SECOND)

    def test_revision_change_restarts_but_client_order_change_does_not(self):
        clients = [{"id": FIRST, "flow": "xtls-rprx-vision"}, {"id": SECOND, "flow": "xtls-rprx-vision"}]
        self.accept(lease(self.clock, clients=clients))
        self.engine.events.clear()
        self.accept(lease(self.clock, clients=list(reversed(clients))))
        self.assertEqual(self.engine.events, [])
        self.accept(lease(self.clock, clients=clients, revision="e" * 64))
        self.assertEqual(self.engine.events, ["stop", "test-and-install", "start"])

    def test_empty_membership_is_applied_and_revokes_every_old_client(self):
        self.accept(lease(self.clock))
        self.accept(lease(self.clock, clients=[]))
        self.assertEqual(self.engine.document["inbounds"][0]["settings"]["clients"], [])
        self.assertTrue(self.agent.ready)

    def test_failed_config_test_never_preserves_revoked_membership(self):
        self.accept(lease(self.clock))
        self.engine.fail_install = True
        self.assertEqual(self.accept(lease(self.clock, clients=[])), ("d" * 64, False))
        self.assertFalse(self.engine.running)
        self.assertIsNone(self.agent.lease)

    def test_no_start_when_lease_expires_during_config_validation(self):
        self.engine.install_delay = 91
        self.assertEqual(self.accept(lease(self.clock)), ("d" * 64, False))
        self.assertNotIn("start", self.engine.events)
        self.assertFalse(self.agent.ready)

    def test_invalid_lease_stops_a_previously_running_node(self):
        changes = [
            {"version": True}, {"version": 2}, {"node_id": "other-node"},
            {"lease_id": "bad-id"},
            {"revision": "x" * 64}, {"expires_at": self.clock.wall() - 1},
            {"expires_at": int(self.clock.wall() + 96)}, {"expires_at": True},
            {"expires_at": 10 ** 500}, {"configuration_digest": "e" * 64},
            {"clients": [{"id": "bad", "flow": "xtls-rprx-vision"}]},
            {"unknown": True},
        ]
        for change in changes:
            with self.subTest(change=list(change)):
                self.accept(lease(self.clock))
                with self.assertRaises(InvalidLease):
                    self.accept(lease(self.clock, **change))
                self.assertFalse(self.engine.running)

    def test_deadline_survives_wall_clock_rollback_and_forward_jump(self):
        self.accept(lease(self.clock))
        self.clock.utc -= 3600
        self.clock.elapsed += 90
        self.agent.tick()
        self.assertFalse(self.engine.running)
        self.accept(lease(self.clock))
        self.clock.utc += 3600
        self.agent.tick()
        self.assertFalse(self.engine.running)

    def test_initial_clock_skew_never_stretches_short_account_grant(self):
        document = lease(self.clock, expires_at=int(self.clock.wall() + 5))
        self.clock.utc -= 60
        self.accept(document)
        self.assertEqual(self.agent.lease.deadline - self.clock.monotonic(), 4)
        self.clock.advance(4)
        self.agent.tick()
        self.assertFalse(self.engine.running)

    def test_network_delay_is_subtracted_from_server_lease_duration(self):
        document = lease(self.clock, expires_at=int(self.clock.wall() + 10))
        started = self.clock.monotonic()
        self.clock.advance(4)
        self.accept(document, request_started=started)
        self.assertEqual(self.agent.remaining(), 5)
        self.clock.advance(5)
        self.agent.tick()
        self.assertFalse(self.engine.running)

    def test_response_that_arrives_after_duration_is_never_started(self):
        document = lease(self.clock, expires_at=int(self.clock.wall() + 5))
        started = self.clock.monotonic()
        self.clock.advance(6)
        self.clock.utc -= 60
        with self.assertRaises(InvalidLease):
            self.accept(document, request_started=started)
        self.assertNotIn("start", self.engine.events)

    def test_fractional_issue_and_slow_wall_clock_do_not_create_grace_after_expiry(self):
        self.clock.utc += 0.9
        document = lease(self.clock, expires_at=int(self.clock.wall()) + 5)
        self.clock.utc -= 60
        self.accept(document)
        # The unadjusted integer difference would allow 5s although the actual
        # grant has only 4.1s left. The supervisor permits at most 4s.
        self.clock.advance(4)
        self.agent.tick()
        self.assertFalse(self.engine.running)

    def test_one_second_lease_is_rejected_instead_of_granting_rounding_grace(self):
        with self.assertRaises(InvalidLease):
            self.accept(lease(self.clock, expires_at=int(self.clock.wall()) + 1))
        self.assertNotIn("start", self.engine.events)

    def test_engine_crash_discards_lease_instead_of_restarting_from_cache(self):
        self.accept(lease(self.clock))
        self.engine.running = False
        self.agent.tick()
        self.assertIsNone(self.agent.lease)
        self.assertFalse(self.agent.ready)

    def test_child_exit_between_polls_withdraws_readiness_before_fresh_lease(self):
        for lost_ack in (None, True, False):
            with self.subTest(lost_ack=lost_ack):
                clock = FakeClock()
                engine = FakeEngine(clock)
                events = []
                agent = NodeAgent(settings(), engine, clock, events.append)
                stopped = threading.Event()
                first = lease(clock)
                second = lease(clock, lease_id="b" * 32)
                transport = Mock()
                transport.fetch.side_effect = [first, second]

                def acknowledge(lease_id, revision, expires_at, ready):
                    if lease_id == first["lease_id"] and ready is lost_ack:
                        raise TransportError("response_lost")

                def after_poll(interval):
                    clock.advance(interval)
                    if agent.lease and agent.lease.lease_id == first["lease_id"]:
                        engine.running = False
                    if transport.fetch.call_count == 2 or clock.monotonic() >= 11:
                        stopped.set()

                transport.acknowledge.side_effect = acknowledge
                with patch.object(stopped, "wait", side_effect=after_poll):
                    run(agent, transport, stopped)

                first_ack = (first["lease_id"], first["revision"], first["expires_at"])
                second_ack = (second["lease_id"], second["revision"], second["expires_at"])
                self.assertEqual(
                    transport.mock_calls,
                    [
                        call.fetch(),
                        call.acknowledge(*first_ack, True),
                        call.acknowledge(*first_ack, False),
                        call.fetch(),
                        call.acknowledge(*second_ack, True),
                    ],
                )
                self.assertIn("engine_exited", events)
                self.assertEqual(engine.events.count("start"), 2)


class FakeResponse:
    def __init__(self, body=b"{}", status=200, headers=None):
        self.body, self.status = body, status
        self.headers = Message()
        self.headers["Content-Type"] = "application/json"
        for name, value in (headers or {}).items():
            self.headers[name] = value

    def read(self, size):
        return self.body[:size]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class TransportTests(unittest.TestCase):
    def transport(self, response):
        transport = BackendTransport(settings())
        transport.opener = Mock()
        transport.opener.open.return_value = response
        return transport

    def test_request_uses_separate_node_bearer_and_no_private_key_or_client_credentials(self):
        transport = self.transport(FakeResponse())
        transport.fetch()
        request = transport.opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://backend.example.invalid/v1/vpn/nodes/test-node/lease")
        self.assertEqual(request.get_header("Authorization"), "Bearer " + TOKEN)
        transport.acknowledge("a" * 32, "d" * 64, 1700000090, True)
        request = transport.opener.open.call_args.args[0]
        self.assertEqual(json.loads(request.data), {"lease_id": "a" * 32, "revision": "d" * 64, "expires_at": 1700000090, "ready": True})
        self.assertNotIn(PRIVATE, repr(request.headers) + request.data.decode())

    def test_redirect_unauthorized_unknown_node_and_large_body_fail_closed(self):
        for code in (301, 302, 307, 308, 401, 403, 404):
            transport = self.transport(FakeResponse())
            transport.opener.open.side_effect = urllib.error.HTTPError("https://untrusted.invalid", code, "error", {}, None)
            with self.subTest(code=code), self.assertRaises(InvalidLease):
                transport.fetch()
        for response in (FakeResponse(b"x" * (1024 * 1024 + 1)),
                         FakeResponse(headers={"Content-Length": str(1024 * 1024 + 1)}),
                         FakeResponse(headers={"Content-Encoding": "gzip"})):
            with self.assertRaises(InvalidLease):
                self.transport(response).fetch()

    def test_network_failures_are_retryable_but_never_extend_a_lease(self):
        transport = self.transport(FakeResponse())
        for error in (urllib.error.URLError("do not log this secret"),
                      urllib.error.HTTPError("https://backend.invalid", 503, "error", {}, None)):
            transport.opener.open.side_effect = error
            with self.assertRaises(TransportError):
                transport.fetch()

    def test_duplicate_json_is_protocol_failure(self):
        with self.assertRaises(InvalidLease):
            self.transport(FakeResponse(b'{"version":1,"version":2}')).fetch()

    def test_tls_context_verifies_hostname_and_ca_and_redirect_handler_is_installed(self):
        transport = BackendTransport(settings())
        https = next(handler for handler in transport.opener.handlers if hasattr(handler, "_context"))
        self.assertTrue(https._context.check_hostname)
        self.assertEqual(https._context.verify_mode, 2)
        redirect = next(handler for handler in transport.opener.handlers if handler.__class__.__name__ == "NoRedirect")
        self.assertIsNone(redirect.redirect_request(None, None, 302, "", {}, "https://other.invalid"))

    def test_hanging_fetch_stops_node_at_lease_deadline_before_request_finishes(self):
        clock = FakeClock()
        engine = FakeEngine(clock)
        agent = NodeAgent(settings(), engine, clock, lambda event: None)
        agent.accept_lease(lease(clock), clock.monotonic())
        started, release = threading.Event(), threading.Event()
        observed = []

        def hanging_transport():
            started.set()
            release.wait(5)

        def observe():
            started.wait(1)
            clock.advance(91)
            time.sleep(0.30)
            # Capture while the HTTPS worker is STILL blocked. Merely checking
            # after the overall timeout would not prove lease enforcement.
            observed.append(engine.running)
            release.set()

        observer = threading.Thread(target=observe, daemon=True)
        observer.start()
        try:
            bounded_operation(hanging_transport, agent, threading.Event(), timeout=200)
            self.assertEqual(observed, [False])
            self.assertIsNone(agent.lease)
        finally:
            release.set()
            observer.join(timeout=1)

    def test_slow_drip_total_deadline_stops_child_and_requires_supervisor_restart(self):
        engine = FakeEngine(FakeClock())
        agent = NodeAgent(settings(), engine, SystemClock, lambda event: None)
        document = lease(FakeClock())
        document["issued_at"] = int(time.time())
        document["expires_at"] = document["issued_at"] + 20
        agent.accept_lease(document, time.monotonic())
        release = threading.Event()
        try:
            with self.assertRaises(WorkerTimeout):
                bounded_operation(lambda: release.wait(10), agent, threading.Event(), timeout=0.20)
            self.assertFalse(engine.running)
            self.assertIsNone(agent.lease)
        finally:
            release.set()


class EngineStorageTests(unittest.TestCase):
    def test_config_test_precedes_atomic_replace_and_candidate_is_private(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            root.chmod(0o700)
            with patch.object(XrayProcess, "verify_binary"):
                engine = XrayProcess("/does/not/execute", root, "a" * 64)
            seen = []

            def check(command, **kwargs):
                candidate = Path(command[-1])
                self.assertEqual(candidate.stat().st_mode & 0o777, 0o600)
                self.assertFalse(engine.active_path.exists())
                self.assertNotIn("shell", kwargs)
                seen.append(command)
                return subprocess.CompletedProcess(command, 0)

            with patch("vpn.xray.node_agent.subprocess.run", side_effect=check):
                engine.install_config(compile_server_config(settings(), []), settings())
            self.assertEqual(seen[0][1:4], ["run", "-test", "-config"])
            self.assertEqual(engine.active_path.stat().st_mode & 0o777, 0o600)
            engine.stop()
            self.assertFalse(engine.active_path.exists())

    def test_failed_test_never_installs_candidate_and_restart_removes_cached_config(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            root.chmod(0o700)
            (root / "active.json").write_text("secret stale membership")
            with patch.object(XrayProcess, "verify_binary"):
                engine = XrayProcess("/does/not/execute", root, "a" * 64)
            self.assertFalse(engine.active_path.exists())
            with patch("vpn.xray.node_agent.subprocess.run", return_value=subprocess.CompletedProcess([], 1)):
                with self.assertRaises(EngineError):
                    engine.install_config(compile_server_config(settings(), []), settings())
            self.assertFalse(engine.active_path.exists())
            self.assertEqual(list(root.glob(".candidate-*.json")), [])

    def test_wrong_binary_digest_rejected_without_executing_binary(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "xray"
            binary.write_bytes(b"not an executable")
            binary.chmod(0o700)
            runtime = Path(directory) / "run"
            with patch("vpn.xray.node_agent.subprocess.run") as run:
                with self.assertRaises(EngineError):
                    XrayProcess(str(binary), runtime, "0" * 64)
            run.assert_not_called()


@unittest.skipUnless(sys.platform == "linux", "The parent-death guard is Linux-specific")
class SupervisorCrashTests(unittest.TestCase):
    def test_child_is_killed_when_supervisor_is_sigkilled(self):
        # An isolated subreaper harness reaps the intentionally orphaned child,
        # so this crash test leaves neither a running process nor a zombie.
        wrapper = Path(__file__).resolve().parents[1] / "child.py"
        harness = r'''
import ctypes, os, signal, subprocess, sys, time
libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
    raise SystemExit(2)
child_code = "import os,time; print(os.getpid(), flush=True); time.sleep(30)"
parent_code = """
import os, subprocess, sys, time
subprocess.Popen([sys.executable, sys.argv[1], str(os.getpid()), sys.executable, '-c', sys.argv[2]], stdin=subprocess.DEVNULL, start_new_session=True)
time.sleep(30)
"""
parent = subprocess.Popen([sys.executable, '-c', parent_code, sys.argv[1], child_code], stdout=subprocess.PIPE, text=True)
child = None
try:
    child = int(parent.stdout.readline())
    os.kill(parent.pid, signal.SIGKILL)
    parent.wait(timeout=2)
    until = time.monotonic() + 2
    while time.monotonic() < until:
        pid, status = os.waitpid(child, os.WNOHANG)
        if pid:
            if os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL:
                child = None
                raise SystemExit(0)
            raise SystemExit(3)
        time.sleep(0.01)
    raise SystemExit(4)
finally:
    if parent.poll() is None:
        parent.kill()
        parent.wait(timeout=2)
    if child is not None:
        try:
            os.kill(child, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            os.waitpid(child, 0)
        except ChildProcessError:
            pass
'''
        result = subprocess.run(
            [sys.executable, "-c", harness, str(wrapper)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=8, check=False,
        )
        self.assertEqual(result.returncode, 0, "The wrapped child must terminate on supervisor death")


if __name__ == "__main__":
    unittest.main()
