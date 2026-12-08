"""Fail-closed AriVPN node supervisor. Python standard library only.

A fresh, bounded backend lease is required before every start. Xray is a child
of this process; the systemd unit additionally owns and kills its whole cgroup.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import logging
import math
import os
import queue
import re
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

try:
    from .config import (
        ConfigurationError, MAX_BODY_BYTES, NodeSettings,
        compile_server_config, load_settings, strict_json, validate_clients,
    )
    from .engine_binary import EngineBinaryError, verify_binary
except ImportError:  # Direct execution from the installed directory.
    from config import (  # type: ignore[no-redef]
        ConfigurationError, MAX_BODY_BYTES, NodeSettings,
        compile_server_config, load_settings, strict_json, validate_clients,
    )
    from engine_binary import EngineBinaryError, verify_binary


MAX_LEASE_SECONDS = 90
HTTP_TIMEOUT = 8.0
POLL_INTERVAL = 20.0
MONITOR_INTERVAL = 0.20
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")


class AgentError(RuntimeError):
    pass


class InvalidLease(AgentError):
    pass


class TransportError(AgentError):
    """Retryable failure; never extends the last successfully received lease."""


class WorkerTimeout(TransportError):
    """A hung HTTPS thread requires supervisor restart, with the node stopped."""


class EngineError(AgentError):
    pass


class Shutdown(AgentError):
    pass


class SystemClock:
    @staticmethod
    def wall() -> float:
        return time.time()

    @staticmethod
    def monotonic() -> float:
        return time.monotonic()


@dataclass(frozen=True)
class Lease:
    lease_id: str
    revision: str
    expires_at: int
    clients: list[dict[str, str]]
    deadline: float


def parse_lease(document: object, settings: NodeSettings, request_started: float, clock=SystemClock) -> Lease:
    fields = {"version", "node_id", "lease_id", "revision", "configuration_digest", "issued_at", "expires_at", "clients"}
    if not isinstance(document, dict) or set(document) != fields:
        raise InvalidLease("invalid_lease_fields")
    if type(document["version"]) is not int or document["version"] != 1 or document["node_id"] != settings.node_id:
        raise InvalidLease("invalid_lease_identity")
    revision = document["revision"]
    if not isinstance(revision, str) or not _HEX64.fullmatch(revision):
        raise InvalidLease("invalid_lease_revision")
    lease_id = document["lease_id"]
    if not isinstance(lease_id, str) or not re.fullmatch(r"[0-9a-f]{32}", lease_id):
        raise InvalidLease("invalid_lease_id")
    if document["configuration_digest"] != settings.catalog_digest:
        raise InvalidLease("node_configuration_mismatch")
    issued, expiry = document["issued_at"], document["expires_at"]
    if type(issued) is not int or type(expiry) is not int or not 0 <= issued < expiry <= 253402300799:
        raise InvalidLease("invalid_lease_expiry")
    duration = expiry - issued
    if not 1 < duration <= MAX_LEASE_SECONDS:
        raise InvalidLease("invalid_lease_duration")
    if type(request_started) not in (int, float) or not math.isfinite(request_started) or request_started > clock.monotonic():
        raise InvalidLease("invalid_request_start")
    # issued_at is integer UTC rounded down by the backend. Removing one
    # second conservatively covers that quantization even on a slow node clock.
    deadline = request_started + duration - 1
    if deadline <= clock.monotonic() or expiry <= clock.wall():
        raise InvalidLease("invalid_lease_expiry")
    try:
        clients = validate_clients(document["clients"])
    except ConfigurationError:
        raise InvalidLease("invalid_lease_clients") from None
    # Using server-relative duration handles initial node clock skew as well as
    # later clock rollback. Starting at FETCH START (not response receipt) also
    # subtracts network delay and never stretches an expiring account grant.
    return Lease(lease_id, revision, expiry, clients, deadline)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class BackendTransport:
    def __init__(self, settings: NodeSettings):
        self.settings = settings
        self.base = settings.backend_origin.rstrip("/") + "/v1/vpn/nodes/" + settings.node_id
        # No environment proxies, no redirect forwarding, ordinary CA and
        # hostname verification. There is no insecure-TLS configuration option.
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        )

    def _request(self, suffix: str, payload: dict | None = None) -> bytes:
        headers = {
            "Authorization": "Bearer " + self.settings.node_token,
            "Accept": "application/json", "Accept-Encoding": "identity",
            "User-Agent": "AriVPN-Node/1",
        }
        data = None
        if payload is not None:
            data = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.base + suffix, data=data, headers=headers)
        try:
            with self.opener.open(request, timeout=HTTP_TIMEOUT) as response:
                if response.status != 200:
                    raise InvalidLease("unexpected_backend_status")
                content_length = response.headers.get("Content-Length")
                if content_length is not None:
                    if not re.fullmatch(r"[0-9]{1,12}", content_length) or int(content_length) > MAX_BODY_BYTES:
                        raise InvalidLease("backend_body_too_large")
                if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                    raise InvalidLease("unexpected_backend_encoding")
                if response.headers.get_content_type() != "application/json":
                    raise InvalidLease("unexpected_backend_content_type")
                result = response.read(MAX_BODY_BYTES + 1)
                if len(result) > MAX_BODY_BYTES:
                    raise InvalidLease("backend_body_too_large")
                return result
        except urllib.error.HTTPError as error:
            if error.code == 429 or 500 <= error.code <= 599:
                raise TransportError("backend_temporarily_unavailable") from None
            # In particular, credentials revoked (401/403), removed node (404)
            # and redirects invalidate a node immediately.
            raise InvalidLease("backend_rejected_node") from None
        except (urllib.error.URLError, OSError, TimeoutError):
            raise TransportError("backend_transport_failure") from None

    def fetch(self) -> object:
        try:
            return strict_json(self._request("/lease"))
        except ConfigurationError:
            raise InvalidLease("invalid_backend_json") from None

    def acknowledge(self, lease_id: str, revision: str, expires_at: int, ready: bool) -> None:
        if not isinstance(lease_id, str) or not re.fullmatch(r"[0-9a-f]{32}", lease_id) or not isinstance(revision, str) or not _HEX64.fullmatch(revision) or type(expires_at) is not int or not 0 < expires_at <= 253402300799 or type(ready) is not bool:
            raise InvalidLease("invalid_acknowledgement")
        self._request("/ack", {"lease_id": lease_id, "revision": revision, "expires_at": expires_at, "ready": ready})


class XrayProcess:
    """Owns one engine process group and an ephemeral 0600 configuration."""

    def __init__(self, binary: str, runtime_dir: str | Path, expected_sha256: str, clock=SystemClock, stopped: threading.Event | None = None):
        self.binary = str(Path(binary).absolute())
        self.runtime_dir = Path(runtime_dir)
        self.active_path = self.runtime_dir / "active.json"
        self.clock = clock
        self.stopped = stopped
        self.process: subprocess.Popen | None = None
        self.settings: NodeSettings | None = None
        if sys.platform != "linux":
            raise EngineError("linux_required")
        self.runtime_dir.mkdir(mode=0o700, parents=False, exist_ok=True)
        info = self.runtime_dir.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid():
            raise EngineError("unsafe_runtime_directory")
        # A restart never resurrects an old lease, even if the process was killed
        # during an atomic config replacement in the previous run.
        self.remove_config()
        self.verify_binary(expected_sha256)

    def verify_binary(self, expected_sha256: str) -> None:
        try:
            self.binary = verify_binary(self.binary, expected_sha256)
        except EngineBinaryError as error:
            raise EngineError(str(error)) from None

    def remove_config(self) -> None:
        self.active_path.unlink(missing_ok=True)
        for path in self.runtime_dir.glob(".candidate-*.json"):
            path.unlink(missing_ok=True)

    def is_running(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def stop(self) -> None:
        process, self.process = self.process, None
        try:
            if process is not None:
                if process.poll() is None:
                    # Immediate stream revocation: no graceful-drain window.
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                try:
                    process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    raise EngineError("engine_did_not_stop") from None
        finally:
            self.remove_config()

    def install_config(self, document: dict, settings: NodeSettings) -> None:
        if self.is_running():
            raise EngineError("engine_must_stop_before_update")
        descriptor, temporary = tempfile.mkstemp(prefix=".candidate-", suffix=".json", dir=self.runtime_dir)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump(document, stream, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                result = subprocess.run(
                    [self.binary, "run", "-test", "-config", temporary],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=8, check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                raise EngineError("engine_config_test_failed") from None
            if result.returncode != 0:
                raise EngineError("engine_config_test_failed")
            os.replace(temporary, self.active_path)
            directory = os.open(self.runtime_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            self.settings = settings
        finally:
            Path(temporary).unlink(missing_ok=True)

    def start(self, deadline: float) -> None:
        if self.is_running() or self.settings is None or not self.active_path.is_file() or self.clock.monotonic() >= deadline or (self.stopped is not None and self.stopped.is_set()):
            raise EngineError("engine_start_not_permitted")
        wrapper = str(Path(__file__).with_name("child.py"))
        try:
            self.process = subprocess.Popen(
                [sys.executable, wrapper, str(os.getpid()), self.binary, "run", "-config", str(self.active_path)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                close_fds=True, start_new_session=True,
            )
        except OSError:
            raise EngineError("engine_start_failed") from None
        # ACK means tested config + live child + local listener, not a claim of
        # measured international throughput or end-user reachability.
        address = ipaddress.ip_address(self.settings.listen_address)
        host = ("::1" if address.version == 6 else "127.0.0.1") if address.is_unspecified else str(address)
        until = min(deadline, self.clock.monotonic() + 3.0)
        started = self.clock.monotonic()
        while self.clock.monotonic() < until:
            if self.stopped is not None and self.stopped.is_set():
                break
            if not self.is_running():
                break
            if self.clock.monotonic() - started >= 0.15:
                try:
                    with socket.create_connection((host, self.settings.listen_port), timeout=0.10):
                        if self.is_running():
                            return
                except OSError:
                    pass
            time.sleep(0.02)
        self.stop()
        raise EngineError("engine_not_ready")


class NodeAgent:
    def __init__(self, settings: NodeSettings, engine, clock=SystemClock, event: Callable[[str], None] | None = None):
        self.settings = settings
        self.engine = engine
        self.clock = clock
        self.event = event or (lambda code: logging.info("%s", code))
        self.lease: Lease | None = None
        self.fingerprint: str | None = None

    @property
    def ready(self) -> bool:
        return self.lease is not None and self.engine.is_running() and self.remaining() > 0

    def remaining(self) -> float:
        if self.lease is None:
            return 0.0
        return max(0.0, min(self.lease.deadline - self.clock.monotonic(), self.lease.expires_at - self.clock.wall()))

    def fail_closed(self, reason: str) -> None:
        had_lease = self.lease is not None or self.engine.is_running()
        self.lease = None
        self.fingerprint = None
        self.engine.stop()
        if had_lease:
            self.event(reason)

    def tick(self) -> None:
        if self.lease is None:
            return
        if self.remaining() <= 0:
            self.fail_closed("lease_expired")
        elif not self.engine.is_running():
            self.fail_closed("engine_exited")

    def accept_lease(self, document: object, request_started: float) -> tuple[str, bool]:
        try:
            lease = parse_lease(document, self.settings, request_started, self.clock)
        except InvalidLease:
            self.fail_closed("invalid_lease")
            raise
        compiled = compile_server_config(self.settings, lease.clients)
        fingerprint = hashlib.sha256(json.dumps(compiled, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        self.tick()
        if self.ready and self.fingerprint == fingerprint and self.lease.revision == lease.revision:
            self.lease = lease
            return lease.revision, True
        # Stop first, including already authenticated connections. A failed
        # update can never silently continue serving an old/revoked UUID.
        self.fail_closed("membership_changed")
        try:
            self.engine.install_config(compiled, self.settings)
            if self.clock.monotonic() >= lease.deadline or self.clock.wall() >= lease.expires_at:
                raise EngineError("lease_expired_during_install")
            self.engine.start(lease.deadline)
            if self.clock.monotonic() >= lease.deadline or self.clock.wall() >= lease.expires_at or not self.engine.is_running():
                raise EngineError("lease_expired_during_start")
        except (EngineError, OSError):
            self.fail_closed("engine_apply_failed")
            return lease.revision, False
        self.lease, self.fingerprint = lease, fingerprint
        self.event("lease_applied")
        return lease.revision, True


def notify_systemd(message: str) -> None:
    target = os.environ.get("NOTIFY_SOCKET")
    if not target or target[0] not in ("/", "@"):
        return
    if target[0] == "@":
        target = "\0" + target[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as connection:
            connection.settimeout(0.1)
            connection.connect(target)
            connection.sendall(message.encode("ascii"))
    except OSError:
        # A running systemd watchdog will kill the service if notifications
        # fail. Direct test runs have no systemd socket.
        pass


def bounded_operation(operation, agent: NodeAgent, stopped: threading.Event, timeout: float = HTTP_TIMEOUT):
    """Keep enforcing the lease while HTTPS headers/body arrive or stall.

    urllib's socket timeout alone is not a total deadline against slow-drip
    responses. One daemon worker is used; on a total timeout the process exits
    with Xray stopped, rather than accumulating abandoned worker threads.
    """
    results: queue.Queue = queue.Queue(maxsize=1)

    def work() -> None:
        try:
            results.put((True, operation()))
        except BaseException as error:
            results.put((False, error))

    threading.Thread(target=work, name="backend-request", daemon=True).start()
    deadline = agent.clock.monotonic() + timeout
    while True:
        if stopped.is_set():
            agent.fail_closed("shutdown")
            raise Shutdown("shutdown")
        agent.tick()
        notify_systemd("WATCHDOG=1")
        remaining = deadline - agent.clock.monotonic()
        if remaining <= 0:
            agent.fail_closed("backend_request_timed_out")
            raise WorkerTimeout("backend_request_timed_out")
        wait = min(MONITOR_INTERVAL, remaining)
        if agent.lease is not None:
            wait = min(wait, max(0.001, agent.remaining()))
        try:
            success, value = results.get(timeout=wait)
        except queue.Empty:
            continue
        agent.tick()
        if success:
            return value
        if isinstance(value, (AgentError, ConfigurationError)):
            raise value
        raise TransportError("backend_worker_failed") from None


def run(agent: NodeAgent, transport, stopped: threading.Event) -> None:
    next_poll = 0.0
    possibly_ready: tuple[str, str, int] | None = None
    notify_systemd("READY=1\nSTATUS=Waiting for a fresh node lease")
    while not stopped.is_set():
        agent.tick()
        notify_systemd("WATCHDOG=1")
        if possibly_ready is not None and not agent.ready:
            lease_id, revision, expiry = possibly_ready
            try:
                bounded_operation(lambda: transport.acknowledge(lease_id, revision, expiry, False), agent, stopped)
            except WorkerTimeout:
                raise
            except (InvalidLease, TransportError):
                # The controller may already have expired or superseded the lease.
                agent.event("backend_readiness_withdrawal_unconfirmed")
            possibly_ready = None
            next_poll = 0.0
        if agent.clock.monotonic() >= next_poll:
            try:
                request_started = agent.clock.monotonic()
                document = bounded_operation(transport.fetch, agent, stopped)
                revision, ready = agent.accept_lease(document, request_started)
                lease_id = document["lease_id"]
                expiry = document["expires_at"]
                # A failed HTTP response does not prove that the server missed
                # the ACK. A fresh lease of the same revision can also inherit
                # the old positive ACK until we replace it.
                if ready or possibly_ready is not None:
                    possibly_ready = lease_id, revision, expiry
                bounded_operation(lambda: transport.acknowledge(lease_id, revision, expiry, ready), agent, stopped)
                if not ready:
                    possibly_ready = None
            except WorkerTimeout:
                raise
            except InvalidLease:
                agent.fail_closed("backend_rejected_lease")
            except TransportError:
                # A transient failure does not refresh or stretch the lease.
                agent.event("backend_unavailable")
            interval = min(POLL_INTERVAL, max(1.0, agent.remaining() / 3)) if agent.ready else 3.0
            next_poll = agent.clock.monotonic() + interval
        wait = MONITOR_INTERVAL
        if agent.lease is not None:
            wait = min(wait, max(0.001, agent.remaining()))
        stopped.wait(wait)


def main() -> int:
    parser = argparse.ArgumentParser(description="AriVPN owned-node supervisor; requires a fresh backend lease")
    parser.add_argument("--config", required=True)
    parser.add_argument("--xray", required=True)
    parser.add_argument("--xray-sha256", required=True, help="SHA-256 of the operator-verified pinned Xray executable")
    parser.add_argument("--runtime-dir", required=True)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    stopped = threading.Event()
    signal.signal(signal.SIGTERM, lambda signum, frame: stopped.set())
    signal.signal(signal.SIGINT, lambda signum, frame: stopped.set())
    engine = None
    try:
        settings = load_settings(args.config)
        engine = XrayProcess(args.xray, args.runtime_dir, args.xray_sha256, stopped=stopped)
        agent = NodeAgent(settings, engine)
        run(agent, BackendTransport(settings), stopped)
        return 0
    except Shutdown:
        return 0
    except Exception:
        # Never print request URLs, tokens, UUIDs, private keys, tracebacks or
        # Xray diagnostics (some config errors repeat the supplied secrets).
        logging.error("node_agent_failed")
        return 1
    finally:
        if engine is not None:
            try:
                engine.stop()
            except Exception:
                logging.error("node_stop_failed")
        notify_systemd("STOPPING=1")


if __name__ == "__main__":
    raise SystemExit(main())
