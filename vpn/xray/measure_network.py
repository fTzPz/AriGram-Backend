"""Bounded real-probe batches for an operator-declared network and coarse site.

Labels do not detect a SIM, interface, public IP, or location. Results describe
HTTPS reachability/latency for this context, never throughput or an SLA.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
import math
import os
from pathlib import Path
import re
import statistics
import tempfile
import time

try:
    from .probe import probe
except ImportError:
    from probe import probe  # type: ignore[no-redef]


NETWORKS = ("t2_mobile", "mts_mobile", "megafon_mobile", "beeline_mobile", "yota_mobile", "other_mobile", "wifi")
CONDITIONS = ("normal", "restricted", "allowlist_observed", "unknown")
MAX_NODES = 32
MIN_SAMPLES = 3
MAX_ATTEMPTS = 10
FRESHNESS_SECONDS = 300
_LABEL = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}\Z")
_NODE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,31}\Z")
_MAX_TIMESTAMP = 253402300799
_MAX_LATENCY_MS = 60000
_ERROR_CODES = frozenset({
    "invalid_profile", "invalid_node_id", "unsafe_profile_permissions", "profile_unreadable",
    "profile_expired", "duplicate_node_id", "node_not_found", "probe_timed_out", "response_too_large",
    "invalid_probe_url", "proxy_closed_connection", "proxy_authentication_failed",
    "proxy_connection_rejected", "invalid_proxy_response", "unexpected_http_status",
    "unsupported_response_encoding", "incomplete_http_response", "linux_required", "invalid_probe_options",
    "tls_verification_required", "engine_config_rejected", "engine_exited", "engine_not_ready",
    "tls_certificate_rejected", "probe_connection_failed", "probe_failed", "invalid_probe_result",
    "missing_binary_digest", "unsafe_binary_permissions", "binary_file_capabilities_not_permitted",
    "binary_capability_check_failed", "binary_digest_mismatch", "unsupported_xray_version",
    "binary_verification_failed",
})


class MeasurementError(RuntimeError):
    """Fixed public error codes only."""


def _context(network: object, site: object) -> bool:
    return network in NETWORKS and isinstance(site, str) and bool(_LABEL.fullmatch(site))


def _validate_options(node_ids, network, site, attempts, timeout, expected_status) -> None:
    if (not isinstance(node_ids, (list, tuple)) or not 1 <= len(node_ids) <= MAX_NODES
            or any(not isinstance(node, str) or not _NODE_ID.fullmatch(node) for node in node_ids)
            or len(set(node_ids)) != len(node_ids)):
        raise MeasurementError("invalid_node_selection")
    if not _context(network, site):
        raise MeasurementError("invalid_network_context")
    if type(attempts) is not int or not MIN_SAMPLES <= attempts <= MAX_ATTEMPTS:
        raise MeasurementError("invalid_attempts")
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 1 <= timeout <= 30:
        raise MeasurementError("invalid_timeout")
    if type(expected_status) is not int or expected_status not in (200, 204):
        raise MeasurementError("invalid_expected_status")


def _timestamp(clock) -> int:
    value = clock()
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= _MAX_TIMESTAMP:
        raise MeasurementError("invalid_clock")
    return int(value)


def _sample(result: object, node_id: str, measured_at: int) -> dict:
    record = {"measured_at": measured_at, "ok": False, "latency_ms": None, "error_code": "invalid_probe_result"}
    if not isinstance(result, dict) or result.get("node_id") != node_id:
        return record
    latency = result.get("latency_ms")
    if (result.get("ok") is True and result.get("error_code") is None
            and type(latency) is int and 0 <= latency <= _MAX_LATENCY_MS):
        record.update(ok=True, latency_ms=latency, error_code=None)
    elif result.get("ok") is False:
        code = result.get("error_code")
        record["error_code"] = code if isinstance(code, str) and code in _ERROR_CODES else "probe_failed"
    # Failure timings and all unknown fields are deliberately discarded.
    return record


def _valid_sample(record: object) -> bool:
    if (not isinstance(record, dict) or set(record) != {"measured_at", "ok", "latency_ms", "error_code"}
            or type(record["measured_at"]) is not int or not 0 <= record["measured_at"] <= _MAX_TIMESTAMP
            or type(record["ok"]) is not bool):
        return False
    if record["ok"]:
        return (record["error_code"] is None and type(record["latency_ms"]) is int
                and 0 <= record["latency_ms"] <= _MAX_LATENCY_MS)
    return (record["latency_ms"] is None and isinstance(record["error_code"], str)
            and record["error_code"] in _ERROR_CODES)


def _aggregate(records: list[dict]) -> dict:
    successful = sorted(record["latency_ms"] for record in records if record["ok"])
    count, successes = len(records), len(successful)
    return {
        "samples": count, "successes": successes,
        "success_rate": successes / count if count else 0.0,
        "median_ms": statistics.median(successful) if successful else None,
        # Nearest-rank percentile. With <=10 samples this is the slowest success.
        "p95_ms": successful[math.ceil(.95 * successes) - 1] if successful else None,
        "errors": dict(sorted(Counter(record["error_code"] for record in records if not record["ok"]).items())),
    }


def _rank(node: dict) -> tuple:
    return (-node["success_rate"], node["p95_ms"] if node["p95_ms"] is not None else math.inf, node["node_id"])


def recommend(report: object, network: str, site: str, now: float | None = None, *,
              condition: str = "normal") -> dict | None:
    """Recompute a provisional candidate from fresh samples in this exact context.

    Never trust an older serialized recommendation or its cached aggregates.
    A candidate needs >=3 fresh samples and no failure among those samples.
    """
    current = time.time() if now is None else now
    if (condition not in CONDITIONS or not _context(network, site) or type(current) not in (int, float) or not math.isfinite(current)
            or not 0 <= current <= _MAX_TIMESTAMP or not isinstance(report, dict)
            or type(report.get("version")) is not int or report["version"] != 1
            or report.get("network") != network or report.get("site") != site
            or report.get("condition") != condition
            or report.get("labels_declared") is not True):
        return None
    if (type(report.get("started_at")) is not int or type(report.get("completed_at")) is not int
            or not 0 <= report["started_at"] <= report["completed_at"] <= current):
        return None
    nodes = report.get("nodes")
    if not isinstance(nodes, list) or not 1 <= len(nodes) <= MAX_NODES:
        return None
    seen, candidates = set(), []
    for node in nodes:
        if (not isinstance(node, dict) or not isinstance(node.get("node_id"), str)
                or not _NODE_ID.fullmatch(node["node_id"]) or node["node_id"] in seen):
            return None
        seen.add(node["node_id"])
        records = node.get("measurements")
        if (not isinstance(records, list) or not 1 <= len(records) <= MAX_ATTEMPTS
                or any(not _valid_sample(record) for record in records)):
            continue
        if any(not report["started_at"] <= record["measured_at"] <= report["completed_at"] for record in records):
            return None
        fresh = [record for record in records if current - record["measured_at"] < FRESHNESS_SECONDS]
        aggregate = _aggregate(fresh)
        if aggregate["samples"] < MIN_SAMPLES or aggregate["successes"] != aggregate["samples"]:
            continue
        candidates.append({
            "node_id": node["node_id"], "network": network, "site": site, "condition": condition,
            **{key: aggregate[key] for key in ("samples", "successes", "success_rate", "median_ms", "p95_ms")},
            "valid_until": min(record["measured_at"] for record in fresh) + FRESHNESS_SECONDS,
        })
    return min(candidates, key=_rank) if candidates else None


def measure(profile_path: str | Path, node_ids: list[str], binary: str | Path, expected_sha256: str,
            url: str, network: str, site: str, attempts: int = 5, timeout: float = 10,
            expected_status: int = 204, *, condition: str = "normal", probe_runner=None, clock=None) -> dict:
    """Make a finite round-robin batch; the CLI always uses the real probe."""
    _validate_options(node_ids, network, site, attempts, timeout, expected_status)
    if condition not in CONDITIONS:
        raise MeasurementError("invalid_network_condition")
    runner = probe if probe_runner is None else probe_runner
    now = time.time if clock is None else clock
    started_at = _timestamp(now)
    observations = {node_id: [] for node_id in node_ids}
    for _ in range(attempts):
        for node_id in node_ids:
            try:
                result = runner(profile_path=profile_path, node_id=node_id, binary=binary,
                                expected_sha256=expected_sha256, url=url,
                                expected_status=expected_status, timeout=timeout)
            except Exception:
                # An unexpected exception must not disclose a URL or credential.
                result = {"node_id": node_id, "ok": False, "error_code": "probe_failed"}
            observations[node_id].append(_sample(result, node_id, _timestamp(now)))
    nodes = [{"node_id": node_id, **_aggregate(records), "measurements": records}
             for node_id, records in observations.items()]
    nodes.sort(key=_rank)
    report = {
        "version": 1, "network": network, "site": site, "condition": condition, "labels_declared": True,
        "started_at": started_at, "completed_at": _timestamp(now),
        "attempts_per_node": attempts, "planned_attempts": len(node_ids) * attempts,
        "timeout_seconds": timeout, "freshness_seconds": FRESHNESS_SECONDS,
        "minimum_samples": MIN_SAMPLES, "required_success_rate": 1.0, "nodes": nodes,
    }
    report["recommendation"] = recommend(report, network, site, now=now(), condition=condition)
    report["status"] = "provisional_probe_candidate" if report["recommendation"] else "unverified"
    return report


def _new_output(path: str | Path) -> Path:
    output = Path(path)
    try:
        output.lstat()
    except FileNotFoundError:
        return output
    except OSError:
        raise MeasurementError("output_unwritable") from None
    raise MeasurementError("output_exists")


def write_report(path: str | Path, report: dict) -> None:
    """Publish a complete 0600 JSON file atomically, never replace an existing path."""
    output = _new_output(path)
    temporary = None
    try:
        descriptor, temporary = tempfile.mkstemp(prefix=".arivpn-measure-", suffix=".json", dir=output.parent)
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        # Unlike replace/rename, link is an atomic no-overwrite operation.
        os.link(temporary, output, follow_symlinks=False)
    except FileExistsError:
        raise MeasurementError("output_exists") from None
    except (OSError, ValueError, TypeError):
        raise MeasurementError("output_write_failed") from None
    finally:
        if temporary is not None:
            try:
                Path(temporary).unlink(missing_ok=True)
            except OSError:
                raise MeasurementError("output_cleanup_failed") from None


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise MeasurementError("invalid_arguments")


def main() -> int:
    parser = _Parser(description=__doc__)
    parser.add_argument("--profile", required=True, help="Private 0600 AriGram JSON subscription file")
    parser.add_argument("--node-id", action="append", required=True, help="Repeat for 1-32 unique nodes")
    parser.add_argument("--xray", required=True)
    parser.add_argument("--xray-sha256", required=True)
    parser.add_argument("--url", required=True, help="Operator HTTPS health URL without credentials/query/fragment")
    parser.add_argument("--expected-status", type=int, choices=(200, 204), default=204)
    parser.add_argument("--network", choices=NETWORKS, required=True, help="Operator-declared connection type")
    parser.add_argument("--site", required=True, help="Coarse operator label: 1-32 lowercase letters/digits/_/-")
    parser.add_argument("--condition", choices=CONDITIONS, default="unknown",
                        help="Declared observed network condition; never auto-detected")
    parser.add_argument("--attempts", type=int, default=5, help="3-10 probes per node, default 5")
    parser.add_argument("--timeout", type=float, default=10, help="1-30 seconds per probe's HTTPS exchange")
    parser.add_argument("--output", required=True, help="New 0600 JSON file; existing paths are never replaced")
    try:
        args = parser.parse_args()
        _new_output(args.output)
        report = measure(args.profile, args.node_id, args.xray, args.xray_sha256, args.url,
                         args.network, args.site, args.attempts, args.timeout, args.expected_status,
                         condition=args.condition)
        write_report(args.output, report)
    except MeasurementError as error:
        print(json.dumps({"status": "unverified", "recommendation": None, "error_code": str(error)}))
        return 2
    except KeyboardInterrupt:
        print(json.dumps({"status": "unverified", "recommendation": None, "error_code": "interrupted"}))
        return 130
    except Exception:
        print(json.dumps({"status": "unverified", "recommendation": None, "error_code": "measurement_failed"}))
        return 2
    print(json.dumps(report, ensure_ascii=True, allow_nan=False, separators=(",", ":")))
    return 0 if report["recommendation"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
