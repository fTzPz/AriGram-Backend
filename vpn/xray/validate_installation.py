"""Read-only installation preflight; never contacts the backend or starts a VPN."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

try:
    from .config import ConfigurationError, compile_server_config, load_settings
    from .engine_binary import EngineBinaryError, verify_binary
except ImportError:
    from config import ConfigurationError, compile_server_config, load_settings
    from engine_binary import EngineBinaryError, verify_binary


class InstallationError(RuntimeError):
    """Only a fixed error code is printed, never a private configuration."""


def validate_installation(settings_path: str | Path, expected_node_id: str,
                          binary: str | Path | None = None, digest: str | None = None) -> None:
    settings = load_settings(settings_path)
    if settings.node_id != expected_node_id:
        raise InstallationError("enrollment_node_id_mismatch")
    if (binary is None) != (digest is None):
        raise InstallationError("binary_and_digest_required_together")
    if binary is None:
        return
    executable = verify_binary(binary, digest)
    # load_settings checks exact 0600 ownership against the effective UID.
    # Ansible executes this branch as arivpn-node, not as root. Xray -test only
    # validates config: it neither listens nor receives an authorization lease.
    with tempfile.TemporaryDirectory(prefix="arivpn-install-check-") as directory:
        candidate = Path(directory) / "server.json"
        descriptor = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(compile_server_config(settings, []), stream, separators=(",", ":"))
        try:
            result = subprocess.run(
                [executable, "run", "-test", "-config", str(candidate)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=8, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise InstallationError("engine_configuration_check_failed") from None
        if result.returncode != 0:
            raise InstallationError("engine_configuration_check_failed")


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise InstallationError("invalid_validation_arguments")


def main() -> int:
    parser = _Parser(description=__doc__)
    parser.add_argument("--settings", required=True)
    parser.add_argument("--node-id", required=True)
    parser.add_argument("--xray")
    parser.add_argument("--sha256")
    try:
        args = parser.parse_args()
        validate_installation(args.settings, args.node_id, args.xray, args.sha256)
    except (InstallationError, ConfigurationError, EngineBinaryError) as error:
        parser.exit(2, "Node validation failed: " + str(error) + ".\n")
    except (OSError, ValueError, TypeError):
        parser.exit(2, "Node validation failed: local_file_error.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
