"""Verify the operator-pinned Xray executable without exposing diagnostics."""

from __future__ import annotations

import errno
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess

try:
    from .config import XRAY_VERSION
except ImportError:
    from config import XRAY_VERSION  # type: ignore[no-redef]


class EngineBinaryError(RuntimeError):
    """Only fixed public error codes may cross the diagnostic boundary."""


def verify_binary(binary: str | Path, expected_sha256: str) -> str:
    """Return an absolute path only after permissions, SHA-256 and version pass.

    The digest must come from the operator's independently verified release.
    A self-computed digest alone does not establish the download's provenance.
    """
    if not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise EngineBinaryError("missing_binary_digest")
    path = str(Path(binary).absolute())
    try:
        # Inspect non-regular paths without blocking on a FIFO writer first.
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            info = os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or info.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID)
                    or info.st_uid not in (0, os.geteuid()) or info.st_size > 100 * 1024 * 1024):
                raise EngineBinaryError("unsafe_binary_permissions")
            # File capabilities/setuid can clear Linux PDEATHSIG on exec.
            try:
                if os.getxattr(descriptor, "security.capability"):
                    raise EngineBinaryError("binary_file_capabilities_not_permitted")
            except OSError as error:
                if error.errno not in (errno.ENODATA, errno.ENOTSUP):
                    raise EngineBinaryError("binary_capability_check_failed") from None
            digest = hashlib.sha256()
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            if digest.hexdigest() != expected_sha256:
                raise EngineBinaryError("binary_digest_mismatch")
        finally:
            os.close(descriptor)
        result = subprocess.run(
            [path, "version"], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=3, check=False,
        )
        if result.returncode != 0 or not result.stdout.startswith(("Xray " + XRAY_VERSION + " ").encode("ascii")):
            raise EngineBinaryError("unsupported_xray_version")
    except (OSError, subprocess.TimeoutExpired):
        raise EngineBinaryError("binary_verification_failed") from None
    return path
