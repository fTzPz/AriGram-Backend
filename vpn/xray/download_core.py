"""Download one pinned, verified Linux x64 Xray release without overwriting files."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import platform
import re
import ssl
import stat
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import zipfile


VERSION = "26.11.9"
RELEASE_URL = "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip"
ARCHIVE_SHA256 = "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82"
EXECUTABLE_SHA256 = "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"
MAX_BYTES = 64 * 1024 * 1024
CHUNK_BYTES = 64 * 1024
SOCKET_TIMEOUT = 10
DOWNLOAD_SECONDS = 120
RELEASE_HOSTS = frozenset({"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"})


class DownloadError(RuntimeError):
    """Only fixed error codes cross the CLI diagnostic boundary."""


def _release_url(url: str) -> bool:
    try:
        value = urlsplit(url)
        return (value.scheme == "https" and value.hostname in RELEASE_HOSTS
                and value.port in (None, 443) and value.username is None
                and value.password is None and not value.fragment)
    except (TypeError, ValueError):
        return False


class ReleaseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _release_url(newurl):
            raise DownloadError("unexpected_release_redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _download(archive: Path) -> None:
    # This public, credential-free download may use the operator's ordinary
    # HTTPS proxy. CA/hostname checks and both pinned hashes remain mandatory.
    opener = urllib.request.build_opener(
        ReleaseRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )
    request = urllib.request.Request(RELEASE_URL, headers={
        "Accept": "application/octet-stream", "Accept-Encoding": "identity",
        "User-Agent": "AriVPN-Pinned-Core/1",
    })
    deadline = time.monotonic() + DOWNLOAD_SECONDS
    try:
        with opener.open(request, timeout=SOCKET_TIMEOUT) as response, archive.open("xb") as output:
            if response.status != 200 or not _release_url(response.geturl()):
                raise DownloadError("unexpected_release_response")
            length = response.headers.get("Content-Length")
            if length is not None and (not re.fullmatch(r"[0-9]{1,12}", length) or int(length) > MAX_BYTES):
                raise DownloadError("release_archive_too_large")
            if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise DownloadError("unexpected_release_encoding")
            total = 0
            while True:
                if time.monotonic() >= deadline:
                    raise DownloadError("release_download_timed_out")
                # read1 returns available bytes after at most one underlying
                # read; a slow drip cannot reset the total deadline per chunk.
                block = response.read1(min(CHUNK_BYTES, MAX_BYTES - total + 1))
                if not block:
                    break
                total += len(block)
                if total > MAX_BYTES:
                    raise DownloadError("release_archive_too_large")
                output.write(block)
    except (urllib.error.URLError, OSError, TimeoutError):
        raise DownloadError("release_download_failed") from None


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as stream:
        while block := stream.read(CHUNK_BYTES):
            total += len(block)
            if total > MAX_BYTES:
                raise DownloadError("release_file_too_large")
            digest.update(block)
    return digest.hexdigest()


def _extract(archive: Path, executable: Path) -> None:
    if _sha256(archive) != ARCHIVE_SHA256:
        raise DownloadError("release_archive_digest_mismatch")
    try:
        with zipfile.ZipFile(archive) as bundle:
            matches = [entry for entry in bundle.infolist() if entry.filename == "xray"]
            if len(matches) != 1:
                raise DownloadError("release_executable_missing_or_duplicated")
            entry = matches[0]
            kind = stat.S_IFMT(entry.external_attr >> 16)
            if entry.is_dir() or kind not in (0, stat.S_IFREG) or entry.flag_bits & 1:
                raise DownloadError("release_executable_not_regular")
            if not 0 < entry.file_size <= MAX_BYTES:
                raise DownloadError("release_executable_too_large")
            total = 0
            digest = hashlib.sha256()
            # Never extractall: all archive names except this exact member are
            # ignored, and its bytes go into our own private staging filename.
            with bundle.open(entry) as source, executable.open("xb") as output:
                while block := source.read(CHUNK_BYTES):
                    total += len(block)
                    if total > MAX_BYTES:
                        raise DownloadError("release_executable_too_large")
                    digest.update(block)
                    output.write(block)
                if total != entry.file_size or digest.hexdigest() != EXECUTABLE_SHA256:
                    raise DownloadError("release_executable_digest_mismatch")
                output.flush()
                os.fchmod(output.fileno(), 0o755)
                os.fsync(output.fileno())
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError) as error:
        if isinstance(error, DownloadError):
            raise
        raise DownloadError("invalid_release_archive") from None


def download_core(output: str | Path) -> Path:
    if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        raise DownloadError("linux_x64_required")
    destination = Path(output).absolute()
    if os.path.lexists(destination):
        raise DownloadError("destination_already_exists")
    # Staging on the destination filesystem permits an atomic hard link. The
    # link operation fails if another process creates the destination meanwhile.
    with tempfile.TemporaryDirectory(prefix=".arivpn-core-", dir=destination.parent) as temporary:
        archive = Path(temporary) / "release.zip"
        executable = Path(temporary) / "xray"
        _download(archive)
        _extract(archive, executable)
        try:
            os.link(executable, destination, follow_symlinks=False)
        except FileExistsError:
            raise DownloadError("destination_already_exists") from None
        directory = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    return destination


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="New executable path in an existing directory")
    args = parser.parse_args()
    try:
        result = download_core(args.output)
    except DownloadError as error:
        parser.exit(2, f"Xray download failed: {error}.\n")
    except (OSError, ValueError):
        parser.exit(2, "Xray download failed: local_file_error.\n")
    print(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
