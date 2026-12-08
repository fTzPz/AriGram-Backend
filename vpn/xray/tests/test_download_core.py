import contextlib
import hashlib
import io
from pathlib import Path
import shutil
import stat
import tempfile
import unittest
from unittest.mock import Mock, patch
import urllib.error
import urllib.request
import zipfile

from vpn.xray import download_core as core


class ReleaseResponse(io.BytesIO):
    status = 200

    def __init__(self, payload: bytes, headers=None):
        super().__init__(payload)
        self.headers = headers or {}

    def geturl(self):
        return "https://release-assets.githubusercontent.com/official-fixture"


class PinnedDownloadTests(unittest.TestCase):
    def setUp(self):
        self.resources = contextlib.ExitStack()
        self.addCleanup(self.resources.close)
        self.root = Path(self.resources.enter_context(tempfile.TemporaryDirectory()))
        self.archive = self.root / "fixture.zip"
        self.output = self.root / "verified-xray"
        self.payload = b"\x7fELF verified test executable fixture\n"
        self.resources.enter_context(patch.object(core.platform, "system", return_value="Linux"))
        self.resources.enter_context(patch.object(core.platform, "machine", return_value="x86_64"))

    def fixture(self, entries=None):
        if entries is None:
            entries = [("xray", self.payload, stat.S_IFREG | 0o755)]
        with zipfile.ZipFile(self.archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
            for name, body, mode in entries:
                entry = zipfile.ZipInfo(name)
                entry.external_attr = mode << 16
                entry.compress_type = zipfile.ZIP_DEFLATED
                bundle.writestr(entry, body)
        self.resources.enter_context(patch.object(core, "ARCHIVE_SHA256", hashlib.sha256(self.archive.read_bytes()).hexdigest()))
        self.resources.enter_context(patch.object(core, "EXECUTABLE_SHA256", hashlib.sha256(self.payload).hexdigest()))
        self.resources.enter_context(patch.object(core, "_download", side_effect=lambda path: shutil.copyfile(self.archive, path)))

    def test_verified_executable_is_published_without_extracting_other_members(self):
        self.fixture([
            ("xray", self.payload, stat.S_IFREG | 0o755),
            ("../outside", b"unrelated archive entry", stat.S_IFREG | 0o644),
            ("folder/xray", b"not the selected member", stat.S_IFREG | 0o755),
        ])
        result = core.download_core(self.output)
        self.assertEqual(result, self.output)
        self.assertEqual(result.read_bytes(), self.payload)
        self.assertEqual(stat.S_IMODE(result.stat().st_mode), 0o755)
        self.assertEqual(set(path.name for path in self.root.iterdir()), {"fixture.zip", "verified-xray"})
        self.assertFalse((self.root.parent / "outside").exists())

    def test_archive_digest_is_verified_before_zip_is_opened(self):
        self.fixture()
        self.archive.write_bytes(b"tampered archive")
        with patch.object(core.zipfile, "ZipFile") as opened:
            with self.assertRaisesRegex(core.DownloadError, "archive_digest_mismatch"):
                core.download_core(self.output)
            opened.assert_not_called()
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.root.iterdir()), [self.archive])

    def test_executable_digest_is_verified_before_publishing(self):
        self.fixture()
        with patch.object(core, "EXECUTABLE_SHA256", "0" * 64):
            with self.assertRaisesRegex(core.DownloadError, "executable_digest_mismatch"):
                core.download_core(self.output)
        self.assertFalse(self.output.exists())

    def test_missing_duplicate_and_symlink_executables_are_rejected(self):
        cases = [
            [("folder/xray", self.payload, stat.S_IFREG | 0o755)],
            [("xray", self.payload, stat.S_IFREG | 0o755)] * 2,
            [("xray", b"/outside", stat.S_IFLNK | 0o777)],
        ]
        for entries in cases:
            with self.subTest(entries=[item[0] for item in entries]):
                with patch("warnings.warn"):
                    self.fixture(entries)
                with self.assertRaises(core.DownloadError):
                    core.download_core(self.output)
                self.assertFalse(self.output.exists())

    def test_expansion_limit_applies_to_compressed_executable(self):
        self.fixture([("xray", b"x" * 5000, stat.S_IFREG | 0o755)])
        self.assertLess(self.archive.stat().st_size, 1024)
        with patch.object(core, "MAX_BYTES", 1024):
            with self.assertRaisesRegex(core.DownloadError, "executable_too_large"):
                core.download_core(self.output)
        self.assertFalse(self.output.exists())

    def test_existing_file_and_dangling_symlink_are_never_overwritten(self):
        self.output.write_bytes(b"keep existing file")
        with patch.object(core, "_download") as download:
            with self.assertRaisesRegex(core.DownloadError, "destination_already_exists"):
                core.download_core(self.output)
            download.assert_not_called()
        self.assertEqual(self.output.read_bytes(), b"keep existing file")
        self.output.unlink()
        self.output.symlink_to(self.root / "absent-target")
        with self.assertRaisesRegex(core.DownloadError, "destination_already_exists"):
            core.download_core(self.output)
        self.assertTrue(self.output.is_symlink())
        self.assertFalse((self.root / "absent-target").exists())

    def test_destination_created_during_download_wins_without_partial_overwrite(self):
        self.fixture()

        def raced_download(path):
            shutil.copyfile(self.archive, path)
            self.output.write_bytes(b"owned by concurrent writer")

        with patch.object(core, "_download", side_effect=raced_download):
            with self.assertRaisesRegex(core.DownloadError, "destination_already_exists"):
                core.download_core(self.output)
        self.assertEqual(self.output.read_bytes(), b"owned by concurrent writer")
        self.assertEqual(set(path.name for path in self.root.iterdir()), {"fixture.zip", "verified-xray"})

    def test_wrong_platform_is_rejected_before_download(self):
        with patch.object(core.platform, "machine", return_value="aarch64"), patch.object(core, "_download") as download:
            with self.assertRaisesRegex(core.DownloadError, "linux_x64_required"):
                core.download_core(self.output)
            download.assert_not_called()
        self.assertFalse(self.output.exists())


class DownloadTransportTests(unittest.TestCase):
    def test_unknown_length_and_oversized_content_length_are_bounded(self):
        for headers in ({}, {"Content-Length": "9"}, {"Content-Length": "invalid"}):
            with self.subTest(headers=headers), tempfile.TemporaryDirectory() as temporary:
                response = ReleaseResponse(b"123456789", headers)
                opener = Mock()
                opener.open.return_value = response
                with patch.object(core.urllib.request, "build_opener", return_value=opener), patch.object(core, "MAX_BYTES", 8):
                    with self.assertRaisesRegex(core.DownloadError, "archive_too_large"):
                        core._download(Path(temporary) / "release.zip")

    def test_only_expected_https_release_hosts_are_allowed_on_redirect(self):
        handler = core.ReleaseRedirect()
        request = urllib.request.Request(core.RELEASE_URL)
        for url in ("http://github.com/release", "https://example.invalid/release",
                    "https://github.com.evil.invalid/release", "https://user@github.com/release",
                    "https://github.com:8443/release", "file:///tmp/release.zip"):
            with self.subTest(url=url), self.assertRaisesRegex(core.DownloadError, "unexpected_release_redirect"):
                handler.redirect_request(request, None, 302, "Found", {}, url)
        redirect = handler.redirect_request(request, None, 302, "Found", {},
                                            "https://release-assets.githubusercontent.com/official-fixture")
        self.assertEqual(redirect.full_url, "https://release-assets.githubusercontent.com/official-fixture")

    def test_slow_download_has_a_total_deadline(self):
        opener = Mock()
        opener.open.return_value = ReleaseResponse(b"1234")
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(core.urllib.request, "build_opener", return_value=opener), patch.object(core.time, "monotonic", side_effect=[0, 1, core.DOWNLOAD_SECONDS + 1]):
                with self.assertRaisesRegex(core.DownloadError, "download_timed_out"):
                    core._download(Path(temporary) / "release.zip")

    def test_network_diagnostics_do_not_echo_remote_error_content(self):
        opener = Mock()
        opener.open.side_effect = urllib.error.URLError("sensitive remote diagnostics")
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(core.urllib.request, "build_opener", return_value=opener):
                with self.assertRaises(core.DownloadError) as error:
                    core._download(Path(temporary) / "release.zip")
        self.assertEqual(str(error.exception), "release_download_failed")


if __name__ == "__main__":
    unittest.main()
