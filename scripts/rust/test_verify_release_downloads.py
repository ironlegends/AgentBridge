#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Contract tests for verify-release-downloads.py with a throwaway P-256 key."""
import gzip
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("verify_release", Path(__file__).with_name("verify-release-downloads.py"))
assert spec is not None and spec.loader is not None
ver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ver)
COMMON = ver.COMMON
NAME = "agent-bridge-2.9.0-x86_64-unknown-linux-gnu-0123456789ab"
NOTICE = "notices/core-inspector/notices/dep/LICENSE"


@unittest.skipUnless(shutil.which("openssl"), "openssl is not installed")
class VerifyDownloadsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.dir = self.root / "downloads"
        self.dir.mkdir()
        self.key, self.public = self.keypair("release")

    def keypair(self, name):
        key, public = self.root / f"{name}.pem", self.root / f"{name}-public.pem"
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key],
                       check=True, capture_output=True)
        subprocess.run(["openssl", "ec", "-in", key, "-pubout", "-out", public], check=True, capture_output=True)
        return key, public

    def cli(self, mode=0o755, notice=b"dependency", extra=()):
        index = {"package": "agent-bridge", "version": "2.9.0", "target": "x86_64-unknown-linux-gnu",
                 "build": {"release_channel": "stable"}, "binary": {"sha256": COMMON.sha256_bytes(b"cli")},
                 "rust_stdlib_notice": {"packaged": COMMON.RUST_STDLIB_NOTICE_ARCNAME,
                                        "sha256": COMMON.sha256_bytes(b"rust")},
                 "packages": [{"notices": [{"packaged": NOTICE, "sha256": COMMON.sha256_bytes(b"dependency")}]}]}
        files = {"agent-bridge": b"cli", "LICENSE": b"license", "NOTICE": b"notice", "README.md": b"usage",
                 COMMON.RUST_STDLIB_NOTICE_ARCNAME: b"rust", NOTICE: notice,
                 "notices/index.json": json.dumps(index).encode(), **dict(extra)}
        entries = [COMMON.ArchiveEntry(f"{NAME}/{name}", data, mode if name == "agent-bridge" else 0o644)
                   for name, data in files.items()]
        COMMON.write_targz_archive(self.dir / f"{NAME}.tar.gz", entries)

    def sign(self, key=None, skip=()):
        names = sorted(p.name for p in self.dir.iterdir() if p.name not in ver.SIGNED and p.name not in skip)
        lines = "".join(f"{COMMON.sha256_file(self.dir / n)}  {n}\n" for n in names)
        (self.dir / "SHA256SUMS").write_text(lines, newline="\n")
        subprocess.run(["openssl", "dgst", "-sha256", "-sign", key or self.key, "-out",
                        self.dir / "SHA256SUMS.sig", self.dir / "SHA256SUMS"], check=True)

    def verify(self, roots=()):
        return ver.verify(self.dir, self.public, list(roots))

    def test_accepts_signed_downloads_and_reports_missing_ones(self):
        self.cli()
        (self.dir / "other.zip").write_bytes(b"zip")
        self.sign()
        (self.dir / "other.zip").unlink()
        result = self.verify()
        self.assertEqual(result["cli_archives"][0]["archive"], f"{NAME}.tar.gz")
        self.assertEqual(result["not_downloaded"], ["other.zip"])

    def test_logo_is_required_only_when_the_readme_references_it(self):
        logo = "app/ui/agent-bridge.svg"
        readme = ("README.md", b'<img src="app/ui/agent-bridge.svg">')
        self.cli(extra=[readme])
        self.sign()
        with self.assertRaisesRegex(ValueError, "files differ"):
            self.verify()
        (self.dir / f"{NAME}.tar.gz").unlink()
        self.cli(extra=[readme, (logo, b"<svg/>")])
        self.sign()
        self.assertEqual(len(self.verify()["cli_archives"]), 1)

    def test_refuses_wrong_key_tampering_and_unlisted_files(self):
        self.cli()
        other, _ = self.keypair("other")
        self.sign(key=other)
        with self.assertRaisesRegex(ValueError, "signature"):
            self.verify()
        self.sign()
        (self.dir / "extra.bin").write_bytes(b"x")
        with self.assertRaisesRegex(ValueError, "not in SHA256SUMS"):
            self.verify()
        (self.dir / "extra.bin").unlink()
        with (self.dir / f"{NAME}.tar.gz").open("ab") as archive:
            archive.write(b"\0")
        with self.assertRaisesRegex(ValueError, "differs from SHA256SUMS"):
            self.verify()

    def test_refuses_archive_that_breaks_its_notice_index(self):
        for args, message in (({"mode": 0o775}, "mode"), ({"notice": b"changed"}, "notice index"),
                              ({"extra": [("stray", b"x")]}, "differ from its notice index")):
            with self.subTest(message):
                (self.dir / f"{NAME}.tar.gz").unlink(missing_ok=True)
                self.cli(**args)
                self.sign()
                with self.assertRaisesRegex(ValueError, message):
                    self.verify()

    def test_refuses_data_after_the_archive_end(self):
        self.cli()
        path = self.dir / f"{NAME}.tar.gz"
        archive = path.read_bytes()
        payload = gzip.decompress(archive)
        with tarfile.open(fileobj=io.BytesIO(payload)) as tar:
            last = tar.getmembers()[-1]
        end = last.offset_data + ((last.size + 511) // 512) * 512
        self.sign()
        with patch.object(COMMON, "MAX_CLI_TAR_BYTES", len(payload) - 1), self.assertRaisesRegex(ValueError, "limit"):
            self.verify()
        for case, content in (
            ("trailing bytes", archive + b"trailing"),
            ("empty gzip member", archive + gzip.compress(b"")),
            ("corrupt CRC", archive[:-8] + bytes([archive[-8] ^ 1]) + archive[-7:]),
            ("invalid first end block", gzip.compress(payload[:end] + b"x" + payload[end + 1:])),
            ("one end block", gzip.compress(payload[:end + 512])),
            ("partial padding block", gzip.compress(payload[:-1])),
        ):
            with self.subTest(case):
                path.write_bytes(content)
                self.sign()
                with self.assertRaises((ValueError, OSError)):
                    self.verify()

    def test_refuses_private_paths_and_missing_cli(self):
        self.cli(extra=[("README.md", os.fsencode(self.root))])
        self.sign()
        with self.assertRaisesRegex(ValueError, "private build path"):
            self.verify([self.root])
        (self.dir / f"{NAME}.tar.gz").unlink()
        (self.dir / "other.zip").write_bytes(b"zip")
        self.sign()
        with self.assertRaisesRegex(ValueError, "no standalone"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
