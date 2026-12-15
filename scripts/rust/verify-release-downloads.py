#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify downloaded release files and Unix CLI archives on a non-Windows host.

Checks the detached P-256 signature on SHA256SUMS with OpenSSL, every downloaded
file against that list, and each standalone CLI archive against its own notice
index. It never signs, publishes or extracts anything to disk.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    "agent_bridge_release_common", Path(__file__).with_name("package-rust.py"))
COMMON = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = COMMON
SPEC.loader.exec_module(COMMON)

PUBLIC_KEY = Path(__file__).resolve().parents[2] / "licenses/agent-bridge-release-public.pem"
SIGNED = ("SHA256SUMS", "SHA256SUMS.sig")
# Same layout as sign-release.ps1: "<lowercase sha256>  <file name>" with LF endings.
LINE = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]*)\Z")
CLI_ARCHIVE = re.compile(r"agent-bridge-[0-9][0-9A-Za-z.-]*-(?:x86_64-unknown-linux-gnu|aarch64-apple-darwin)"
                         r"-[0-9a-f]{12}(?:-development-candidate)?\.tar\.gz\Z")
ROOT_FILES = ("LICENSE", "NOTICE", "README.md")
MAX_UNPACKED_BYTES = 1024**3


def signed_list(directory: Path, key: Path) -> dict[str, str]:
    """Return the signed name-to-digest list, or refuse."""
    manifest, signature = (directory / name for name in SIGNED)
    for path in (manifest, signature, key):
        COMMON.require_regular_file(path, path.name, COMMON.MAX_TEXT_FILE_BYTES)
    result = subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(key), "-signature",
                             str(signature), str(manifest)], capture_output=True, text=True, timeout=60)
    if result.returncode != 0 or result.stdout.strip() != "Verified OK":
        raise ValueError("SHA256SUMS signature does not verify with the pinned release key")
    text = manifest.read_bytes().decode("utf-8")
    if not text.endswith("\n") or "\r" in text:
        raise ValueError("SHA256SUMS must use LF line endings")
    digests: dict[str, str] = {}
    for line in text[:-1].split("\n"):
        match = LINE.fullmatch(line)
        if not match or match[2] in digests or match[2] in SIGNED:
            raise ValueError("malformed or duplicate SHA256SUMS entry")
        digests[match[2]] = match[1]
    return digests


def check_cli(archive: Path, roots: list[Path]) -> dict:
    """Bind every member of one CLI archive to its notice index and fixed modes."""
    prefix = archive.name.removesuffix(".tar.gz") + "/"
    data: dict[str, bytes] = {}
    budget = MAX_UNPACKED_BYTES
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            name = member.name.removeprefix(prefix)
            parts = name.split("/")
            if (member.type != tarfile.REGTYPE or not member.name.startswith(prefix) or name in data
                    or "\\" in name or any(part in ("", ".", "..") for part in parts)):
                raise ValueError("unexpected CLI archive member: " + member.name)
            if member.mode != (0o755 if name == COMMON.PACKAGE_NAME else 0o644):
                raise ValueError("unexpected CLI archive mode: " + member.name)
            budget -= member.size
            stream = tar.extractfile(member) if budget >= 0 else None
            if stream is None:
                raise ValueError("unreadable CLI archive member: " + member.name)
            data[name] = stream.read()
    index = json.loads(data.get("notices/index.json", b"null"))
    if not isinstance(index, dict):
        raise ValueError("CLI archive has no notice index")
    expected = {COMMON.PACKAGE_NAME: index["binary"]["sha256"],
                index["rust_stdlib_notice"]["packaged"]: index["rust_stdlib_notice"]["sha256"]}
    for crate in index["packages"]:
        for notice in crate["notices"]:
            if expected.setdefault(notice["packaged"], notice["sha256"]) != notice["sha256"]:
                raise ValueError("conflicting notice record: " + notice["packaged"])
    if set(data) != {*expected, *ROOT_FILES, "notices/index.json"}:
        raise ValueError("CLI archive files differ from its notice index")
    for name, digest in expected.items():
        if COMMON.sha256_bytes(data[name]) != digest:
            raise ValueError("CLI archive file differs from its notice index: " + name)
    COMMON.assert_no_private_content(((archive.name + ":" + name, content) for name, content in data.items()), roots)
    return {"archive": archive.name, "binary_sha256": expected[COMMON.PACKAGE_NAME], "files": len(data)}


def verify(directory: Path, key: Path, roots: list[Path]) -> dict:
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("use a plain download directory")
    digests = signed_list(directory, key)
    present = sorted(path.name for path in directory.iterdir() if path.name not in SIGNED)
    unlisted = [name for name in present if name not in digests]
    if unlisted:
        raise ValueError("downloaded files are not in SHA256SUMS: " + ", ".join(unlisted))
    archives = []
    for name in present:
        path = directory / name
        if path.is_symlink() or not path.is_file() or COMMON.sha256_file(path) != digests[name]:
            raise ValueError("download differs from SHA256SUMS: " + name)
        if CLI_ARCHIVE.fullmatch(name):
            archives.append(check_cli(path, roots))
    if not archives:
        raise ValueError("no standalone Unix CLI archive was downloaded")
    # Listed files that were not downloaded are reported, never silently treated as checked.
    return {"status": "verified", "cli_archives": archives,
            "verified_files": present, "not_downloaded": sorted(set(digests) - set(present))}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dir", type=Path, required=True,
                        help="Directory holding SHA256SUMS, SHA256SUMS.sig and the downloads.")
    parser.add_argument("--public-key", type=Path, default=PUBLIC_KEY,
                        help="Trusted copy of the release public key (default: the pinned PEM).")
    parser.add_argument("--private-root", type=Path, action="append", default=[],
                        help="Build path that must not appear in any CLI archive file; repeatable.")
    args = parser.parse_args(argv)
    print(json.dumps(verify(args.dir, args.public_key, args.private_root), indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except Exception as error:
        print(json.dumps({"status": "error", "detail": str(error)}), file=sys.stderr)
        raise SystemExit(1)
