#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify downloaded release files and Unix CLI archives on a non-Windows host.

Checks the detached P-256 signature on SHA256SUMS with OpenSSL, every downloaded
file against that list, and each standalone CLI archive against its own notice
index and any declared Cua files against the checkout pins. It never signs,
publishes or extracts anything to disk.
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
if SPEC is None or SPEC.loader is None:
    raise ImportError("cannot load package-rust.py")
COMMON = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = COMMON
SPEC.loader.exec_module(COMMON)

REPO = Path(__file__).resolve().parents[2]
PUBLIC_KEY = REPO / "licenses/agent-bridge-release-public.pem"
SIGNED = ("SHA256SUMS", "SHA256SUMS.sig")
# sign-release.ps1 writes "<lowercase sha256>  <file name>" with LF endings. Names are
# restricted further here to the published archive alphabet.
LINE = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]*)\Z")
CLI_ARCHIVE = re.compile(r"agent-bridge-([0-9][0-9A-Za-z.-]*)-(x86_64-unknown-linux-gnu|aarch64-apple-darwin)"
                         r"-[0-9a-f]{12}(-development-candidate)?\.tar\.gz\Z")
NOTICE_ROOT = "notices/core-inspector/"
CUA_DRIVER = "cua-runtime/cua-driver"
CUA_FILES = {CUA_DRIVER, *("notices/cua/" + name for name in COMMON.CUA_NOTICE_PINS)}
ROOT_FILES = ("LICENSE", "NOTICE", "README.md")


def signed_list(directory: Path, key: Path) -> dict[str, str]:
    """Return the signed name-to-digest list, or refuse."""
    manifest, signature = (directory / name for name in SIGNED)
    data = COMMON.require_regular_file(manifest, manifest.name, COMMON.MAX_TEXT_FILE_BYTES)
    for path in (signature, key):
        COMMON.require_regular_file(path, path.name, COMMON.MAX_TEXT_FILE_BYTES)
    # OpenSSL reads the same bytes that are parsed below, never the file a second time.
    result = subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(key), "-signature", str(signature)],
                            input=data, capture_output=True, timeout=60)
    if result.returncode != 0 or result.stdout.strip() != b"Verified OK":
        raise ValueError("SHA256SUMS signature does not verify with the pinned release key")
    text = data.decode("utf-8")
    if not text.endswith("\n") or "\r" in text:
        raise ValueError("SHA256SUMS must use LF line endings")
    digests: dict[str, str] = {}
    for line in text[:-1].split("\n"):
        match = LINE.fullmatch(line)
        if not match or match[2] in digests or match[2] in SIGNED:
            raise ValueError("malformed or duplicate SHA256SUMS entry")
        digests[match[2]] = match[1]
    return digests


def check_cli(name: str, archive: bytes, roots: list[Path]) -> dict:
    """Bind every member of one CLI archive to its name, notice index and fixed modes."""
    match = CLI_ARCHIVE.fullmatch(name)
    if match is None:
        raise ValueError("not a standalone CLI archive name: " + name)
    version, target, development = match.groups()
    prefix = name.removesuffix(".tar.gz") + "/"
    data: dict[str, bytes] = {}
    folded: set[str] = set()
    budget = COMMON.MAX_CLI_TAR_BYTES
    with COMMON.open_cli_archive(archive) as tar:
        for member in tar:
            path = member.name.removeprefix(prefix)
            if (member.type != tarfile.REGTYPE or not member.name.startswith(prefix)
                    or path.casefold() in folded
                    or "\\" in path or any(part in ("", ".", "..") for part in path.split("/"))):
                raise ValueError("unexpected CLI archive member: " + member.name)
            if member.mode != (0o755 if path in (COMMON.PACKAGE_NAME, CUA_DRIVER) else 0o644):
                raise ValueError("unexpected CLI archive mode: " + member.name)
            budget -= member.size
            stream = tar.extractfile(member) if member.size >= 0 and budget >= 0 else None
            if stream is None:
                raise ValueError("unreadable CLI archive member: " + member.name)
            folded.add(path.casefold())
            data[path] = stream.read()
    index = json.loads(data.get("notices/index.json", b"null"))
    channel = "development" if development else "stable"
    if (not isinstance(index, dict) or index.get("package") != COMMON.PACKAGE_NAME
            or index.get("version") != version or index.get("target") != target
            or index.get("build", {}).get("release_channel") != channel
            or index["rust_stdlib_notice"]["packaged"] != COMMON.RUST_STDLIB_NOTICE_ARCNAME):
        raise ValueError("CLI notice index does not match the archive name")
    expected = {COMMON.PACKAGE_NAME: index["binary"]["sha256"],
                COMMON.RUST_STDLIB_NOTICE_ARCNAME: index["rust_stdlib_notice"]["sha256"]}
    for crate in index["packages"]:
        for notice in crate["notices"]:
            if (not notice["packaged"].startswith(NOTICE_ROOT)
                    or expected.setdefault(notice["packaged"], notice["sha256"]) != notice["sha256"]):
                raise ValueError("unexpected notice record: " + notice["packaged"])
    # Historical releases have no Cua index. If present, it must enumerate
    # exactly the Unix driver and its source notices, never arbitrary members.
    if "cua_runtime" in index:
        cua = index["cua_runtime"]
        if (not isinstance(cua, dict) or set(cua) != CUA_FILES
                or any(not isinstance(d, str) or not re.fullmatch(r"[0-9a-f]{64}", d) for d in cua.values())):
            raise ValueError("unexpected Cua runtime index inventory")
        driver = COMMON.cua_driver_pins(REPO, target)["cua-driver"]
        if (cua[CUA_DRIVER] != driver or any(cua["notices/cua/" + name] != pin
                                             for name, pin in COMMON.CUA_NOTICE_PINS.items())):
            raise ValueError("CLI archive differs from the qualified Cua driver or notices")
        expected.update(cua)
    required = {*expected, *ROOT_FILES, "notices/index.json"}
    if COMMON.readme_uses_logo(data.get("README.md", b"")):
        required.add(COMMON.README_LOGO)
    if set(data) != required:
        raise ValueError("CLI archive files differ from its notice index")
    for path, digest in expected.items():
        if COMMON.sha256_bytes(data[path]) != digest:
            raise ValueError("CLI archive file differs from its notice index: " + path)
    COMMON.assert_no_private_content(((name + ":" + path, content) for path, content in data.items()), roots)
    return {"archive": name, "version": version, "target": target, "release_channel": channel,
            "binary_sha256": expected[COMMON.PACKAGE_NAME], "files": len(data)}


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
        if path.is_symlink() or not path.is_file():
            raise ValueError("download is not a regular file: " + name)
        # Hash and inspect the same bytes so a concurrent replacement cannot be inspected instead.
        data = path.read_bytes()
        if COMMON.sha256_bytes(data) != digests[name]:
            raise ValueError("download differs from SHA256SUMS: " + name)
        if CLI_ARCHIVE.fullmatch(name):
            archives.append(check_cli(name, data, roots))
    if not archives:
        raise ValueError("no standalone Unix CLI archive was downloaded")
    # Listed files that were not downloaded are reported, never silently treated as checked.
    return {"status": "verified", "public_key_sha256": COMMON.sha256_file(key), "cli_archives": archives,
            "private_roots": [str(root) for root in roots], "verified_files": present,
            "not_downloaded": sorted(set(digests) - set(present))}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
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
