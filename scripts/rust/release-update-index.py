#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Bind the qualified desktop artifacts to an index for the existing release signer."""
import argparse
import json
import os
import re
import sys
import zipfile
from pathlib import Path

sys.dont_write_bytecode = True
from release_components import MAX_FILE_BYTES, digest, plain, plain_root

MAX_METADATA = 4 * 1024**2
TARGETS = ("x86_64-pc-windows-msvc", "aarch64-apple-darwin", "x86_64-unknown-linux-gnu")


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key.lower() in (k.lower() for k in result):
            raise ValueError("duplicate metadata property")
        result[key] = value
    return result


def read_metadata(path):
    plain_root(path.parent)
    if not 0 < plain(path, False).st_size <= MAX_METADATA:
        raise ValueError("metadata size outside bounds")
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def windows_metadata(path):
    with zipfile.ZipFile(path) as archive:
        matches = [entry for entry in archive.infolist() if entry.filename.lower() == "release-manifest.json"]
        if len(matches) != 1 or matches[0].filename != "release-manifest.json" or not 0 < matches[0].file_size <= MAX_METADATA:
            raise ValueError("Windows release manifest missing or ambiguous")
        with archive.open(matches[0]) as stream:
            data = stream.read(MAX_METADATA + 1)
        if len(data) != matches[0].file_size:
            raise ValueError("Windows release manifest size mismatch")
        return json.loads(data, object_pairs_hook=unique)


def fingerprint(path):
    plain_root(path.parent)
    info = plain(path, False)
    if not 0 < info.st_size <= MAX_FILE_BYTES:
        raise ValueError("desktop archive size outside bounds")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def build_index(windows, macos, linux, macos_receipt, linux_receipt):
    packages = []
    identity = None
    for path, target, receipt in zip((windows, macos, linux), TARGETS, (None, macos_receipt, linux_receipt)):
        before = fingerprint(path)
        meta = windows_metadata(path) if receipt is None else read_metadata(receipt)
        version, source, core = meta["version"], meta["source"], meta["core_schema_version"]
        build = meta["build"]
        if (type(meta["schema"]) is not int or meta["schema"] != 1
                or not re.fullmatch(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}", version)
                or set(source) != {"commit", "tree"} or any(not re.fullmatch(r"[0-9a-f]{40}", v) for v in source.values())
                or type(core) is not int or not 0 < core <= 2**32 - 1
                or build["target"] != target or build["release_channel"] != "stable"
                or build["profile"] != "release" or build["locked"] is not True or build["offline"] is not True):
            raise ValueError("unexpected stable desktop identity")
        current = {"version": version, "source": source, "core_schema_version": core}
        if identity is not None and identity != current:
            raise ValueError("desktop packages disagree on release identity")
        identity = current
        stem = f"{version}-{'windows-x64' if receipt is None else target}-{source['commit'][:12]}"
        name = f"agent-bridge-{stem}.zip" if receipt is None else f"agent-bridge-desktop-{stem}.{'zip' if target == TARGETS[1] else 'deb'}"
        sha = digest(path)
        if path.name != name or fingerprint(path) != before:
            raise ValueError("desktop archive name or identity changed")
        if receipt is None:
            if meta["application"] != "agent-bridge-desktop-app":
                raise ValueError("not an Agent Bridge desktop manifest")
        elif (meta["status"] != "packaged" or meta["release_status"] != "candidate"
              or meta["archive"] != name or meta["sha256"] != sha or meta["smoke"]["result"] != "pass"
              or meta["smoke"]["companion"]["result"] != "pass" or meta["smoke"]["companion"]["exit_code"] != 0
              or meta["smoke"]["companion"]["stdout"] != f"agent-bridge {version}\n"):
            raise ValueError("Unix package differs from the qualified receipt")
        packages.append({"target": target, "name": name, "bytes": before[2], "sha256": sha})
    return {"schema": 1, "channel": "stable", **identity, "packages": packages}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("windows", "macos", "linux", "macos-receipt", "linux-receipt", "output"):
        parser.add_argument(f"--{name}", type=lambda p: Path(p).absolute(), required=True)
    args = parser.parse_args()
    if args.output.name != "update-v1.json":
        raise ValueError("use the canonical signed index name")
    plain_root(args.output.parent)
    result = build_index(args.windows, args.macos, args.linux, args.macos_receipt, args.linux_receipt)
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(result, indent=2) + "\n")
        stream.flush()
        os.fsync(stream.fileno())


if __name__ == "__main__":
    main()
