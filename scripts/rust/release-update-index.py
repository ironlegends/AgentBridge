#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Bind the qualified desktop artifacts to an index for the existing release signer."""
import argparse
import hashlib
import json
import os
import re
import sys
import zipfile
from pathlib import Path, PureWindowsPath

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


def metadata_bytes(path):
    plain_root(path.parent)
    size = plain(path, False).st_size
    if not 0 < size <= MAX_METADATA:
        raise ValueError("metadata size outside bounds")
    with path.open("rb") as stream:
        data = stream.read(MAX_METADATA + 1)
    if len(data) != size:
        raise ValueError("metadata size changed")
    return data


def read_metadata(path):
    return json.loads(metadata_bytes(path), object_pairs_hook=unique)


def windows_metadata(path):
    with zipfile.ZipFile(path) as archive:
        name = path.stem + "/release-manifest.json"
        matches = [entry for entry in archive.infolist() if entry.filename.replace("\\", "/").rsplit("/", 1)[-1].lower() == "release-manifest.json"]
        if len(matches) != 1 or matches[0].filename != name or not 0 < matches[0].file_size <= MAX_METADATA:
            raise ValueError("Windows release manifest missing or ambiguous")
        with archive.open(matches[0]) as stream:
            data = stream.read(MAX_METADATA + 1)
        if len(data) != matches[0].file_size:
            raise ValueError("Windows release manifest size mismatch")
        return json.loads(data, object_pairs_hook=unique), hashlib.sha256(data).hexdigest()


def fingerprint(path):
    plain_root(path.parent)
    info = plain(path, False)
    if not 0 < info.st_size <= MAX_FILE_BYTES:
        raise ValueError("desktop archive size outside bounds")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def build_index(windows, macos, linux, windows_receipt, windows_qualification, macos_receipt, linux_receipt, promotion):
    build_bytes = metadata_bytes(windows_receipt)
    windows_build = json.loads(build_bytes, object_pairs_hook=unique)
    qualification = read_metadata(windows_qualification)
    staged = read_metadata(promotion)
    if staged["missing_windows"] != [] or not staged["status"].endswith("-archives-staged-and-rehashed-not-promoted"):
        raise ValueError("promotion qualification is incomplete")
    staged_assets = {item["file"]: item for item in staged["assets"]}
    if len({name.lower() for name in staged_assets}) != len(staged["assets"]):
        raise ValueError("duplicate staged asset name")
    packages = []
    identity = None
    for path, target, receipt in zip((windows, macos, linux), TARGETS, (None, macos_receipt, linux_receipt)):
        before = fingerprint(path)
        meta, manifest_sha = windows_metadata(path) if receipt is None else (read_metadata(receipt), None)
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
        asset = staged_assets.get(name, {})
        if (staged["candidate"] != source["commit"] or staged["tree"] != source["tree"]
                or asset.get("sha256") != sha or asset.get("size") != before[2]):
            raise ValueError("desktop archive differs from staged promotion inventory")
        if receipt is None:
            proof = qualification["desktop"]
            if (meta["application"] != "agent-bridge-desktop-app" or windows_build["status"] != "packaged"
                    or windows_build["source"] != source or PureWindowsPath(windows_build["archive"]).name != name
                    or windows_build["sha256"] != sha or windows_build["manifest_sha256"] != manifest_sha
                    or qualification["state"] != "packages-and-preflight-passed-not-promoted" or qualification["exit_code"] != 0
                    or qualification["head"] != source["commit"] or qualification["tree"] != source["tree"] or qualification["channel"] != "stable"
                    or proof["archive"] != windows_build["archive"] or proof["sha256"] != sha or proof["manifest_sha256"] != manifest_sha
                    or proof["build_receipt_sha256"] != hashlib.sha256(build_bytes).hexdigest()
                    or proof["gui_sha256"] != meta["binary"]["sha256"] or proof["cli_sha256"] != meta["core_inspector"]["sha256"]):
                raise ValueError("Windows archive differs from its exact build and qualification receipts")
        elif (meta["status"] != "packaged" or meta["release_status"] != "candidate"
              or meta["archive"] != name or meta["sha256"] != sha or meta["smoke"]["result"] != "pass"
              or meta["smoke"]["companion"]["result"] != "pass" or meta["smoke"]["companion"]["exit_code"] != 0
              or meta["smoke"]["companion"]["stdout"] != f"agent-bridge {version}\n"):
            raise ValueError("Unix package differs from the qualified receipt")
        packages.append({"target": target, "name": name, "bytes": before[2], "sha256": sha})
    return {"schema": 1, "channel": "stable", **identity, "packages": packages}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("windows", "macos", "linux", "windows-receipt", "windows-qualification", "macos-receipt", "linux-receipt", "promotion", "output"):
        parser.add_argument(f"--{name}", type=lambda p: Path(p).absolute(), required=True)
    args = parser.parse_args()
    if args.output.name != "update-v1.json":
        raise ValueError("use the canonical signed index name")
    plain_root(args.output.parent)
    result = build_index(args.windows, args.macos, args.linux, args.windows_receipt, args.windows_qualification,
                         args.macos_receipt, args.linux_receipt, args.promotion)
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(result, indent=2) + "\n")
        stream.flush()
        os.fsync(stream.fileno())


if __name__ == "__main__":
    main()
