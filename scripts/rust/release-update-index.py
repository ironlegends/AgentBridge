#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Create the signed-update index from already qualified stable desktop artifacts."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

sys.dont_write_bytecode = True
import qualification_inventory as gate
from release_components import MAX_FILE_BYTES, plain, plain_root

TARGETS = {"windows": "x86_64-pc-windows-msvc", "linux": "x86_64-unknown-linux-gnu", "macos": "aarch64-apple-darwin"}


def windows_metadata(path):
    with zipfile.ZipFile(path) as archive:
        name = path.stem + "/release-manifest.json"
        matches = [entry for entry in archive.infolist() if entry.filename.replace("\\", "/").rsplit("/", 1)[-1].lower() == "release-manifest.json"]
        if len(matches) != 1 or matches[0].filename != name or not 0 < matches[0].file_size <= gate.LOG_LIMIT:
            raise ValueError("Windows release manifest missing or ambiguous")
        raw = archive.read(matches[0])
        return gate.parse_json(raw), hashlib.sha256(raw).hexdigest()


def fingerprint(path):
    info = plain(path, False)
    if not 0 < info.st_size <= MAX_FILE_BYTES:
        raise ValueError("desktop archive size outside bounds")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def build_index(promotion_path, repo):
    root = promotion_path.parent
    plain_root(root)
    if root.resolve() != root or root.is_relative_to(repo):
        raise ValueError("Promotion evidence must stay outside the source checkout")
    path, metadata = gate.proof_path(root, promotion_path.name)
    if not 0 < metadata.st_size <= gate.LOG_LIMIT:
        raise ValueError("Promotion manifest exceeds size limit")
    with path.open("rb") as handle:
        if not os.path.samestat(metadata, os.fstat(handle.fileno())):
            raise ValueError("Promotion manifest identity changed")
        raw = handle.read(gate.LOG_LIMIT + 1)
    if len(raw) != metadata.st_size:
        raise ValueError("Promotion manifest size changed")
    promotion = gate.parse_json(raw)
    gate.fields(promotion, ("schema", "candidate", "tree", "plan", "receipt", "reviews", "platforms"), "promotion")
    candidates = {}
    for ref in promotion["platforms"]:
        native = gate.parse_json(gate.bound_text(root, ref))
        archive, _ = gate.proof_path(root, native["archive"]["file"])
        candidates[native["platform"]] = (native, archive, fingerprint(archive))
    command = [sys.executable, "-B", str(Path(gate.__file__)), "--repo", str(repo), "--proof-root", str(root),
               "--candidate", promotion["candidate"], "--promotion", str(promotion_path)]
    checked = subprocess.run(command, capture_output=True, text=True, timeout=300)
    if checked.returncode:
        raise ValueError(checked.stderr.strip())
    proof = gate.parse_json(checked.stdout)
    if (proof["status"] != "promotion-evidence-verified" or proof["promotion_sha256"] != hashlib.sha256(raw).hexdigest()
            or set(proof["archives"]) != set(TARGETS) or set(candidates) != set(TARGETS)):
        raise ValueError("Promotion evidence changed during verification")
    source = {"commit": proof["candidate"], "tree": proof["tree"]}
    packages = []
    identity = None
    for platform, target in TARGETS.items():
        native, path, before = candidates[platform]
        report = gate.parse_json(gate.bound_text(root, native["build_receipt"]))
        sha = proof["archives"][platform]
        if sha != native["archive"]["sha256"] or sha != report["sha256"]:
            raise ValueError("desktop archive differs from verified promotion")
        if platform == "windows":
            meta, manifest_sha = windows_metadata(path)
            if meta["application"] != "agent-bridge-desktop-app" or manifest_sha != report["manifest_sha256"]:
                raise ValueError("Windows release manifest differs from verified packaging report")
        else:
            meta = report
        version, core = meta["version"], meta["core_schema_version"]
        if (type(meta["schema"]) is not int or meta["schema"] != 1 or meta["source"] != source
                or not re.fullmatch(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}", version)
                or type(core) is not int or not 0 < core <= 2**32 - 1):
            raise ValueError("unexpected desktop version or source identity")
        current = {"version": version, "source": source, "core_schema_version": core}
        if identity is not None and identity != current:
            raise ValueError("desktop packages disagree on release identity")
        identity = current
        stem = f"{version}-{'windows-x64' if platform == 'windows' else target}-{source['commit'][:12]}"
        name = f"agent-bridge-{stem}.zip" if platform == "windows" else f"agent-bridge-desktop-{stem}.{'zip' if platform == 'macos' else 'deb'}"
        if path.name != name or fingerprint(path) != before:
            raise ValueError("desktop archive name or identity changed")
        if platform != "windows" and (meta["release_status"] != "candidate" or meta["smoke"]["result"] != "pass"
                or meta["smoke"]["companion"]["result"] != "pass" or meta["smoke"]["companion"]["exit_code"] != 0
                or meta["smoke"]["companion"]["stdout"] != f"agent-bridge {version}\n"):
            raise ValueError("Unix packaging smoke differs from qualified receipt")
        packages.append({"target": target, "name": name, "bytes": before[2], "sha256": sha})
    if any(fingerprint(path) != before for _, path, before in candidates.values()):
        raise ValueError("desktop archive changed during index generation")
    if identity is None:
        raise ValueError("Missing desktop release identity")
    return {"schema": 1, "channel": "stable", **identity, "packages": packages}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--promotion", type=Path, required=True)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    repo, output = args.repo.resolve(), args.output.absolute()
    if output.name != "update-v1.json" or output.parent.resolve().is_relative_to(repo):
        raise ValueError("Use a new canonical index outside the source checkout")
    plain_root(output.parent)
    if output.exists() or output.is_symlink():
        raise FileExistsError("Update index already exists")
    result = build_index(args.promotion.absolute(), repo)
    with output.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(result, indent=2) + "\n")
        stream.flush()
        os.fsync(stream.fileno())


if __name__ == "__main__":
    main()
