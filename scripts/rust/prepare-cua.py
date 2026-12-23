#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Prepare or verify one exact Unix Cua build artifact; never publish a release."""
from argparse import ArgumentParser
from hashlib import sha256
import json
import os
import re
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import tempfile
import urllib.request
import zipfile

from release_components import CUA_NOTICE_PINS, digest, inventory

UPSTREAM = "202c54051f97dd5f1533a4377aa9bb3860662232"
SOURCE_SHA = "c8f9a679260d078ffa719c7cff5d6452e16294344280383fb86848e7397a81c8"
PATCHES = {
    "x86_64-unknown-linux-gnu": (
        "0002-linux-agent-bridge-x11-capture.patch",
        "0003-linux-agent-bridge-x11-controls.patch",
        "0003b-linux-agent-bridge-x11-edit.patch",
    ),
    "aarch64-apple-darwin": ("0004-macos-exact-window.patch", "0004b-macos-voluntary-foreground.patch"),
}


def verify_inputs(repo, target, builder_commit):
    """Bind the authenticated producer's Git objects to this checkout's exact inputs."""
    paths = (".github/workflows/desktop-unix.yml", "scripts/rust/prepare-cua.py",
             "scripts/rust/release_components.py",
             *("native/cua-patches/" + name for name in PATCHES[target]))
    try:
        if not re.fullmatch(r"[0-9a-f]{40}", builder_commit):
            raise ValueError("invalid producer commit")
        for path in paths:
            expected = digest(repo / path)
            for commit in (builder_commit, "HEAD"):
                blob = subprocess.check_output(["git", "-C", repo, "cat-file", "blob", f"{commit}:{path}"])
                if sha256(blob).hexdigest() != expected:
                    raise ValueError("source input differs")
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        raise ValueError("Cua artifact provenance: producer and consumer inputs differ") from exc


def receipt(repo, target, runtime, run_id, builder_commit, repository):
    patches = repo / "native/cua-patches"
    return {
        "source_commit": UPSTREAM, "source_archive_sha256": SOURCE_SHA,
        "target": target, "run_id": run_id,
        "repository": repository, "builder_commit": builder_commit,
        "workflow_sha256": digest(repo / ".github/workflows/desktop-unix.yml"),
        "builder_sha256": digest(repo / "scripts/rust/prepare-cua.py"),
        "components_sha256": digest(repo / "scripts/rust/release_components.py"),
        "patches": {name: digest(patches / name) for name in PATCHES[target]},
        "runtime": {name: digest(runtime / name) for name in sorted(inventory(runtime))},
    }


def checked(runtime):
    if inventory(runtime) != {"cua-driver", *CUA_NOTICE_PINS}:
        raise ValueError("unexpected Cua artifact inventory")
    if any(digest(runtime / name) != pin for name, pin in CUA_NOTICE_PINS.items()):
        raise ValueError("Cua source notices differ")


def prepare(repo, output, target, run_id, builder_commit, repository):
    if subprocess.check_output(["git", "-C", repo, "rev-parse", "HEAD"], text=True).strip() != builder_commit:
        raise ValueError("Cua builder commit does not match checkout")
    verify_inputs(repo, target, builder_commit)
    if output.exists() or output.is_symlink():
        raise ValueError("Cua output already exists")
    with tempfile.TemporaryDirectory(prefix="ab-cua-", dir=output.parent) as tmp:
        root = Path(tmp)
        archive = root / "source.zip"
        url = "https://api.github.com/repos/trycua/cua/zipball/" + UPSTREAM
        with urllib.request.urlopen(url, timeout=120) as response, archive.open("wb") as dest:
            shutil.copyfileobj(response, dest)
        if digest(archive) != SOURCE_SHA:
            raise ValueError("Cua source archive pin differs")
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                path = PurePosixPath(info.filename)
                rel = PurePosixPath(*path.parts[1:])
                if rel.as_posix() not in {"LICENSE.md", "libs/images/sandbox-images.json"} and not rel.as_posix().startswith(("libs/cua-driver/", "libs/cua/")):
                    continue
                if path.is_absolute() or ".." in rel.parts or stat.S_ISLNK(info.external_attr >> 16):
                    raise ValueError("unsafe source archive path")
                if not info.is_dir():
                    file = root / rel
                    file.parent.mkdir(parents=True, exist_ok=True)
                    file.write_bytes(z.read(info))
        source = root / "libs/cua-driver/rust"
        for patch in PATCHES[target]:
            subprocess.run(["git", "apply", str(repo / "native/cua-patches" / patch)], cwd=source, check=True)
        env = os.environ.copy()
        target_dir = root / "target"
        mappings = ((root, "/src/cua"), (Path.home(), "/build/home"))
        env["CARGO_TARGET_DIR"] = str(target_dir)
        env["CARGO_ENCODED_RUSTFLAGS"] = chr(31).join(f"--remap-path-prefix={path}={dst}" for path, dst in mappings)
        env["CFLAGS"] = env["CXXFLAGS"] = " ".join(f"-ffile-prefix-map={path}={dst}" for path, dst in mappings)
        env["CARGO_INCREMENTAL"] = "0"
        subprocess.run(["cargo", "fetch", "--locked", "--target", target], cwd=source, env=env, check=True)
        subprocess.run(["cargo", "build", "--release", "--offline", "--locked", "-p", "cua-driver",
                        "--bin", "cua-driver", "--target", target, "-j", "1"], cwd=source, env=env, check=True)
        runtime = root / "artifact" / "runtime"
        runtime.mkdir(parents=True)
        shutil.copy2(target_dir / target / "release/cua-driver", runtime)
        shutil.copy2(root / "LICENSE.md", runtime)
        shutil.copy2(source / "THIRD_PARTY_NOTICES.md", runtime)
        if target.endswith("darwin"):
            subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", runtime / "cua-driver"], check=True)
            subprocess.run(["/usr/bin/codesign", "--verify", "--strict", runtime / "cua-driver"], check=True)
        checked(runtime)
        # Version only: no desktop interaction or persistent daemon.
        version_env = {**env, "HOME": str(root), "XDG_CONFIG_HOME": str(root), "CUA_DRIVER_RS_TELEMETRY_ENABLED": "false"}
        if subprocess.check_output([runtime / "cua-driver", "--version"], env=version_env, text=True).strip() != "cua-driver 0.85.0":
            raise ValueError("unexpected Cua executable version")
        (runtime.parent / "receipt.json").write_text(json.dumps(receipt(repo, target, runtime, run_id, builder_commit, repository), indent=2) + "\n")
        runtime.parent.rename(output)


def verify(repo, root, target, run_id, builder_commit, repository):
    verify_inputs(repo, target, builder_commit)
    runtime = root / "runtime"
    if inventory(root) != {"receipt.json", *("runtime/" + name for name in {"cua-driver", *CUA_NOTICE_PINS})}:
        raise ValueError("unexpected artifact files")
    checked(runtime)
    record = root / "receipt.json"
    if record.stat().st_size > 16384 or json.loads(record.read_text()) != receipt(repo, target, runtime, run_id, builder_commit, repository):
        raise ValueError("Cua artifact provenance or bytes changed")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "verify"))
    parser.add_argument("--target", required=True, choices=PATCHES)
    parser.add_argument("--artifact-dir", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--builder-commit", required=True)
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[2]
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    if (not args.artifact_dir.is_absolute() or not args.run_id.isdecimal()
            or not re.fullmatch("[0-9a-f]{40}", args.builder_commit)
            or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository)):
        raise ValueError("expected an absolute artifact directory, GitHub repository/run id and builder commit")
    if args.mode == "prepare":
        prepare(repo, args.artifact_dir, args.target, args.run_id, args.builder_commit, repository)
    else:
        verify(repo, args.artifact_dir, args.target, args.run_id, args.builder_commit, repository)


if __name__ == "__main__":
    main()
