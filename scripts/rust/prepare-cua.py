#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Prepare or verify one exact native Cua build artifact; never publish a release."""
from argparse import ArgumentParser
from contextlib import contextmanager
from hashlib import sha256
import json
import os
import re
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import urllib.request
import zipfile

from release_components import CUA_NOTICE_PINS, digest, inventory

UPSTREAM = "202c54051f97dd5f1533a4377aa9bb3860662232"
SOURCE_SHA = "c8f9a679260d078ffa719c7cff5d6452e16294344280383fb86848e7397a81c8"
LOCK_SHA = "c3030e49d902294f7cc85f21392ef0e76d615e8a69db62ed78509bc98edd314c"
WINDOWS = "x86_64-pc-windows-msvc"
PATCHES = {
    WINDOWS: ("0001-app-scoped-effects.patch", "0001b-windows-named-desktop.patch",
              "0001c-windows-workstation-semantic.patch", "0001d-windows-approved-foreground.patch"),
    "x86_64-unknown-linux-gnu": (
        "0002-linux-agent-bridge-x11-capture.patch",
        "0003-linux-agent-bridge-x11-controls.patch",
        "0003b-linux-agent-bridge-x11-edit.patch",
    ),
    "aarch64-apple-darwin": ("0004-macos-exact-window.patch", "0004b-macos-voluntary-foreground.patch"),
}


def driver_name(target):
    return "cua-driver.exe" if target == WINDOWS else "cua-driver"


def recipe(target):
    windows = target == WINDOWS
    # Cargo recorded these roots before rustc remapping in producer 51465452172.
    directory = f".ab-cua-build-{target}" if windows else {
        "x86_64-unknown-linux-gnu": "ab-cua-80znlbsg",
        "aarch64-apple-darwin": "ab-cua-z8ucf60e",
    }[target]
    return {
        "profile": "release", "target": target, "locked": True, "offline": True, "jobs": 1,
        "opt_level": 3, "lto": "thin" if windows else "fat", "codegen_units": 4 if windows else 1,
        "debug": 0, "strip": "symbols", "panic": "unwind", "incremental": False,
        "crt": "static" if windows else "target-default",
        "link_arg": "/Brepro" if windows else None,
        "build_directory": directory,
        "path_remaps": ["/src/agent-bridge-cua-085", "/build/home", "/cargo-cache", "/rust-toolchain"]
                       if windows else [f"/build/home/work/_temp/{directory}", "/build/home"],
        "c_path_remaps": not windows,
        "macos_deployment_target": "13.0" if target.endswith("darwin") else None,
    }


def path_mappings(roots, destinations):
    # Last match wins. A CI build root under HOME must take precedence.
    return sorted(zip(roots, destinations), key=lambda pair: len(pair[0].parts))


def validate_build(target, build):
    fields = {"recipe", "rustc", "cargo"} | ({"msvc"} if target == WINDOWS else set())
    if not isinstance(build, dict) or set(build) != fields or build["recipe"] != recipe(target):
        raise ValueError("Cua build recipe differs")
    for name in ("rustc", "cargo"):
        tool = build[name]
        if (not isinstance(tool, dict) or set(tool) != {"release", "commit-hash", "host"}
                or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", str(tool["release"]))
                or not re.fullmatch(r"[0-9a-f]{40}", str(tool["commit-hash"]))
                or tool["host"] != target):
            raise ValueError("Cua compiler identity differs")
    if build["rustc"]["release"] != build["cargo"]["release"]:
        raise ValueError("Cua Cargo and rustc versions differ")
    if target == WINDOWS and (
            build["rustc"]["release"] != "1.100.0"
            or build["msvc"] != {"version": "14.52.37025", "sdk": "10.0.26100.0",
                                 "cl_sha256": "d8c46a127d398eba987caecda686ec54f8563774535d364a784aaffac7daadee"}):
        raise ValueError("Cua Windows compiler recipe differs")


def tool_identity(command, source, env):
    fields = {"release", "commit-hash", "host"}
    lines = subprocess.check_output([command, "-vV"], cwd=source, env=env, text=True).splitlines()
    return {key: value for line in lines for key, sep, value in [line.partition(": ")]
            if sep and key in fields}


def tool_sysroot(rustc, source, env):
    root = Path(subprocess.check_output([rustc, "--print", "sysroot"], cwd=source, env=env, text=True).strip())
    if not root.is_absolute():
        raise ValueError("expected an absolute compiler sysroot")
    return root


def verify_inputs(repo, target, builder_commit):
    """Bind the producer's Git objects to this checkout's exact inputs."""
    paths = ("scripts/rust/prepare-cua.py", "scripts/rust/release_components.py",
             *("native/cua-patches/" + name for name in PATCHES[target]))
    if target != WINDOWS:
        paths += (".github/workflows/desktop-unix.yml",)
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


def receipt(repo, target, runtime, run_id, builder_commit, repository, build):
    patches = repo / "native/cua-patches"
    return {
        "source_commit": UPSTREAM, "source_archive_sha256": SOURCE_SHA,
        "target": target, "run_id": run_id, "lock_sha256": LOCK_SHA, "build": build,
        "repository": repository, "builder_commit": builder_commit,
        "workflow_sha256": digest(repo / ".github/workflows/desktop-unix.yml") if target != WINDOWS else None,
        "builder_sha256": digest(repo / "scripts/rust/prepare-cua.py"),
        "components_sha256": digest(repo / "scripts/rust/release_components.py"),
        "patches": {name: digest(patches / name) for name in PATCHES[target]},
        "runtime": {name: digest(runtime / name) for name in sorted(inventory(runtime))},
    }


def checked(runtime, target):
    if inventory(runtime) != {driver_name(target), *CUA_NOTICE_PINS}:
        raise ValueError("unexpected Cua artifact inventory")
    if any(digest(runtime / name) != pin for name, pin in CUA_NOTICE_PINS.items()):
        raise ValueError("Cua source notices differ")


@contextmanager
def build_root(parent, target):
    # Cargo hashes out-of-workspace dependency paths before rustc remaps them.
    # Reserve the same private path exclusively, never reuse an existing tree.
    root = parent / recipe(target)["build_directory"]
    root.mkdir(mode=0o700)
    identity = root.lstat()
    try:
        yield root
    finally:
        if not os.path.samestat(identity, root.lstat()):
            raise RuntimeError("Cua build directory changed during preparation")
        shutil.rmtree(root)


def prepare(repo, output, target, run_id, builder_commit, repository, source_archive=None):
    if subprocess.check_output(["git", "-C", repo, "rev-parse", "HEAD"], text=True).strip() != builder_commit:
        raise ValueError("Cua builder commit does not match checkout")
    verify_inputs(repo, target, builder_commit)
    if output.exists() or output.is_symlink():
        raise ValueError("Cua output already exists")
    # git apply skips out-of-prefix paths when the source is nested in a checkout.
    if subprocess.run(["git", "rev-parse", "--git-dir"], cwd=output.parent,
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        raise ValueError("Cua artifact directory must be outside a Git repository")
    with build_root(output.parent, target) as root:
        archive = root / "source.zip"
        if source_archive:
            shutil.copyfile(source_archive, archive)
        else:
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
        if digest(source / "Cargo.lock") != LOCK_SHA:
            raise ValueError("Cua Cargo.lock differs")
        env = {key: value for key, value in os.environ.items() if not key.startswith("CARGO_PROFILE_")}
        cargo, rustc = env.get("CARGO") or "cargo", env.get("RUSTC") or "rustc"
        env.update(RUSTC=rustc, RUSTC_WRAPPER="", RUSTC_WORKSPACE_WRAPPER="",
                   CARGO_TARGET_DIR=str(root / "target"), CARGO_INCREMENTAL="0",
                   CUA_DRIVER_GIT_SHA=UPSTREAM)
        contract = recipe(target)
        for key in ("opt_level", "lto", "codegen_units", "debug", "strip", "panic"):
            env["CARGO_PROFILE_RELEASE_" + key.upper()] = str(contract[key])
        roots = [root, Path.home()]
        flags = []
        if target == WINDOWS:
            roots.extend((Path(env.get("CARGO_HOME") or Path.home() / ".cargo"),
                          tool_sysroot(rustc, source, env)))
            flags.extend(("-C", "target-feature=+crt-static", "-C", "link-arg=" + contract["link_arg"]))
            env.pop("CFLAGS", None)
            env.pop("CXXFLAGS", None)
        mappings = path_mappings(roots, contract["path_remaps"])
        flags.extend(f"--remap-path-prefix={path}={dst}" for path, dst in mappings)
        env["CARGO_ENCODED_RUSTFLAGS"] = chr(31).join(flags)
        if contract["c_path_remaps"]:
            env["CFLAGS"] = env["CXXFLAGS"] = " ".join(f"-ffile-prefix-map={path}={dst}" for path, dst in mappings)
        if contract["macos_deployment_target"]:
            env["MACOSX_DEPLOYMENT_TARGET"] = contract["macos_deployment_target"]
        build = {"recipe": contract, "rustc": tool_identity(rustc, source, env),
                 "cargo": tool_identity(cargo, source, env)}
        if target == WINDOWS:
            cl = shutil.which("cl.exe", path=env.get("PATH"))
            if not cl or "spectre" not in env.get("LIB", "").lower():
                raise ValueError("Prepare verified MSVC and Spectre CRT before building")
            build["msvc"] = {"version": env.get("VCTOOLSVERSION", "").rstrip("\\/"),
                             "sdk": env.get("WINDOWSSDKVERSION", "").rstrip("\\/"),
                             "cl_sha256": digest(Path(cl))}
        validate_build(target, build)
        if target != WINDOWS:
            subprocess.run([cargo, "fetch", "--locked", "--target", target], cwd=source, env=env, check=True)
        subprocess.run([cargo, "build", "--release", "--offline", "--locked", "-p", "cua-driver",
                        "--bin", "cua-driver", "--target", target, "-j", "1"], cwd=source, env=env, check=True)
        if any(tool_identity(cmd, source, env) != build[name] for name, cmd in (("rustc", rustc), ("cargo", cargo))):
            raise ValueError("Cua compiler changed during build")
        runtime = root / "artifact" / "runtime"
        runtime.mkdir(parents=True)
        shutil.copy2(root / "target" / target / "release" / driver_name(target), runtime)
        shutil.copy2(root / "LICENSE.md", runtime)
        shutil.copy2(source / "THIRD_PARTY_NOTICES.md", runtime)
        if target.endswith("darwin"):
            subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", runtime / "cua-driver"], check=True)
            subprocess.run(["/usr/bin/codesign", "--verify", "--strict", runtime / "cua-driver"], check=True)
        checked(runtime, target)
        # Version only: no desktop interaction or persistent daemon.
        version_env = {**env, "HOME": str(root), "XDG_CONFIG_HOME": str(root),
                       "CUA_HOME": str(root), "CUA_DRIVER_RS_TELEMETRY_ENABLED": "false"}
        if subprocess.check_output([runtime / driver_name(target), "--version"], env=version_env, text=True).strip() != "cua-driver 0.85.0":
            raise ValueError("unexpected Cua executable version")
        (runtime.parent / "receipt.json").write_text(json.dumps(receipt(repo, target, runtime, run_id, builder_commit, repository, build), indent=2) + "\n")
        runtime.parent.rename(output)


def verify(repo, root, target, run_id, builder_commit, repository):
    verify_inputs(repo, target, builder_commit)
    runtime = root / "runtime"
    if inventory(root) != {"receipt.json", *("runtime/" + name for name in {driver_name(target), *CUA_NOTICE_PINS})}:
        raise ValueError("unexpected artifact files")
    checked(runtime, target)
    record = root / "receipt.json"
    if record.stat().st_size > 16384:
        raise ValueError("Cua artifact provenance or bytes changed")
    data = json.loads(record.read_text())
    if not isinstance(data, dict):
        raise ValueError("Cua artifact provenance or bytes changed")
    validate_build(target, data.get("build"))
    if data != receipt(repo, target, runtime, run_id, builder_commit, repository, data["build"]):
        raise ValueError("Cua artifact provenance or bytes changed")
    return data


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "verify"))
    parser.add_argument("--target", required=True, choices=PATCHES)
    parser.add_argument("--artifact-dir", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--builder-commit", required=True)
    parser.add_argument("--source-archive", type=Path)
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[2]
    windows = args.target == WINDOWS
    repository = "local" if windows else os.environ.get("GITHUB_REPOSITORY", "")
    if (not args.artifact_dir.is_absolute()
            or not (args.run_id == "local" if windows else args.run_id.isdecimal())
            or not re.fullmatch("[0-9a-f]{40}", args.builder_commit)
            or not (windows or re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository))):
        raise ValueError("expected an absolute artifact directory, valid producer identity and commit")
    if args.mode == "prepare":
        if windows and (os.name != "nt" or not args.source_archive or not args.source_archive.is_absolute()):
            raise ValueError("Windows preparation requires a native toolchain and absolute pinned source archive")
        prepare(repo, args.artifact_dir, args.target, args.run_id, args.builder_commit, repository, args.source_archive)
    else:
        verify(repo, args.artifact_dir, args.target, args.run_id, args.builder_commit, repository)


if __name__ == "__main__":
    main()
