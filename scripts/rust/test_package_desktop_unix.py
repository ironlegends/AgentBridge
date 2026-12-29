#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Local packaging contract tests; never a substitute for native GUI smoke."""
import importlib.util
import json
import os
import plistlib
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("unix_packager", Path(__file__).with_name("package-desktop-unix.py"))
pkg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pkg)


class PackagingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def matrix_records(self, target, package):
        matrix = json.loads(Path(__file__).with_name("desktop-unix-reviews.json").read_text())
        target_records = matrix["targets"][target]
        return (matrix["all"] + target_records["all"] +
                (matrix["app"] + target_records["app"] if package == pkg.APP else []))

    def notice_fixture(self, target, package, records, **fields):
        return {"package": package, "version": "2.5.0", "target": target,
                "to_verify": records, "packages": [], **fields}

    def collect_fixture(self, index):
        # Use the real common notice gate and only replace the Cargo collector.
        with patch.object(pkg.COMMON, "run_release_notices", return_value=index), redirect_stderr(StringIO()):
            return pkg.notices(Path(__file__).resolve().parents[2], self.root / "Cargo.toml",
                               index["package"], index["version"], index["target"], self.root,
                               self.root / "docs", {}, "SQLite fixture")

    def test_hosts(self):
        with patch.object(pkg.platform, "system", return_value="Darwin"), patch.object(pkg.platform, "machine", return_value="arm64"):
            self.assertEqual(pkg.host_target(), "aarch64-apple-darwin")
        with patch.object(pkg.platform, "system", return_value="Linux"), patch.object(pkg.platform, "machine", return_value="x86_64"), patch.object(pkg.platform, "freedesktop_os_release", return_value={"ID": "ubuntu", "VERSION_ID": "24.04"}):
            self.assertEqual(pkg.host_target(), "x86_64-unknown-linux-gnu")
        with patch.object(pkg.platform, "system", return_value="Linux"), patch.object(pkg.platform, "machine", return_value="x86_64"), patch.object(pkg.platform, "freedesktop_os_release", return_value={"ID": "debian", "VERSION_ID": "13"}):
            with self.assertRaises(ValueError):
                pkg.host_target()
        with patch.object(pkg.platform, "system", return_value="Darwin"), patch.object(pkg.platform, "machine", return_value="x86_64"):
            with self.assertRaises(ValueError):
                pkg.host_target()

    def test_release_channel_choices(self):
        args = ["--repo", ".", "--out-dir", str(self.root)]
        self.assertEqual(pkg.parse_args(args).release_channel, "development")
        self.assertFalse(pkg.parse_args(args).standalone_cli)
        self.assertTrue(pkg.parse_args(args + ["--standalone-cli"]).standalone_cli)
        for channel in pkg.COMMON.RELEASE_CHANNELS:
            self.assertEqual(pkg.parse_args(args + ["--release-channel", channel]).release_channel, channel)
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as refused:
            pkg.parse_args(args + ["--release-channel", "nightly"])
        self.assertEqual(refused.exception.code, 2)
        for flag in ("--ack-review", "--ack-inspector-review"):
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                pkg.parse_args(args + [flag, "native_links_check:fixture@1.0.0"])

    def test_standalone_cli_uses_final_bytes_and_only_its_notices(self):
        docs, binary = self.root / "docs", self.root / pkg.CLI
        pkg.put(binary, b"signed", 0o755)
        notice = pkg.DESKTOP.INSPECTOR_NOTICE_ROOT + "/notices/dep/LICENSE"
        pkg.put(docs / notice, b"dependency")
        pkg.put(docs / "notices/gui/LICENSE", b"desktop only")
        index = {"binary": {"cargo_sha256": "before signing"}, "packages": [{"notices": [
            {"packaged": notice, "sha256": pkg.COMMON.sha256_bytes(b"dependency")}]}]}
        files = {"LICENSE": b"license", "NOTICE": b"notice", "README.md": b"usage",
                 pkg.COMMON.RUST_STDLIB_NOTICE_ARCNAME: b"rust"}
        sha = pkg.COMMON.sha256_file(binary)
        args = (binary, sha, docs, files, index, [self.root])
        cua = {"cua-runtime/cua-driver": (b"pinned-driver", 0o755),
               "notices/cua/LICENSE.md": (b"license", 0o644)}
        result = pkg.standalone_cli(self.root / "cli.tar.gz", *args, cua=cua)
        archive = self.root / result["archive"]
        self.assertEqual(result["sha256"], pkg.COMMON.sha256_file(archive))
        with tarfile.open(archive) as tar:
            expected = {**files, pkg.CLI: b"signed", notice: b"dependency",
                        **{path: data for path, (data, _) in cua.items()}}
            self.assertCountEqual(tar.getnames(), ["cli/" + f for f in [*expected, "notices/index.json"]])
            for name, data in expected.items():
                stream = tar.extractfile("cli/" + name)
                assert stream is not None
                self.assertEqual(stream.read(), data)
            self.assertEqual(tar.getmember("cli/" + pkg.CLI).mode, 0o755)
            index_file = tar.extractfile("cli/notices/index.json")
            assert index_file is not None
            manifest = json.load(index_file)
            self.assertEqual(manifest["binary"]["sha256"], sha)
            for path, (data, mode) in cua.items():
                self.assertEqual(tar.getmember("cli/" + path).mode, mode)
                self.assertEqual(manifest["cua_runtime"][path], pkg.COMMON.sha256_bytes(data))
        writer = pkg.COMMON.write_targz_archive
        with patch.object(pkg.COMMON, "write_targz_archive", lambda p, entries: writer(p, entries[:-1])):
            with self.assertRaisesRegex(ValueError, "round-trip"):
                pkg.standalone_cli(self.root / "bad.tar.gz", *args)
        def truncated(path, entries):
            writer(path, entries)
            path.write_bytes(path.read_bytes()[:-4])
        with patch.object(pkg.COMMON, "write_targz_archive", truncated), self.assertRaises(EOFError):
            pkg.standalone_cli(self.root / "truncated.tar.gz", *args)
        with self.assertRaisesRegex(ValueError, "private build path"):
            pkg.standalone_cli(self.root / "private.tar.gz", binary, sha, docs,
                               {**files, "README.md": os.fsencode(self.root)}, index, [self.root])
        with patch.dict(index["packages"][0]["notices"][0], packaged="../outside"):
            with self.assertRaisesRegex(ValueError, "unsafe resource path"):
                pkg.standalone_cli(self.root / "unsafe.tar.gz", *args)
        binary.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "companion"):
            pkg.standalone_cli(self.root / "changed.tar.gz", *args)

    def test_standalone_cua_download_verifier_round_trip(self):
        from test_verify_release_downloads import ver
        binary = self.root / pkg.CLI
        pkg.put(binary, b"fixture", 0o755)
        target = "x86_64-unknown-linux-gnu"
        archive = self.root / f"agent-bridge-2.9.0-{target}-0123456789ab.tar.gz"
        files = {"LICENSE": b"license", "NOTICE": b"notice", "README.md": b"usage",
                 pkg.COMMON.RUST_STDLIB_NOTICE_ARCNAME: b"rust"}
        index = {"package": pkg.CLI, "version": "2.9.0", "target": target,
                 "build": {"release_channel": "stable"}, "binary": {},
                 "rust_stdlib_notice": {"packaged": pkg.COMMON.RUST_STDLIB_NOTICE_ARCNAME,
                                        "sha256": pkg.COMMON.sha256_bytes(b"rust")}, "packages": []}
        driver = "cua-runtime/cua-driver"
        cua = {driver: (b"driver", 0o755),
               **{"notices/cua/" + name: (name.encode(), 0o644) for name in pkg.COMMON.CUA_NOTICE_PINS}}
        def archive_with(payload):
            archive.unlink(missing_ok=True)
            pkg.standalone_cli(archive, binary, pkg.COMMON.sha256_file(binary),
                               self.root, files, index, [], payload)
            return ver.check_cli(archive.name, archive.read_bytes(), [])
        with self.assertRaisesRegex(ValueError, "qualified Cua"):
            archive_with(cua)
        pkg.put(self.root / "native/cua-patches/cua-driver-linux-x64.sha256",
                pkg.COMMON.sha256_bytes(cua[driver][0]).encode())
        notices = {name: pkg.COMMON.sha256_bytes(name.encode()) for name in pkg.COMMON.CUA_NOTICE_PINS}
        fixtures = ExitStack()
        self.addCleanup(fixtures.close)
        fixtures.enter_context(patch.object(ver, "REPO", self.root))
        fixtures.enter_context(patch.object(ver.COMMON, "CUA_NOTICE_PINS", notices))
        for path in cua:
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "qualified Cua"):
                archive_with({**cua, path: (b"unreviewed", cua[path][1])})
        self.assertEqual(archive_with(cua)["binary_sha256"], pkg.COMMON.sha256_file(binary))
        with pkg.COMMON.open_cli_archive(archive.read_bytes()) as tar:
            entries = [pkg.COMMON.ArchiveEntry(m.name,
                        b"tampered" if m.name.endswith("/notices/cua/LICENSE.md") else tar.extractfile(m).read(),
                        m.mode) for m in tar]
        archive.unlink()
        pkg.COMMON.write_targz_archive(archive, entries)
        with self.assertRaisesRegex(ValueError, "notice index"):
            ver.check_cli(archive.name, archive.read_bytes(), [])
        with self.assertRaisesRegex(ValueError, "mode"):
            archive_with({**cua, driver: (b"driver", 0o644)})
        with self.assertRaisesRegex(ValueError, "inventory"):
            archive_with({**cua, "cua-runtime/stray": (b"stray", 0o644)})
        with self.assertRaisesRegex(ValueError, "inventory"):
            archive_with({driver: cua[driver]})

    def test_cua_ci_receipt_binds_artifact_run_patches_and_bytes(self):
        for target in ("x86_64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-pc-windows-msvc"):
            with self.subTest(target=target):
                self.cua_receipt_contract(target)

    def cua_receipt_contract(self, target):
        loader = importlib.util.spec_from_file_location(
            "prepare_cua", Path(__file__).with_name("prepare-cua.py"))
        assert loader is not None and loader.loader is not None
        prep = importlib.util.module_from_spec(loader)
        loader.loader.exec_module(prep)
        repo, artifact = self.root / target / "repo", self.root / target / "artifact"
        runtime = artifact / "runtime"
        windows = target == prep.WINDOWS
        home = self.root / "home"
        parent = home / "work" / "_temp"
        parent.mkdir(parents=True, exist_ok=True)
        with prep.build_root(parent, target) as first:
            marker = first / "existing"
            marker.write_bytes(b"owned by the first build")
            with self.assertRaises(FileExistsError):
                with prep.build_root(parent, target):
                    self.fail("an active build root was reused")
            self.assertEqual(marker.read_bytes(), b"owned by the first build")
        self.assertFalse(first.exists())
        with self.assertRaisesRegex(RuntimeError, "interrupted"):
            with prep.build_root(parent, target) as second:
                self.assertEqual(first, second)
                self.assertEqual(list(second.iterdir()), [])
                raise RuntimeError("interrupted")
        self.assertFalse(second.exists())
        inputs = [first, home]
        if windows:
            inputs.extend((home / ".cargo", home / "tools" / "rust"))
        destinations = prep.recipe(target)["path_remaps"]
        mappings = prep.path_mappings(inputs, destinations)
        if not windows:
            # Producer 51465452172 records these source roots in its Cargo output.
            original = {"x86_64-unknown-linux-gnu": "ab-cua-80znlbsg",
                        "aarch64-apple-darwin": "ab-cua-z8ucf60e"}[target]
            self.assertEqual(first, parent / original)
            self.assertEqual(destinations[0], f"/build/home/work/_temp/{original}")
        for directory, expected in zip(inputs, destinations):
            # rustc applies the last matching prefix, including for nested CI workspaces.
            matches = [dst for prefix, dst in mappings if directory.is_relative_to(prefix)]
            self.assertEqual(matches[-1], expected)
        repository, run_id = ("local", "local") if windows else ("owner/repo", "123")
        pkg.put(repo / ".github/workflows/desktop-unix.yml", b"workflow")
        pkg.put(repo / "scripts/rust/prepare-cua.py", b"builder")
        components = repo / "scripts/rust/release_components.py"
        pkg.put(components, b"components")
        for name in prep.PATCHES[target]:
            pkg.put(repo / "native/cua-patches" / name, name.encode())
        def git(*args):
            return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()
        git("init", "-q")
        git("add", ".")
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "producer")
        commit = git("rev-parse", "HEAD")
        if windows:
            sysroot = self.root / "toolchains" / "selected"
            with patch.object(subprocess, "check_output", return_value=str(sysroot) + "\n") as probe:
                self.assertEqual(prep.tool_sysroot("selected-rustc", repo, {}), sysroot)
                probe.assert_called_once_with(["selected-rustc", "--print", "sysroot"], cwd=repo, env={}, text=True)
        with self.assertRaisesRegex(ValueError, "outside a Git repository"):
            prep.prepare(repo, repo / "artifact", target, run_id, commit, repository, self.root / "unused.zip")
        driver = prep.driver_name(target)
        pkg.put(runtime / driver, b"fixture", 0o755)
        for name in prep.CUA_NOTICE_PINS:
            pkg.put(runtime / name, name.encode())
        with patch.dict(prep.CUA_NOTICE_PINS, {
            name: pkg.COMMON.sha256_file(runtime / name) for name in prep.CUA_NOTICE_PINS
        }):
            identity = {"release": "1.100.0", "commit-hash": "a" * 40, "host": target}
            build = {"recipe": prep.recipe(target), "rustc": identity, "cargo": identity}
            if windows:
                build["msvc"] = {"version": "14.52.37025", "sdk": "10.0.26100.0",
                                 "cl_sha256": "d8c46a127d398eba987caecda686ec54f8563774535d364a784aaffac7daadee"}
            pkg.put(artifact / "receipt.json",
                    json.dumps(prep.receipt(repo, target, runtime, run_id, commit, repository, build)).encode())
            prep.verify(repo, artifact, target, run_id, commit, repository)
            record = artifact / "receipt.json"
            original = record.read_bytes()
            for version in ("0.85.0", "0.87.0", "0.88.1", None):
                damaged = json.loads(original)
                self.assertEqual(damaged.pop("driver_version"), "0.88.0")
                if version is not None:
                    damaged["driver_version"] = version
                record.write_text(json.dumps(damaged))
                with self.assertRaisesRegex(ValueError, "provenance"):
                    prep.verify(repo, artifact, target, run_id, commit, repository)
            damaged = json.loads(original)
            damaged["build"]["recipe"]["lto"] = "fat" if windows else "thin"
            record.write_text(json.dumps(damaged))
            with self.assertRaisesRegex(ValueError, "build recipe"):
                prep.verify(repo, artifact, target, run_id, commit, repository)
            if windows:
                damaged = json.loads(original)
                damaged["build"]["recipe"].pop("link_arg")
                record.write_text(json.dumps(damaged))
                with self.assertRaisesRegex(ValueError, "build recipe"):
                    prep.verify(repo, artifact, target, run_id, commit, repository)
            record.write_bytes(original)
            self.assertEqual((build["recipe"]["lto"], build["recipe"]["codegen_units"], build["recipe"]["crt"]),
                             ("thin", 4, "static") if windows else ("fat", 1, "target-default"))
            if windows:
                spec = importlib.util.spec_from_file_location("package_native", Path(__file__).with_name("package-native-tools.py"))
                assert spec is not None and spec.loader is not None
                native = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(native)
                with self.assertRaisesRegex(ValueError, "qualified driver pin"):
                    native.verified_cua_build(artifact, repo)
                with patch.dict(native.PINS, {"cua": ("cua-runtime/cua-driver.exe", pkg.COMMON.sha256_file(runtime / driver))}):
                    self.assertEqual(native.verified_cua_build(artifact, repo)["build"], build)
            with self.assertRaisesRegex(ValueError, "provenance"):
                prep.verify(repo, artifact, target, "124", commit, repository)
            with self.assertRaisesRegex(ValueError, "provenance"):
                prep.verify(repo, artifact, target, run_id, "b" * 40, repository)
            components.write_bytes(b"modified")
            git("add", ".")
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "-qm", "consumer")
            # A fresh receipt forged from the consumer's own inputs must not pass.
            record = artifact / "receipt.json"
            original = record.read_bytes()
            record.write_text(json.dumps(prep.receipt(repo, target, runtime, run_id, commit, repository, build)))
            with self.assertRaisesRegex(ValueError, "provenance"):
                prep.verify(repo, artifact, target, run_id, commit, repository)
            git("reset", "--hard", commit)
            record.write_bytes(original)
            (runtime / driver).write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "provenance"):
                prep.verify(repo, artifact, target, run_id, commit, repository)


    def test_cua_payload_covers_every_published_cli_arch(self):
        elf = b"\x7fELF\x02\x01" + b"\0" * 10 + struct.pack("<HH", 2, 62) + b"\0" * 44
        macho = struct.pack("<IIII", 0xFEEDFACF, 0x0100000C, 0, 2) + b"\0" * 48
        pe = bytearray(128)
        pe[:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3c, 64)
        pe[64:68] = b"PE\0\0"
        struct.pack_into("<HHIIIHHH", pe, 68, 0x8664, 0, 0, 0, 0, 2, 2, 0x20b)
        for target, flavor, drivers in (
            ("x86_64-unknown-linux-gnu", "linux-x64", {"cua-driver": elf}),
            ("aarch64-apple-darwin", "macos-arm64", {"cua-driver": macho}),
            ("x86_64-pc-windows-msvc", "windows-x64",
             {"cua-driver.exe": bytes(pe), "cua-driver-uia.exe": bytes(pe)}),
        ):
            repo, src = self.root / flavor / "repo", self.root / flavor / "input"
            for name, data in drivers.items():
                pkg.put(src / name, data, 0o755)
                stem = name.removesuffix(".exe")
                pkg.put(repo / f"native/cua-patches/{stem}-{flavor}.sha256",
                        (pkg.COMMON.sha256_bytes(data) + "\n").encode())
            notices = {"LICENSE.md": b"license", "THIRD_PARTY_NOTICES.md": b"notices"}
            for name, data in notices.items():
                pkg.put(src / name, data)
            pins = {name: pkg.COMMON.sha256_bytes(data) for name, data in notices.items()}
            payload = pkg.COMMON.cua_payload(repo, src, target, pins)
            self.assertEqual(payload, {
                **{"cua-runtime/" + name: (data, 0o755) for name, data in drivers.items()},
                **{"notices/cua/" + name: (data, 0o644) for name, data in notices.items()},
            })
            driver = src / next(iter(drivers))
            driver.write_bytes(driver.read_bytes() + b"tampered")
            with self.assertRaisesRegex(ValueError, "pin"):
                pkg.COMMON.cua_payload(repo, src, target, pins)



    def test_linux_cua_stages_only_pinned_bytes_and_licenses(self):
        inputs, repo, binaries, docs = (self.root / name for name in ("input", "repo", "bin", "docs"))
        elf = b"\x7fELF\x02\x01" + b"\0" * 10 + struct.pack("<HH", 2, 62) + b"\0" * 44
        pkg.put(inputs / "cua-driver", elf, 0o755)
        pkg.put(repo / pkg.CUA_LINUX_PIN, (pkg.COMMON.sha256_bytes(elf) + "\n").encode())
        texts = {"LICENSE.md": b"license", "THIRD_PARTY_NOTICES.md": b"third party"}
        for name, content in texts.items():
            pkg.put(inputs / name, content)
        with patch.dict(pkg.CUA_NOTICES, {name: pkg.COMMON.sha256_bytes(content) for name, content in texts.items()}):
            driver = pkg.stage_unix_cua(repo, inputs, binaries, docs, "x86_64-unknown-linux-gnu")
            self.assertEqual(driver.relative_to(binaries), Path("cua-runtime/cua-driver"))
            self.assertEqual(driver.read_bytes(), elf)
            self.assertEqual(set(pkg.RES.inventory(driver.parent)), {"cua-driver"})
            self.assertEqual({name: (docs / "cua" / name).read_bytes() for name in texts}, texts)
            (inputs / "cua-driver").write_bytes(elf + b"changed")
            with self.assertRaisesRegex(ValueError, "pin"):
                pkg.stage_unix_cua(repo, inputs, binaries, docs, "x86_64-unknown-linux-gnu")

    @unittest.skipUnless(shutil.which("dpkg-deb"), "dpkg-deb is not installed")
    def test_channel_reaches_both_builds_and_receipts(self):
        # Exercise the real assembly and extraction path using synthetic ELF
        # bytes and mocked Cargo/GUI inputs. This is NOT a native smoke receipt.
        repo = self.root / "repo"
        app = repo / "app/src-tauri"
        pkg.put(repo / pkg.REVIEW_MATRIX, Path(__file__).with_name("desktop-unix-reviews.json").read_bytes())
        for workspace in (repo, app):
            for filename in ("Cargo.toml", "Cargo.lock"):
                pkg.put(workspace / filename, b"fixture")
        for filename, data in (("LICENSE", b"Apache License Version 2.0"),
                               ("NOTICE", b"fixture"), ("README.md", b'<img src="app/ui/agent-bridge.svg">'),
                               ("app/ui/agent-bridge.svg", b"<svg/>")):
            pkg.put(repo / filename, data)
        for size, filename in ((32, "32x32.png"), (128, "128x128.png"), (256, "128x128@2x.png")):
            pkg.put(app / "icons" / filename,
                    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + struct.pack(">II", size, size))
        target = "x86_64-unknown-linux-gnu"
        compiler = {"host": target, "version": "1.99.0", "commit": "a" * 40}
        source = {"commit": "b" * 40, "tree": "c" * 40}
        real_run = pkg.run

        def run_fixture(*args, **kwargs):
            if args[0] == "git":
                if args[3:] == ("ls-files", "-z", "--", pkg.REVIEW_MATRIX):
                    return pkg.subprocess.CompletedProcess(args, 0, os.fsencode(pkg.REVIEW_MATRIX) + b"\0")
                return pkg.subprocess.CompletedProcess(args, 0, b"H Cargo.toml\0")
            return real_run(*args, **kwargs)

        elf = b"\x7fELF\x02\x01" + b"\0" * 10 + struct.pack("<HH", 2, 62) + b"\0" * 44
        cua = self.root / "cua-assets"
        pkg.put(cua / "cua-driver", elf, 0o755)
        pkg.put(repo / pkg.CUA_LINUX_PIN, (pkg.COMMON.sha256_bytes(elf) + "\n").encode())
        for filename in pkg.CUA_NOTICES:
            pkg.put(cua / filename, filename.encode())

        def artifact(manifest, target, cargo, env, package_id, directory, zigbuild, package, **kwargs):
            path = directory / package
            pkg.put(path, elf, 0o755)
            return path

        def notice_index(manifest, target, stage, env, package, repo):
            return self.notice_fixture(target, package, self.matrix_records(target, package))

        for channel in pkg.COMMON.RELEASE_CHANNELS:
            with self.subTest(channel=channel), ExitStack() as stack:
                output = self.root / channel
                output.mkdir()
                stack.callback(os.chdir, Path.cwd())
                mocks = (
                    (pkg, "__file__", str(repo / "scripts/rust/package-desktop-unix.py")),
                    (pkg, "host_target", lambda: target),
                    (pkg.os, "getuid", lambda: 1000), (pkg.os, "geteuid", lambda: 1000),
                    (pkg, "run", run_fixture), (pkg, "text", lambda *a: str(repo)),
                    (pkg.DESKTOP, "git_identity", lambda r: source),
                    (pkg.DESKTOP, "release_core_schema", lambda *a: 1),
                    (pkg, "frontend_sources", lambda *a: []),
                    (pkg.COMMON, "configured_tools", lambda: ("cargo", "rustc", {})),
                    (pkg.COMMON, "rustc_identity", lambda *a: (compiler, self.root / "sysroot")),
                    (pkg.COMMON, "cargo_workspace_package", lambda m, c, e, p: (m.parent, p, "2.5.0")),
                    (pkg.COMMON, "runtime_notice", lambda *a: (b"fixture", "fixture")),
                    (pkg.COMMON, "run_release_notices", notice_index),
                    (pkg, "linux_dependencies", lambda *a: "libc6"),
                )
                for obj, name, value in mocks:
                    stack.enter_context(patch.object(obj, name, value))
                build = stack.enter_context(patch.object(pkg.COMMON, "cargo_build_artifact", side_effect=artifact))
                qualify = stack.enter_context(patch.object(pkg, "qualify", side_effect=lambda t, b, c, v, m: {
                    "result": "fixture", "binary_sha256": pkg.COMMON.sha256_file(b),
                    "companion": {"result": "fixture", "binary_sha256": pkg.COMMON.sha256_file(c),
                                  "stdout": f"{pkg.CLI} {v}\n"}}))
                stack.enter_context(patch.dict(pkg.CUA_NOTICES, {
                    name: pkg.COMMON.sha256_bytes(name.encode()) for name in pkg.CUA_NOTICES}))
                version_probe = stack.enter_context(patch.object(pkg, "companion_version", side_effect=lambda binary, v, env, name: {
                    "stdout": f"{name} {v}\n", "binary_sha256": pkg.COMMON.sha256_file(binary)}))
                stdout = stack.enter_context(redirect_stdout(StringIO()))
                args = ["--repo", str(repo), "--out-dir", str(output)]
                if channel == "stable":
                    with self.assertRaisesRegex(ValueError, "qualified Cua runtime"):
                        pkg.main(args + ["--release-channel", channel, "--standalone-cli"])
                    args += ["--release-channel", channel, "--standalone-cli"]
                args += ["--linux-cua-dir", str(cua)]
                self.assertEqual(pkg.main(args), 0)
                self.assertEqual([(c.args[7], c.kwargs["release_channel"]) for c in build.call_args_list],
                                 [(pkg.APP, channel), (pkg.CLI, channel)])
                release = next(output.iterdir())
                receipt = json.loads((release / "receipt.json").read_text())
                self.assertEqual(receipt["build"]["release_channel"], channel)
                self.assertEqual(receipt["release_status"], "candidate")
                self.assertEqual(receipt["distribution"], "unsigned local Debian package")
                self.assertEqual(receipt["source"], source)
                canonical = f"{pkg.DEB_PACKAGE}-2.5.0-{target}-{source['commit'][:12]}"
                name = canonical + ("-development-candidate" if channel == "development" else "")
                self.assertEqual(release.name, name)
                self.assertEqual(receipt["archive"], name + ".deb")
                if channel == "development":
                    self.assertNotIn("standalone_cli", receipt)
                    self.assertCountEqual([f.name for f in release.iterdir()], ["receipt.json", name + ".deb"])
                else:
                    cli_receipt = receipt["standalone_cli"]
                    self.assertEqual(cli_receipt["archive"], f"agent-bridge-2.5.0-{target}-bbbbbbbbbbbb.tar.gz")
                    self.assertEqual(cli_receipt["binary_sha256"], receipt["binaries"][pkg.CLI]["packaged_sha256"])
                    self.assertEqual(cli_receipt["sha256"], pkg.COMMON.sha256_file(release / cli_receipt["archive"]))
                temp, gui, cli, version, mac = qualify.call_args.args
                self.assertEqual(gui, temp.parent / "unpacked" / pkg.LINUX_BIN / pkg.APP)
                self.assertEqual(cli, temp.parent / "unpacked" / pkg.LINUX_BIN / pkg.CLI)
                self.assertEqual((version, mac), ("2.5.0", False))
                self.assertEqual(receipt["smoke"]["companion"]["stdout"], "agent-bridge 2.5.0\n")
                self.assertEqual(receipt["smoke"]["companion"]["binary_sha256"],
                                 receipt["binaries"][pkg.CLI]["packaged_sha256"])
                self.assertIn(f'"release_channel": "{channel}"', stdout.getvalue())
                extracted = self.root / (channel + "-extracted")
                real_run("dpkg-deb", "--raw-extract", release / receipt["archive"], extracted)
                driver = extracted / pkg.LINUX_BIN / pkg.CUA_RUNTIME
                self.assertEqual(driver.read_bytes(), elf)
                self.assertEqual(version_probe.call_args.args[0], temp.parent / "unpacked" / pkg.LINUX_BIN / pkg.CUA_RUNTIME)
                self.assertEqual(receipt["smoke"]["cua"]["binary_sha256"], pkg.COMMON.sha256_file(driver))
                if channel == "stable":
                    prefix = cli_receipt["archive"].removesuffix(".tar.gz")
                    with tarfile.open(release / cli_receipt["archive"]) as tar:
                        driver_file = tar.extractfile(prefix + "/cua-runtime/cua-driver")
                        assert driver_file is not None
                        self.assertEqual(driver_file.read(), elf)
                        self.assertEqual(tar.getmember(prefix + "/cua-runtime/cua-driver").mode, 0o755)
                self.assertEqual((extracted / pkg.LINUX_DOC / "app/ui/agent-bridge.svg").read_bytes(), b"<svg/>")
                for relative in ("notices/index.json", f"{pkg.DESKTOP.INSPECTOR_NOTICE_ROOT}/index.json"):
                    index = json.loads((extracted / pkg.LINUX_DOC / relative).read_text())
                    self.assertEqual(index["build"]["release_channel"], channel)
                    self.assertEqual(index["acknowledged_reviews"], self.matrix_records(target, index["package"]))

    @unittest.skipUnless(os.name == "posix", "requires POSIX file modes and symlinks")
    def test_snapshot_modes_content_and_links(self):
        pkg.put(self.root / "binary", b"fixture", 0o755)
        before = pkg.snapshot(self.root)
        (self.root / "binary").chmod(0o644)
        self.assertNotEqual(before, pkg.snapshot(self.root))
        (self.root / "link").symlink_to("binary")
        with self.assertRaises(ValueError):
            pkg.snapshot(self.root)

    def test_snapshot_case_alias(self):
        pkg.put(self.root / "Notices/one", b"one")
        if (self.root / "notices").exists():
            self.skipTest("case-insensitive filesystem cannot represent fixture")
        pkg.put(self.root / "notices/two", b"two")
        with self.assertRaises(ValueError):
            pkg.snapshot(self.root)

    def test_fresh_environment(self):
        with patch.dict(os.environ, {"GITHUB_TOKEN": "fixture-not-a-real-token", "WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS": "1", "DISPLAY": ":0"}):
            env = pkg.smoke_env(self.root / "smoke")
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertNotIn("DISPLAY", env)
        self.assertNotIn("WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS", env)
        for key in ("HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR"):
            self.assertEqual(list(Path(env[key]).iterdir()), [])
            self.assertTrue(Path(env[key]).is_relative_to(self.root))

    def test_window_requires_exact_pid_title_and_visibility(self):
        clients = "_NET_CLIENT_LIST(WINDOW): window id # 0x123\n"
        good = '_NET_WM_PID(CARDINAL) = 321\n_NET_WM_NAME(UTF8_STRING) = "Agent Bridge"\n'
        visible = "Map State: IsViewable\n"
        for properties, mapping, expected in ((good, visible, True), (good.replace("321", "322"), visible, False),
                (good.replace("Agent Bridge", "Agent Bridge fake"), visible, False), (good, "Map State: IsUnMapped", False)):
            with self.subTest(properties=properties, mapping=mapping):
                with patch.object(pkg, "text", side_effect=[clients, properties, mapping]):
                    observed = pkg.linux_window(321)
                    self.assertEqual(bool(observed), expected)
                    if expected:
                        self.assertEqual(observed, {"window_id": "0x123", "owner_pid": 321,
                            "title": "Agent Bridge", "title_property": "_NET_WM_NAME", "map_state": "IsViewable"})

    def test_mac_window_requires_owner_normal_layer_onscreen_and_panel_bounds(self):
        # Native CG metadata fixture deliberately has no window name.
        good = {"window_id": 42, "owner_pid": 321, "layer": 0, "onscreen": True,
                "bounds": {"X": 100, "Y": 20, "Width": 356, "Height": 516}}
        cases = [([good], good), ([], None), ([good, dict(good, window_id=43)], None)]
        for field, value in (("owner_pid", 322), ("layer", 1), ("onscreen", False), ("window_id", 0)):
            cases.append(([dict(good, **{field: value})], None))
        for width, height, accepted in ((340, 490, True), (420, 680, True), (339, 516, False),
                (421, 516, False), (356, 489, False), (356, 681, False)):
            candidate = dict(good, bounds=dict(good["bounds"], Width=width, Height=height))
            cases.append(([candidate], candidate if accepted else None))
        for windows, expected in cases:
            with self.subTest(windows=windows), patch.object(pkg, "text", return_value=json.dumps(windows)) as query:
                self.assertEqual(pkg.mac_window(321, self.root / "window-probe"), expected)
                query.assert_called_once_with(self.root / "window-probe", 321, timeout=5)

    def test_wait_window_records_two_consecutive_observations_of_same_window(self):
        process = Mock(pid=321)
        process.poll.return_value = None
        child = Mock()
        child.__enter__ = Mock(return_value=process)
        child.__exit__ = Mock(return_value=False)
        first = {"window_id": 1, "owner_pid": 321}
        second = {"window_id": 2, "owner_pid": 321, "bounds": {"Width": 356, "Height": 516}}
        third = dict(second, bounds={"Width": 360, "Height": 520})
        probe = Mock(side_effect=[first, second, None, second, third])
        with patch.object(pkg.subprocess, "Popen", return_value=child), patch.object(pkg.time, "sleep"), patch.object(pkg, "terminate") as stop:
            self.assertEqual(pkg.wait_window(self.root / pkg.APP, probe),
                             {"owner_pid": 321, "observations": [second, third]})
            self.assertEqual(probe.call_count, 5)
            stop.assert_called_once_with(process, False)

    @unittest.skipUnless(os.name == "posix", "requires a POSIX shell executable fixture")
    def test_extracted_companion_exact_version_and_disposable_env(self):
        binary = self.root / "unpacked" / pkg.CLI
        env = pkg.smoke_env(self.root / "smoke")
        pkg.put(binary, b'#!/bin/sh\n[ "$1" = --version ] && [ -d "$HOME" ] && [ -z "$GITHUB_TOKEN" ] || exit 1\nprintf "agent-bridge 2.5.0\\n"\n', 0o755)
        with patch.dict(os.environ, {"GITHUB_TOKEN": "fixture-not-a-real-token"}):
            proof = pkg.companion_version(binary, "2.5.0", env)
        self.assertEqual(proof, {"result": "pass", "method": "extracted companion --version", "exit_code": 0,
                                "stdout": "agent-bridge 2.5.0\n", "binary_sha256": pkg.COMMON.sha256_file(binary)})
        with self.assertRaises(ValueError):
            pkg.companion_version(binary, "2.5.1", env)
        for body, error in ((b'printf "agent-bridge 2.5.0"', ValueError),
                            (b'printf "agent-bridge 2.5.0\\nextra\\n"', ValueError),
                            (b'printf "agent-bridge 2.5.0\\n"; exit 1', pkg.subprocess.CalledProcessError),
                            (b'exec /bin/sleep 2', pkg.subprocess.TimeoutExpired)):
            with self.subTest(body=body):
                binary.write_bytes(b"#!/bin/sh\n" + body + b"\n")
                with patch.object(pkg, "CLI_VERSION_SECONDS", 0.2), self.assertRaises(error):
                    pkg.companion_version(binary, "2.5.0", env)

    @unittest.skipUnless(os.name == "posix", "requires a POSIX shell executable fixture")
    def test_qualify_preserves_observed_window_proof_and_checks_companion_first(self):
        gui, cli = self.root / pkg.APP, self.root / pkg.CLI
        pkg.put(gui, b"GUI fixture", 0o755)
        pkg.put(cli, b'#!/bin/sh\nprintf "agent-bridge 2.5.0\\n"\n', 0o755)
        observation = {"window_id": "0x123", "owner_pid": 321, "title": "Agent Bridge",
                       "title_property": "WM_NAME", "map_state": "IsViewable"}
        proof = {"owner_pid": 321, "observations": [observation, observation]}
        payload, exit_code = json.dumps(proof), 0
        # Replace only the GUI supervisor with a real noisy subprocess. The
        # companion fixture and receipt transport use actual process execution.
        real_popen = pkg.subprocess.Popen
        def popen(command, *args, **kwargs):
            if command[0] == "xvfb-run":
                receipt = Path(command[-1])
                self.assertEqual(receipt.parent.parent, kwargs["cwd"])
                self.assertFalse(receipt.exists())
                script = ("import sys\n"
                          "print('dbus-daemon: activated AT-SPI bus')\n"
                          f"print({json.dumps(proof)!r})\n"
                          f"payload = {payload!r}\n"
                          "if payload is not None:\n"
                          "    with open(sys.argv[1], 'x', encoding='utf-8') as f: f.write(payload)\n"
                          f"sys.exit({exit_code})\n")
                return real_popen([sys.executable, "-c", script, str(receipt)], *args, **kwargs)
            return real_popen(command, *args, **kwargs)
        with patch.object(pkg.subprocess, "Popen", side_effect=popen) as launch, patch.object(pkg, "terminate"), patch.object(pkg.platform, "platform", return_value="fixture"):
            result = pkg.qualify(self.root / "smoke", gui, cli, "2.5.0", False)
            self.assertEqual([call.args[0][0] for call in launch.call_args_list], [str(cli), "xvfb-run"])
        self.assertEqual(result["proof"], proof)
        self.assertIn("X11 visible exact window title", result["method"])
        self.assertEqual(result["companion"]["stdout"], "agent-bridge 2.5.0\n")
        for name, payload, exit_code, error in (
                ("missing", None, 0, ValueError), ("malformed", "{", 0, ValueError),
                ("invalid", "{}", 0, ValueError), ("failed", json.dumps(proof), 1, RuntimeError)):
            with self.subTest(name=name), patch.object(pkg.subprocess, "Popen", side_effect=popen), patch.object(pkg, "terminate"), self.assertRaises(error):
                pkg.qualify(self.root / name, gui, cli, "2.5.0", False)
        with patch.object(pkg.subprocess, "Popen", side_effect=popen) as launch, patch.object(pkg, "terminate"):
            with self.assertRaises(ValueError):
                pkg.qualify(self.root / "bad-smoke", gui, cli, "2.5.1", False)
            self.assertEqual([call.args[0][0] for call in launch.call_args_list], [str(cli)])

    def test_reviewed_closures_use_tracked_exact_defaults(self):
        targets = {"aarch64-apple-darwin": (18, 13), "x86_64-unknown-linux-gnu": (25, 15)}
        for target, counts in targets.items():
            for package, count in zip((pkg.APP, pkg.CLI), counts):
                with self.subTest(target=target, package=package):
                    records = self.matrix_records(target, package)
                    self.assertEqual(len(records), count)
                    self.assertEqual(len({(r["code"], r["package"]) for r in records}), count)
                    index = self.notice_fixture(target, package, records)
                    with patch.object(pkg, "committed_files", return_value={pkg.REVIEW_MATRIX}):
                        result = self.collect_fixture(index)
                    self.assertEqual(result["acknowledged_reviews"], records)

    def test_notice_review_requires_exact_metadata_and_scope(self):
        mac, linux = "aarch64-apple-darwin", "x86_64-unknown-linux-gnu"
        common = self.matrix_records(mac, pkg.CLI)
        ring = next(r for r in common if r["package"] == "ring@0.17.14")
        sqlite = next(r for r in common if r["package"] == "libsqlite3-sys@0.41.0")
        llvm = next(r for r in common if r["package"] == "rustix@1.1.6")
        gtk = next(r for r in self.matrix_records(linux, pkg.APP) if r["package"] == "gtk-sys@0.19.0")
        objc = {"code": "native_links_check", "package": "objc2-exception-helper@0.1.1",
                "links": "objc2_exception_helper_0_1"}
        cases = (
            (mac, pkg.APP, [dict(ring, links="changed")]),
            (mac, pkg.APP, [ring, dict(ring, links="changed")]),
            (mac, pkg.APP, [ring, ring]),
            (mac, pkg.CLI, [dict(ring, package="ring@0.17.15")]),
            (mac, pkg.CLI, [dict(sqlite, package="libsqlite3-sys@0.40.0")]),
            (mac, pkg.CLI, [dict(llvm, license="MIT")]),
            (mac, pkg.CLI, [dict(sqlite, bundled_hint=False)]),
            (mac, pkg.CLI, [dict(sqlite, bundled_hint=1)]),
            (mac, pkg.CLI, [{"code": ring["code"], "package": ring["package"]}]),
            (linux, pkg.APP, [dict(gtk, source="changed")]),
            (linux, pkg.CLI, [gtk]),
            (mac, pkg.APP, [gtk]),
            (linux, pkg.APP, [objc]),
            (mac, pkg.CLI, [objc]),
            (linux, pkg.CLI, [{"code": "native_links_check", "package": "new@1.0.0", "links": "new"}]),
        )
        with patch.object(pkg, "committed_files", return_value={pkg.REVIEW_MATRIX}):
            for target, package, records in cases:
                with self.subTest(target=target, package=package, records=records), self.assertRaises(ValueError):
                    self.collect_fixture(self.notice_fixture(target, package, records))
            # An absent tracked item is not an acknowledgment; the actual
            # matching record is still reported without fabricating findings.
            result = self.collect_fixture(self.notice_fixture(mac, pkg.CLI, [ring]))
            self.assertEqual(result["acknowledged_reviews"], [ring])

    def test_notice_review_blocks_missing_attribution_and_sqlcipher(self):
        target = "aarch64-apple-darwin"
        records = self.matrix_records(target, pkg.APP)
        for code in (*sorted(pkg.COMMON.BLOCKING_CODES), "unknown_finding"):
            with self.subTest(code=code), patch.object(pkg, "committed_files", return_value={pkg.REVIEW_MATRIX}), self.assertRaises(ValueError):
                # The helper's matching native-link review cannot waive its missing notice.
                self.collect_fixture(self.notice_fixture(target, pkg.APP, records + [
                    {"code": code, "package": "objc2-exception-helper@0.1.1"}]))
        with patch.object(pkg, "committed_files", return_value={pkg.REVIEW_MATRIX}), self.assertRaises(ValueError):
            self.collect_fixture(self.notice_fixture(target, pkg.APP, records, sqlite=[
                {"package": "libsqlite3-sys@0.41.0", "bundled_hint": True, "sqlcipher_hint": True}]))

    def test_matrix_must_be_tracked_and_cannot_admit_blocking_codes(self):
        target = "aarch64-apple-darwin"
        index = self.notice_fixture(target, pkg.APP, [])
        with patch.object(pkg, "committed_files", return_value=set()), self.assertRaises(ValueError):
            self.collect_fixture(index)
        matrix_path = self.root / pkg.REVIEW_MATRIX
        matrix = json.loads(Path(__file__).with_name("desktop-unix-reviews.json").read_text())
        for item in (matrix["all"][0], {"code": "no_notice_file_found", "package": "fixture@1.0.0"}):
            with self.subTest(item=item), patch.object(pkg, "committed_files", return_value={pkg.REVIEW_MATRIX}):
                candidate = {**matrix, "all": matrix["all"] + [item]}
                matrix_path.parent.mkdir(parents=True, exist_ok=True)
                matrix_path.write_text(json.dumps(candidate))
                with self.assertRaises(ValueError):
                    pkg.tracked_review_keys(self.root, index)

    @unittest.skipUnless(os.name == "posix", "requires POSIX file modes for the ZIP round trip")
    def test_mac_layout_and_zip_permissions(self):
        # Minimal PNG headers test the packaging contract, not image rendering.
        for size, filename in ((32, "32x32.png"), (128, "128x128.png"), (256, "128x128@2x.png")):
            pkg.put(self.root / "app/src-tauri/icons" / filename,
                    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + struct.pack(">II", size, size))
        stage = self.root / "stage"
        app, binaries, docs = pkg.mac_layout(self.root, stage, "2.4.1-rc.1")
        self.assertEqual(plistlib.loads((app / "Contents/Info.plist").read_bytes())["AgentBridgeVersion"], "2.4.1-rc.1")
        self.assertEqual((docs / "AgentBridge.icns").read_bytes()[:4], b"icns")
        pkg.put(binaries / pkg.APP, b"fixture", 0o755)
        records = pkg.snapshot(stage)
        archive = self.root / "fixture.zip"
        pkg.COMMON.write_zip_archive(archive, [pkg.COMMON.ArchiveEntry(name, (stage / name).read_bytes(), mode)
                                             for name, (mode, _, _) in records.items()])
        if not shutil.which("unzip"):
            self.skipTest("unzip is not installed")
        pkg.run("unzip", "-q", archive, "-d", self.root / "unpack")
        self.assertEqual(pkg.snapshot(self.root / "unpack"), records)

    @unittest.skipUnless(shutil.which("dpkg-deb"), "dpkg-deb is not installed")
    def test_deb_round_trip(self):
        stage = self.root / "stage"
        pkg.put(stage / "DEBIAN/control", b"Package: agent-bridge-desktop\nVersion: 2.4.1~rc.1\nArchitecture: amd64\nMaintainer: Agent Bridge contributors\nDescription: packaging fixture\n")
        (stage / "DEBIAN").chmod(0o755)  # Required by dpkg-deb even with a private user umask.
        pkg.put(stage / pkg.LINUX_BIN / pkg.APP, b"fixture", 0o755)
        records = pkg.snapshot(stage)
        archive = self.root / "fixture.deb"
        pkg.run("dpkg-deb", "--root-owner-group", "--build", stage, archive, capture_output=True)
        pkg.run("dpkg-deb", "--raw-extract", archive, self.root / "unpack")
        self.assertEqual(pkg.snapshot(self.root / "unpack"), records)


if __name__ == "__main__":
    unittest.main()
