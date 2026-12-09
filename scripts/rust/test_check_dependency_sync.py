#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline tests for early lockfile, notice, and Unix review matrix pre-checks."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

sys.dont_write_bytecode = True

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

_SPEC = importlib.util.spec_from_file_location(
    "check_dependency_sync", _SCRIPTS_DIR / "check_dependency_sync.py"
)
assert _SPEC is not None and _SPEC.loader is not None
SYNC = importlib.util.module_from_spec(_SPEC)
sys.modules["check_dependency_sync"] = SYNC
_SPEC.loader.exec_module(SYNC)

REAL_REPO = _SCRIPTS_DIR.parent.parent
REAL_SUBPROCESS_RUN = subprocess.run


def _real_review_matrix() -> dict[str, Any]:
    return json.loads((REAL_REPO / SYNC.UNIX_PKG.REVIEW_MATRIX).read_text(encoding="utf-8"))


def _matrix_records(matrix: dict[str, Any], target: str, package: str) -> list[dict[str, Any]]:
    target_bucket = matrix["targets"][target]
    records = list(matrix["all"]) + list(target_bucket["all"])
    if package == SYNC.UNIX_PKG.APP:
        records += list(matrix["app"]) + list(target_bucket["app"])
    return records


def _extract_flag(cmd: list[str], flag: str) -> str:
    idx = cmd.index(flag)
    return cmd[idx + 1]


def _make_index(
    package: str,
    target: str,
    to_verify: list[dict[str, Any]],
    sqlite: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "package": package,
        "version": "2.7.0",
        "target": target,
        "packages": [
            {
                "name": package,
                "version": "2.7.0",
                "workspace": True,
                "dep_kinds": ["root"],
                "features": [],
                "license": "Apache-2.0",
                "license_file": None,
                "links": None,
                "notices": [],
            }
        ],
        "sqlite": [] if sqlite is None else sqlite,
        "to_verify": to_verify,
    }


def _make_temp_repo(base: Path) -> Path:
    repo = base / "repo"
    (repo / "licenses/rust-fallbacks").mkdir(parents=True)
    (repo / "scripts/rust").mkdir(parents=True)
    (repo / "app/src-tauri").mkdir(parents=True)
    (repo / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
    (repo / "app/src-tauri/Cargo.toml").write_text("[package]\n", encoding="utf-8")
    (repo / "NOTICE").write_text(
        (REAL_REPO / "NOTICE").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (repo / SYNC.NOTICES.PINNED_NOTICE_ROOT / "pins.json").write_bytes(
        (REAL_REPO / SYNC.NOTICES.PINNED_NOTICE_ROOT / "pins.json").read_bytes()
    )
    (repo / SYNC.UNIX_PKG.REVIEW_MATRIX).write_bytes(
        (REAL_REPO / SYNC.UNIX_PKG.REVIEW_MATRIX).read_bytes()
    )
    return repo


class CheckDependencySyncTests(unittest.TestCase):
    def test_classify_cargo_error_distinguishes_causes(self) -> None:
        self.assertEqual(
            SYNC.classify_cargo_error(
                "error: cannot update the lock file /repo/Cargo.lock because --locked was passed to prevent this",
                offline=True,
            ),
            "lockfile_out_of_sync",
        )
        self.assertEqual(
            SYNC.classify_cargo_error(
                "error: cannot create the lock file /repo/app/src-tauri/Cargo.lock because --locked was passed",
                offline=False,
            ),
            "lockfile_out_of_sync",
        )
        self.assertEqual(
            SYNC.classify_cargo_error(
                "error: the lock file /repo/Cargo.lock needs to be updated but --locked was passed to prevent this",
                offline=False,
            ),
            "lockfile_out_of_sync",
        )
        self.assertEqual(
            SYNC.classify_cargo_error(
                "error: failed to download `sha2 v0.11.3`\nCaused by:\n  attempting to make an HTTP request, but --offline was specified",
                offline=True,
            ),
            "incomplete_cargo_cache",
        )
        self.assertEqual(
            SYNC.classify_cargo_error(
                "note: offline mode (via `--offline`) can sometimes cause surprising resolution failures",
                offline=True,
            ),
            "incomplete_cargo_cache",
        )
        self.assertEqual(
            SYNC.classify_cargo_error(
                "error: failed to select a version for the requirement `serde = \"^99.0.0\"`",
                offline=False,
            ),
            "cargo_fetch_failed",
        )
        self.assertEqual(
            SYNC.classify_cargo_error(
                "error: no matching package named `nonexistent` found",
                offline=False,
            ),
            "cargo_fetch_failed",
        )

    def test_classify_notice_error_distinguishes_causes(self) -> None:
        self.assertEqual(
            SYNC.classify_notice_error("attempting to make an HTTP request, but --offline was specified"),
            "incomplete_cargo_cache",
        )
        self.assertEqual(
            SYNC.classify_notice_error("cannot update the lock file /repo/Cargo.lock because --locked"),
            "lockfile_out_of_sync",
        )
        self.assertEqual(
            SYNC.classify_notice_error("reviewed notice manifest digest mismatch"),
            "pinned_notice_manifest_error",
        )
        self.assertEqual(
            SYNC.classify_notice_error("reviewed upstream notice digest mismatch"),
            "pinned_notice_manifest_error",
        )
        self.assertEqual(
            SYNC.classify_notice_error("reviewed native SDK member digest mismatch"),
            "pinned_notice_manifest_error",
        )
        self.assertEqual(
            SYNC.classify_notice_error("cargo metadata failed (101)"),
            "notice_collection_error",
        )

    def test_tauri_lockfile_out_of_sync_while_root_passes(self) -> None:
        matrix = _real_review_matrix()

        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if cmd[0] == "git":
                return REAL_SUBPROCESS_RUN(cmd, **kwargs)
            if cmd[0] == "cargo":
                manifest = _extract_flag(cmd, "--manifest-path")
                if manifest.replace("\\", "/").endswith("app/src-tauri/Cargo.toml"):
                    return subprocess.CompletedProcess(
                        cmd,
                        101,
                        stdout="",
                        stderr="error: cannot update the lock file app/src-tauri/Cargo.lock because --locked was passed to prevent this\n",
                    )
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            target = _extract_flag(cmd, "--target")
            package = _extract_flag(cmd, "--package")
            out_dir = Path(_extract_flag(cmd, "--out-dir"))
            out_dir.mkdir(parents=True, exist_ok=True)
            records = (
                []
                if target == "x86_64-pc-windows-msvc"
                else _matrix_records(matrix, target, package)
            )
            (out_dir / "index.json").write_text(
                json.dumps(_make_index(package, target, records)), encoding="utf-8"
            )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch.object(SYNC.subprocess, "run", side_effect=fake_run):
            report = SYNC.run_checks(REAL_REPO, fetch=True)

        self.assertFalse(report["ok"])
        self.assertEqual(len(report["diagnostics"]), 1)
        diag = report["diagnostics"][0]
        self.assertEqual(diag["category"], "lockfile_out_of_sync")
        self.assertEqual(diag["manifest"], "app/src-tauri/Cargo.toml")
        self.assertEqual([c["manifest"] for c in report["closures"]], ["Cargo.toml"] * 3)

    def test_root_lockfile_out_of_sync_while_tauri_passes(self) -> None:
        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if cmd[0] == "git":
                return REAL_SUBPROCESS_RUN(cmd, **kwargs)
            if cmd[0] == "cargo":
                manifest = _extract_flag(cmd, "--manifest-path").replace("\\", "/")
                if manifest.endswith("/Cargo.toml") and not manifest.endswith("app/src-tauri/Cargo.toml"):
                    return subprocess.CompletedProcess(
                        cmd,
                        101,
                        stdout="",
                        stderr="error: cannot update the lock file Cargo.lock because --locked was passed to prevent this\n",
                    )
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            raise AssertionError(f"unexpected notice subprocess call: {cmd}")

        with patch.object(SYNC.subprocess, "run", side_effect=fake_run):
            report = SYNC.run_checks(REAL_REPO, fetch=True)

        self.assertFalse(report["ok"])
        self.assertEqual(len(report["diagnostics"]), 1)
        self.assertEqual(report["diagnostics"][0]["category"], "lockfile_out_of_sync")
        self.assertEqual(report["diagnostics"][0]["manifest"], "Cargo.toml")
        self.assertEqual(report["closures"], [])

    def test_incomplete_cargo_cache_reports_distinct_category(self) -> None:
        def fake_fetch_offline_fail(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if cmd[0] == "cargo":
                return subprocess.CompletedProcess(
                    cmd,
                    101,
                    stdout="",
                    stderr="error: failed to download `sha2 v0.11.3`\nCaused by:\n  attempting to make an HTTP request, but --offline was specified\n",
                )
            return REAL_SUBPROCESS_RUN(cmd, **kwargs)

        with patch.object(SYNC.subprocess, "run", side_effect=fake_fetch_offline_fail):
            report = SYNC.run_checks(REAL_REPO, fetch=False)

        self.assertFalse(report["ok"])
        self.assertEqual(len(report["diagnostics"]), 2)
        self.assertTrue(all(d["category"] == "incomplete_cargo_cache" for d in report["diagnostics"]))

    def test_missing_cached_source_finding_reports_incomplete_cargo_cache(self) -> None:
        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if cmd[0] == "git":
                return REAL_SUBPROCESS_RUN(cmd, **kwargs)
            if cmd[0] == "cargo":
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            target = _extract_flag(cmd, "--target")
            package = _extract_flag(cmd, "--package")
            out_dir = Path(_extract_flag(cmd, "--out-dir"))
            out_dir.mkdir(parents=True, exist_ok=True)
            records = (
                [{"code": "missing_cached_source", "package": "foo@1.0.0"}]
                if package == "agent-bridge" and target == "x86_64-pc-windows-msvc"
                else []
            )
            (out_dir / "index.json").write_text(
                json.dumps(_make_index(package, target, records)), encoding="utf-8"
            )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch.object(SYNC.subprocess, "run", side_effect=fake_run):
            report = SYNC.run_checks(
                REAL_REPO, targets=["x86_64-pc-windows-msvc"], fetch=False
            )

        self.assertFalse(report["ok"])
        self.assertEqual(len(report["diagnostics"]), 1)
        self.assertEqual(report["diagnostics"][0]["category"], "incomplete_cargo_cache")

    def test_pinned_manifest_missing_or_tampered_fails_with_distinct_category(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_temp_repo(Path(tmp))
            pins_path = repo / SYNC.NOTICES.PINNED_NOTICE_ROOT / "pins.json"
            pins_path.write_text("{}\n", encoding="utf-8")

            def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
                if cmd[0] == "cargo":
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                target = _extract_flag(cmd, "--target")
                package = _extract_flag(cmd, "--package")
                out_dir = Path(_extract_flag(cmd, "--out-dir"))
                out_dir.mkdir(parents=True, exist_ok=True)
                (out_dir / "index.json").write_text(
                    json.dumps(_make_index(package, target, [])), encoding="utf-8"
                )
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with patch.object(SYNC.subprocess, "run", side_effect=fake_run):
                tampered_report = SYNC.run_checks(
                    repo, targets=["x86_64-pc-windows-msvc"], fetch=False
                )
            self.assertFalse(tampered_report["ok"])
            self.assertEqual(
                [d["category"] for d in tampered_report["diagnostics"]],
                ["pinned_notice_manifest_error"],
            )

            pins_path.unlink()
            with patch.object(SYNC.subprocess, "run", side_effect=fake_run):
                missing_report = SYNC.run_checks(
                    repo, targets=["x86_64-pc-windows-msvc"], fetch=False
                )
            self.assertFalse(missing_report["ok"])
            self.assertEqual(
                [d["category"] for d in missing_report["diagnostics"]],
                ["pinned_notice_manifest_error"],
            )

    def test_unreviewed_unix_dependency_fails_without_auto_approving(self) -> None:
        matrix = _real_review_matrix()

        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if cmd[0] == "git":
                return REAL_SUBPROCESS_RUN(cmd, **kwargs)
            if cmd[0] == "cargo":
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            target = _extract_flag(cmd, "--target")
            package = _extract_flag(cmd, "--package")
            out_dir = Path(_extract_flag(cmd, "--out-dir"))
            out_dir.mkdir(parents=True, exist_ok=True)
            records = _matrix_records(matrix, target, package)
            if package == SYNC.UNIX_PKG.APP:
                records = [
                    r for r in records if not r["package"].startswith("tauri-plugin-dialog@")
                ]
                records.append(
                    {
                        "code": "native_links_check",
                        "links": "tauri-plugin-dialog",
                        "package": "tauri-plugin-dialog@999.0.0-unreviewed",
                    }
                )
            (out_dir / "index.json").write_text(
                json.dumps(_make_index(package, target, records)), encoding="utf-8"
            )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch.object(SYNC.subprocess, "run", side_effect=fake_run):
            report = SYNC.run_checks(
                REAL_REPO, targets=["x86_64-unknown-linux-gnu"], fetch=False
            )

        self.assertFalse(report["ok"])
        self.assertEqual(len(report["diagnostics"]), 1)
        diag = report["diagnostics"][0]
        self.assertEqual(diag["category"], "unreviewed_dependency_finding")
        self.assertEqual(diag["package"], SYNC.UNIX_PKG.APP)
        self.assertEqual(diag["findings"][0]["package"], "tauri-plugin-dialog@999.0.0-unreviewed")

    def test_blocking_notice_and_sqlcipher_fail_on_all_three_targets(self) -> None:
        matrix = _real_review_matrix()
        sqlite_sqlcipher = [
            {
                "package": "libsqlite3-sys@0.40.0",
                "bundled_hint": True,
                "sqlcipher_hint": True,
            }
        ]

        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if cmd[0] == "git":
                return REAL_SUBPROCESS_RUN(cmd, **kwargs)
            if cmd[0] == "cargo":
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            target = _extract_flag(cmd, "--target")
            package = _extract_flag(cmd, "--package")
            out_dir = Path(_extract_flag(cmd, "--out-dir"))
            out_dir.mkdir(parents=True, exist_ok=True)
            records = (
                []
                if target == "x86_64-pc-windows-msvc"
                else _matrix_records(matrix, target, package)
            )
            sqlite: list[dict[str, Any]] = []
            if package == "agent-bridge":
                records = list(records) + [
                    {"code": "no_notice_file_found", "package": "new-crate@0.1.0", "license": "MIT"}
                ]
                sqlite = sqlite_sqlcipher
            (out_dir / "index.json").write_text(
                json.dumps(_make_index(package, target, records, sqlite=sqlite)),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch.object(SYNC.subprocess, "run", side_effect=fake_run):
            report = SYNC.run_checks(REAL_REPO, fetch=False)

        self.assertFalse(report["ok"])
        self.assertEqual(
            {d["target"] for d in report["diagnostics"]},
            set(SYNC.DEFAULT_TARGETS),
        )
        self.assertTrue(all(d["category"] == "blocking_notice_finding" for d in report["diagnostics"]))

    def test_windows_review_items_pass_without_fabricating_approvals(self) -> None:
        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if cmd[0] == "cargo":
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            target = _extract_flag(cmd, "--target")
            package = _extract_flag(cmd, "--package")
            out_dir = Path(_extract_flag(cmd, "--out-dir"))
            out_dir.mkdir(parents=True, exist_ok=True)
            records = [{"code": "native_links_check", "links": "WebView2", "package": "webview2-com-sys@0.39.1"}]
            (out_dir / "index.json").write_text(
                json.dumps(_make_index(package, target, records)), encoding="utf-8"
            )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch.object(SYNC.subprocess, "run", side_effect=fake_run):
            report = SYNC.run_checks(
                REAL_REPO, targets=["x86_64-pc-windows-msvc"], fetch=False
            )

        self.assertTrue(report["ok"])
        self.assertEqual(report["diagnostics"], [])
        self.assertEqual(len(report["closures"]), 2)
        self.assertEqual([c["windows_review_items"] for c in report["closures"]], [1, 1])
        self.assertEqual([c["acknowledged_reviews"] for c in report["closures"]], [0, 0])

    def test_untracked_or_malformed_review_matrix_reports_error(self) -> None:
        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if cmd[0] == "git":
                return REAL_SUBPROCESS_RUN(cmd, **kwargs)
            if cmd[0] == "cargo":
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            target = _extract_flag(cmd, "--target")
            package = _extract_flag(cmd, "--package")
            out_dir = Path(_extract_flag(cmd, "--out-dir"))
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "index.json").write_text(
                json.dumps(_make_index(package, target, [])), encoding="utf-8"
            )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch.object(SYNC.UNIX_PKG, "committed_files", return_value=set()):
            with patch.object(SYNC.subprocess, "run", side_effect=fake_run):
                untracked_report = SYNC.run_checks(
                    REAL_REPO, targets=["x86_64-unknown-linux-gnu"], fetch=False
                )
        self.assertFalse(untracked_report["ok"])
        self.assertTrue(
            all(d["category"] == "review_matrix_error" for d in untracked_report["diagnostics"])
        )

        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_temp_repo(Path(tmp))
            (repo / SYNC.UNIX_PKG.REVIEW_MATRIX).write_text("{not-json", encoding="utf-8")
            with patch.object(
                SYNC.UNIX_PKG, "committed_files", return_value={SYNC.UNIX_PKG.REVIEW_MATRIX}
            ):
                with patch.object(SYNC.subprocess, "run", side_effect=fake_run):
                    bad_json_report = SYNC.run_checks(
                        repo, targets=["x86_64-unknown-linux-gnu"], fetch=False
                    )
            self.assertFalse(bad_json_report["ok"])
            self.assertTrue(
                all(d["category"] == "review_matrix_error" for d in bad_json_report["diagnostics"])
            )

    def test_timeouts_return_structured_failures(self) -> None:
        def timeout_cargo(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if cmd[0] == "cargo":
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=60)
            return REAL_SUBPROCESS_RUN(cmd, **kwargs)

        with patch.object(SYNC.subprocess, "run", side_effect=timeout_cargo):
            with contextlib.redirect_stderr(io.StringIO()):
                rc_cargo = SYNC.main(["--repo", str(REAL_REPO)])
        self.assertEqual(rc_cargo, 1)

        def timeout_notices(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if cmd[0] == "git":
                return REAL_SUBPROCESS_RUN(cmd, **kwargs)
            if cmd[0] == "cargo":
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=60)

        stdout_buf = io.StringIO()
        with patch.object(SYNC.subprocess, "run", side_effect=timeout_notices):
            with contextlib.redirect_stdout(stdout_buf):
                rc_notices = SYNC.main(
                    ["--repo", str(REAL_REPO), "--target", "x86_64-pc-windows-msvc", "--json"]
                )
        self.assertEqual(rc_notices, 1)
        payload = json.loads(stdout_buf.getvalue())
        self.assertFalse(payload["ok"])
        self.assertTrue(all(d["category"] == "notice_collection_error" for d in payload["diagnostics"]))

    def test_full_happy_path_across_all_six_closures(self) -> None:
        matrix = _real_review_matrix()

        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if cmd[0] == "git":
                return REAL_SUBPROCESS_RUN(cmd, **kwargs)
            if cmd[0] == "cargo":
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            target = _extract_flag(cmd, "--target")
            package = _extract_flag(cmd, "--package")
            out_dir = Path(_extract_flag(cmd, "--out-dir"))
            out_dir.mkdir(parents=True, exist_ok=True)
            records = (
                [{"code": "native_links_check", "links": "ring", "package": "ring@0.17.14"}]
                if target == "x86_64-pc-windows-msvc"
                else _matrix_records(matrix, target, package)
            )
            (out_dir / "index.json").write_text(
                json.dumps(_make_index(package, target, records)), encoding="utf-8"
            )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        stdout_buf = io.StringIO()
        with patch.object(SYNC.subprocess, "run", side_effect=fake_run):
            with contextlib.redirect_stdout(stdout_buf):
                rc = SYNC.main(["--repo", str(REAL_REPO), "--fetch", "--json"])

        self.assertEqual(rc, 0)
        payload = json.loads(stdout_buf.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["mode"], "fetch")
        self.assertEqual(len(payload["closures"]), 6)
        self.assertEqual(payload["diagnostics"], [])

    def test_target_policy_accepts_only_explicitly_supported_targets(self) -> None:
        self.assertEqual(SYNC.target_policy("x86_64-unknown-linux-gnu"), "unix_reviewed")
        self.assertEqual(SYNC.target_policy("aarch64-apple-darwin"), "unix_reviewed")
        self.assertEqual(SYNC.target_policy("x86_64-pc-windows-msvc"), "blocking_only")
        for unsupported in (
            "x86_64-apple-darwin",
            "aarch64-unknown-linux-gnu",
            "not-a-triple",
        ):
            with self.subTest(target=unsupported), self.assertRaises(ValueError):
                SYNC.target_policy(unsupported)

    def test_cli_rejects_unsupported_unix_target_before_running_cargo(self) -> None:
        for unsupported in (
            "x86_64-apple-darwin",
            "aarch64-unknown-linux-gnu",
            "not-a-triple",
        ):
            stdout_buf = io.StringIO()
            with self.subTest(target=unsupported):
                with patch.object(SYNC.subprocess, "run") as mock_run:
                    with contextlib.redirect_stdout(stdout_buf):
                        rc = SYNC.main(
                            ["--repo", str(REAL_REPO), "--target", unsupported, "--json"]
                        )
                mock_run.assert_not_called()
                self.assertEqual(rc, 1)
                payload = json.loads(stdout_buf.getvalue())
                self.assertFalse(payload["ok"])
                self.assertEqual(payload["closures"], [])
                self.assertEqual(payload["manifests"], [])
                self.assertEqual(
                    [d["category"] for d in payload["diagnostics"]],
                    ["unsupported_target"],
                )
                self.assertEqual(payload["diagnostics"][0]["target"], unsupported)

    def test_run_checks_rejects_unsupported_target_even_when_mixed_with_supported(self) -> None:
        with patch.object(SYNC.subprocess, "run") as mock_run:
            mixed = SYNC.run_checks(
                REAL_REPO,
                targets=["aarch64-apple-darwin", "x86_64-apple-darwin"],
                fetch=False,
            )
            empty = SYNC.run_checks(REAL_REPO, targets=[], fetch=False)
        mock_run.assert_not_called()
        self.assertFalse(mixed["ok"])
        self.assertEqual(mixed["closures"], [])
        self.assertEqual([d["category"] for d in mixed["diagnostics"]], ["unsupported_target"])
        self.assertEqual(mixed["diagnostics"][0]["target"], "x86_64-apple-darwin")
        self.assertFalse(empty["ok"])
        self.assertEqual(empty["closures"], [])
        self.assertEqual([d["category"] for d in empty["diagnostics"]], ["unsupported_target"])


if __name__ == "__main__":
    unittest.main()
