#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline tests for check_doc_facts.py covering drifts, history protection, and contracts."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

_SPEC = importlib.util.spec_from_file_location(
    "check_doc_facts", _SCRIPTS_DIR / "check_doc_facts.py"
)
assert _SPEC is not None and _SPEC.loader is not None
DOC_FACTS = importlib.util.module_from_spec(_SPEC)
sys.modules["check_doc_facts"] = DOC_FACTS
_SPEC.loader.exec_module(DOC_FACTS)

REAL_REPO = _SCRIPTS_DIR.parent.parent
PORTABLE_CLI_TEST = (
    "cargo test --locked -p agent-bridge --lib -- runtime::catalogue_metadata_tests"
    " catalogue_selection::tests manifest_cli::tests client_sessions::tests"
    " session_profile::tests runtime::stdio_output::tests"
)

_INPUT_FILES: tuple[str, ...] = (
    "Cargo.toml",
    "README.md",
    "CONTRIBUTING.md",
    ".github/workflows/ci.yml",
    "rust/core/src/lib.rs",
    "rust/cli/src/capability_manifest.rs",
    "rust/cli/src/manifest_cli.rs",
    "rust/cli/src/mission_focus.rs",
    "rust/cli/src/catalogue_selection.rs",
    "docs/TOOLS.md",
    "docs/WORKSTATION-MODES.md",
    "docs/CI-BUDGET.md",
    "contracts/stdio-workspace-tool-docs.json",
    "contracts/workstation-tool-docs.json",
    "contracts/mission-tools-v1.json",
    "contracts/task-room-v1.json",
    "contracts/browser-tools-v1.json",
    "contracts/windows-tools-v1.json",
)


def _copy_fixture_repo(base: Path) -> Path:
    repo = base / "repo"
    for rel in _INPUT_FILES:
        src = REAL_REPO / rel
        dst = repo / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    sql_dir = repo / "contracts/sqlite"
    sql_dir.mkdir(parents=True, exist_ok=True)
    for sql_file in (REAL_REPO / "contracts/sqlite").iterdir():
        if sql_file.is_file():
            shutil.copy2(sql_file, sql_dir / sql_file.name)
    return repo


class CheckDocFactsTests(unittest.TestCase):
    def test_real_repo_passes_nominally(self) -> None:
        stdout_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf):
            rc = DOC_FACTS.main(["--repo", str(REAL_REPO), "--json"])
        self.assertEqual(rc, 0)
        payload = json.loads(stdout_buf.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["diagnostics"], [])
        self.assertEqual(
            payload["facts"],
            {
                "editions": ["documented", "invitations", "original"],
                "schema_version": 8,
                "crate_count": 14,
                "unified_count": 46,
                "stdio_count": 22,
                "mission_focus_count": 10,
                "specialized_counts": {
                    "core": 19,
                    "code": 19,
                    "desktop": 10,
                    "automation": 18,
                    "extensions": 6,
                },
            },
        )

    def test_swapped_edition_digests_fail_in_tools_and_workstation_modes(self) -> None:
        facts = DOC_FACTS._extract_rust_facts(REAL_REPO)
        orig = facts["editions"]["original"]
        docd = facts["editions"]["documented"]

        for rel in ("docs/TOOLS.md", "docs/WORKSTATION-MODES.md"):
            with self.subTest(doc=rel), tempfile.TemporaryDirectory() as tmp:
                repo = _copy_fixture_repo(Path(tmp))
                target = repo / rel
                text = target.read_text(encoding="utf-8")
                # Swap original and documented hashes everywhere in that doc's table.
                swapped = (
                    text.replace(orig, "__TMP_HASH__")
                    .replace(docd, orig)
                    .replace("__TMP_HASH__", docd)
                )
                self.assertNotEqual(text, swapped)
                target.write_text(swapped, encoding="utf-8")
                report = DOC_FACTS.run_checks(repo)
                self.assertFalse(report["ok"])
                self.assertEqual(
                    [d["category"] for d in report["diagnostics"]],
                    ["edition_digest_mismatch"],
                )

    def test_workstation_modes_manifest_check_paragraph_requires_invitations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _copy_fixture_repo(Path(tmp))
            wm = repo / "docs/WORKSTATION-MODES.md"
            text = wm.read_text(encoding="utf-8")
            updated = text.replace(
                "known `original`, `documented`, or `invitations` seal",
                "known `original` or `documented` seal",
            )
            self.assertNotEqual(text, updated)
            wm.write_text(updated, encoding="utf-8")
            report = DOC_FACTS.run_checks(repo)
            self.assertFalse(report["ok"])
            self.assertEqual(
                [d["category"] for d in report["diagnostics"]],
                ["edition_digest_mismatch"],
            )

    def test_stale_active_schema_fails_while_historical_releases_stay_protected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _copy_fixture_repo(Path(tmp))
            tools = repo / "docs/TOOLS.md"
            tools.write_text(
                tools.read_text(encoding="utf-8").replace(
                    "Backed by SQLite schema v8", "Backed by SQLite schema v7"
                ),
                encoding="utf-8",
            )
            stale_report = DOC_FACTS.run_checks(repo)
            self.assertFalse(stale_report["ok"])
            self.assertEqual(
                [d["category"] for d in stale_report["diagnostics"]],
                ["schema_version_mismatch"],
            )

        # Bumping current code + active TOOLS.md to v9 MUST accept historical "SQLite schema 8"
        # inside README.md's "### Releases" section.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _copy_fixture_repo(Path(tmp))
            core_lib = repo / "rust/core/src/lib.rs"
            core_lib.write_text(
                core_lib.read_text(encoding="utf-8").replace(
                    "CURRENT_SCHEMA_VERSION: u32 = 8;", "CURRENT_SCHEMA_VERSION: u32 = 9;"
                ),
                encoding="utf-8",
            )
            (repo / "contracts/sqlite/009_future_schema.sql").write_text("-- 9\n", encoding="utf-8")
            tools = repo / "docs/TOOLS.md"
            tools.write_text(
                tools.read_text(encoding="utf-8").replace(
                    "Backed by SQLite schema v8", "Backed by SQLite schema v9"
                ),
                encoding="utf-8",
            )
            readme_text = (repo / "README.md").read_text(encoding="utf-8")
            self.assertIn("SQLite schema 8", readme_text)
            bumped_report = DOC_FACTS.run_checks(repo)
            self.assertTrue(bumped_report["ok"], bumped_report["diagnostics"])

        # Conversely, a stale schema mention BEFORE "### Releases" in README.md MUST fail.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _copy_fixture_repo(Path(tmp))
            readme = repo / "README.md"
            readme.write_text(
                readme.read_text(encoding="utf-8").replace(
                    "### Releases",
                    "Uses SQLite schema 7 for active state.\n\n### Releases",
                    1,
                ),
                encoding="utf-8",
            )
            active_readme_report = DOC_FACTS.run_checks(repo)
            self.assertFalse(active_readme_report["ok"])
            self.assertEqual(
                [d["category"] for d in active_readme_report["diagnostics"]],
                ["schema_version_mismatch"],
            )

    def test_wrong_crate_count_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _copy_fixture_repo(Path(tmp))
            contrib = repo / "CONTRIBUTING.md"
            contrib.write_text(
                contrib.read_text(encoding="utf-8").replace("all 14 crates", "all 13 crates"),
                encoding="utf-8",
            )
            report = DOC_FACTS.run_checks(repo)
            self.assertFalse(report["ok"])
            self.assertEqual(
                [d["category"] for d in report["diagnostics"]],
                ["workspace_crate_count_mismatch"],
            )

    def test_late_pickup_recovery_tests_required_in_ci_and_docs(self) -> None:
        token = "skills/agent-bridge-web-dispatch/recovery-late-pickup.test.mjs"
        with tempfile.TemporaryDirectory() as tmp:
            repo = _copy_fixture_repo(Path(tmp))
            ci = repo / ".github/workflows/ci.yml"
            ci.write_text(
                ci.read_text(encoding="utf-8").replace(f"run: node --test {token}", "run: echo skipped"),
                encoding="utf-8",
            )
            report = DOC_FACTS.run_checks(repo)
            self.assertFalse(report["ok"])
            self.assertEqual([d["category"] for d in report["diagnostics"]], ["ci_workflow_mismatch"])
        with tempfile.TemporaryDirectory() as tmp:
            repo = _copy_fixture_repo(Path(tmp))
            contrib = repo / "CONTRIBUTING.md"
            contrib.write_text(
                contrib.read_text(encoding="utf-8").replace(f"node --test {token}\n", ""),
                encoding="utf-8",
            )
            report = DOC_FACTS.run_checks(repo)
            self.assertFalse(report["ok"])
            self.assertEqual([d["category"] for d in report["diagnostics"]], ["ci_workflow_mismatch"])

    def test_ci_command_deleted_commented_or_moved_fails(self) -> None:
        token = "skills/agent-bridge-web-dispatch/portable-contract.test.mjs"
        # 1. Deleted from quick-rust
        with tempfile.TemporaryDirectory() as tmp:
            repo = _copy_fixture_repo(Path(tmp))
            ci = repo / ".github/workflows/ci.yml"
            ci.write_text(
                ci.read_text(encoding="utf-8").replace(
                    f"run: node --test {token}", "run: echo skipped"
                ),
                encoding="utf-8",
            )
            report = DOC_FACTS.run_checks(repo)
            self.assertFalse(report["ok"])
            self.assertEqual(
                [d["category"] for d in report["diagnostics"]], ["ci_workflow_mismatch"]
            )

        # 2. Only present inside a comment line
        with tempfile.TemporaryDirectory() as tmp:
            repo = _copy_fixture_repo(Path(tmp))
            ci = repo / ".github/workflows/ci.yml"
            ci.write_text(
                ci.read_text(encoding="utf-8").replace(
                    f"run: node --test {token}",
                    f"run: |\n          # node --test {token}\n          echo disabled",
                ),
                encoding="utf-8",
            )
            report = DOC_FACTS.run_checks(repo)
            self.assertFalse(report["ok"])
            self.assertEqual(
                [d["category"] for d in report["diagnostics"]], ["ci_workflow_mismatch"]
            )

        # 3. Moved from quick-rust into full test-and-build job
        with tempfile.TemporaryDirectory() as tmp:
            repo = _copy_fixture_repo(Path(tmp))
            ci = repo / ".github/workflows/ci.yml"
            moved = ci.read_text(encoding="utf-8").replace(
                f"run: node --test {token}", "run: echo moved"
            )
            moved = moved.replace(
                "Smoke-check CLI version & help\n",
                f"Smoke-check CLI version & help\n        run: node --test {token}\n      - name: Dummy\n",
                1,
            )
            ci.write_text(moved, encoding="utf-8")
            parsed = DOC_FACTS._extract_job_steps(moved)
            self.assertTrue(
                any(
                    any(token in arg for arg in cmd)
                    for step in parsed["test-and-build"]["steps"]
                    for cmd in step["commands"]
                )
            )
            report = DOC_FACTS.run_checks(repo)
            self.assertFalse(report["ok"])
            self.assertEqual(
                [d["category"] for d in report["diagnostics"]], ["ci_workflow_mismatch"]
            )

        # 4. Inline trailing comment, step-level `if: false`, `echo` wrapper, `continue-on-error: true`,
        # folded YAML `>`, conditional shell block `if false; then ... fi`, early exit, and non-bash shell
        disabled_variants = (
            f"run: echo disabled # node --test {token}",
            f"if: false\n        run: node --test {token}",
            f"run: echo node --test {token}",
            f"continue-on-error: true\n        run: node --test {token}",
            f"run: >\n          echo disabled\n          node --test {token}",
            f"run: |\n          if false; then\n            node --test {token}\n          fi",
            f"run: |\n          exit 0\n          node --test {token}",
            f"shell: pwsh\n        run: node --test {token}",
        )
        for replacement in disabled_variants:
            with self.subTest(replacement=replacement), tempfile.TemporaryDirectory() as tmp:
                repo = _copy_fixture_repo(Path(tmp))
                ci = repo / ".github/workflows/ci.yml"
                ci.write_text(
                    ci.read_text(encoding="utf-8").replace(
                        f"run: node --test {token}", replacement
                    ),
                    encoding="utf-8",
                )
                report = DOC_FACTS.run_checks(repo)
                self.assertFalse(report["ok"])
                self.assertEqual(
                    [d["category"] for d in report["diagnostics"]],
                    ["ci_workflow_mismatch"],
                )

        # 5. Job-level `if: false` placed AFTER `steps:` in quick-rust MUST fail.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _copy_fixture_repo(Path(tmp))
            ci = repo / ".github/workflows/ci.yml"
            text = ci.read_text(encoding="utf-8").replace(
                "    if: needs.hygiene-and-source-archive.outputs.lane == 'quick'\n",
                "",
                1,
            )
            text = text.replace(
                f"        run: node --test {token}\n",
                f"        run: node --test {token}\n    if: false\n",
                1,
            )
            ci.write_text(text, encoding="utf-8")
            report = DOC_FACTS.run_checks(repo)
            self.assertFalse(report["ok"])
            self.assertEqual(
                [d["category"] for d in report["diagnostics"]],
                ["ci_workflow_mismatch"],
            )

        # 6. Cargo flags that suppress test execution (`--no-run`, `--list`) MUST fail.
        cargo_orig = PORTABLE_CLI_TEST
        for cargo_bad in (
            cargo_orig.replace("cargo test", "cargo test --no-run"),
            cargo_orig.replace(" -- ", " -- --list "),
            cargo_orig.replace(" -- ", " -- --exact "),
            cargo_orig.replace(" -- ", " -- --skip client_sessions::tests "),
            cargo_orig.replace(" runtime::stdio_output::tests", ""),
            cargo_orig + " client_sessions::tests",
        ):
            with self.subTest(cargo_bad=cargo_bad), tempfile.TemporaryDirectory() as tmp:
                repo = _copy_fixture_repo(Path(tmp))
                ci = repo / ".github/workflows/ci.yml"
                src = ci.read_text(encoding="utf-8")
                self.assertIn(cargo_orig, src)
                ci.write_text(src.replace(cargo_orig, cargo_bad, 1), encoding="utf-8")
                report = DOC_FACTS.run_checks(repo)
                self.assertFalse(report["ok"])
                self.assertEqual(
                    [d["category"] for d in report["diagnostics"]],
                    ["ci_workflow_mismatch"],
                )

        # 7. Repeated single-value options overriding earlier scope (`-p`, `--pattern`, `--baseline`, `--package`) MUST fail.
        repeated_cases = (
            (
                "python3 -m unittest discover -s scripts/rust -p 'test_*.py'",
                "python3 -m unittest discover -s scripts/rust -p 'test_*.py' -p 'test_ci_scope.py'",
            ),
            (
                "python3 -m unittest discover -s scripts/rust -p 'test_*.py'",
                "python3 -m unittest discover -s scripts/rust -p 'test_*.py' --pattern=test_ci_scope.py",
            ),
            (
                "ty check --python-version 3.13 --python-platform linux --baseline scripts/rust/ty-baseline.json scripts/rust",
                "ty check --python-version 3.13 --python-platform linux --baseline scripts/rust/ty-baseline.json --baseline=other.json scripts/rust",
            ),
            (
                cargo_orig,
                cargo_orig.replace("-p agent-bridge", "-p agent-bridge --package=agent-bridge-core"),
            ),
        )
        for orig_cmd, bad_cmd in repeated_cases:
            with self.subTest(bad_cmd=bad_cmd), tempfile.TemporaryDirectory() as tmp:
                repo = _copy_fixture_repo(Path(tmp))
                ci = repo / ".github/workflows/ci.yml"
                src = ci.read_text(encoding="utf-8")
                self.assertIn(orig_cmd, src)
                ci.write_text(src.replace(orig_cmd, bad_cmd, 1), encoding="utf-8")
                report = DOC_FACTS.run_checks(repo)
                self.assertFalse(report["ok"])
                self.assertEqual(
                    [d["category"] for d in report["diagnostics"]],
                    ["ci_workflow_mismatch"],
                )

        # 8. Unrecognized workflow structure
        with tempfile.TemporaryDirectory() as tmp:
            repo = _copy_fixture_repo(Path(tmp))
            ci = repo / ".github/workflows/ci.yml"
            ci.write_text(
                re.sub(r"\n  quick-rust:.*", "\n  renamed-rust:", ci.read_text(encoding="utf-8")),
                encoding="utf-8",
            )
            report = DOC_FACTS.run_checks(repo)
            self.assertFalse(report["ok"])
            self.assertEqual(
                [d["category"] for d in report["diagnostics"]],
                ["workflow_structure_unrecognized"],
            )

    def test_quick_clippy_checks_cannot_be_disabled_or_redirected(self) -> None:
        commands = (
            "cargo clippy --locked --workspace --all-targets",
            (
                "cargo clippy --locked --all-targets -p agent-bridge-core -p agent-bridge-import"
                " -p agent-bridge-leases -p agent-bridge-web-launch -- -D warnings"
            ),
            "cargo clippy --locked --manifest-path app/src-tauri/Cargo.toml --all-targets",
        )
        for command in commands:
            line = f"        run: {command}\n"
            limit = " --cap-lints=allow" if " -- " in command else " -- --cap-lints=allow"
            for label, replacement in (
                ("deleted", ""),
                ("commented", f"        # run: {command}\n"),
                ("step-if", "        if: false\n" + line),
                ("spaced-step-if", "        if : false\n" + line),
                ("continue-on-error", "        continue-on-error: true\n" + line),
                ("spaced-continue-on-error", "        continue-on-error : true\n" + line),
                ("duplicate-continue", "        continue-on-error: true\n        continue-on-error: false\n" + line),
                ("working-directory", "        working-directory: rust/core\n" + line),
                ("spaced-working-directory", "        working-directory : rust/core\n" + line),
                ("wrong-shell", "        shell: pwsh\n" + line),
                ("step-environment", "        env:\n          RUSTFLAGS: -A warnings\n" + line),
                ("shell-assignment", f"        run: |\n          RUSTFLAGS='-A warnings'\n          {command}\n"),
                ("extra-command", f"        run: |\n          {command}\n          true\n"),
                ("masked-failure", line.rstrip() + " || true\n"),
                ("repeated-flag", line.replace("--locked", "--locked --locked")),
                ("cap-lints", line.rstrip() + limit + "\n"),
            ):
                with self.subTest(command=command, mutation=label), tempfile.TemporaryDirectory() as tmp:
                    repo = _copy_fixture_repo(Path(tmp))
                    ci = repo / ".github/workflows/ci.yml"
                    source = ci.read_text(encoding="utf-8")
                    self.assertEqual(source.count(line), 1)
                    ci.write_text(source.replace(line, replacement, 1), encoding="utf-8")
                    report = DOC_FACTS.run_checks(repo)
                    self.assertFalse(report["ok"])
                    self.assertEqual([d["category"] for d in report["diagnostics"]], ["ci_workflow_mismatch"])

    def test_quick_rust_job_cannot_bypass_required_checks(self) -> None:
        lane = "    if: needs.hygiene-and-source-archive.outputs.lane == 'quick'\n"
        runner = "    runs-on: ubuntu-latest\n"
        needs = "    needs: hygiene-and-source-archive\n"
        timeout = "    timeout-minutes: 15\n"
        for matched, replacement in (
            (lane, ""),
            (lane, "    if: false\n" + lane),
            (lane, lane + "    continue-on-error: true\n"),
            (lane, lane + "    continue-on-error : true\n"),
            (lane, lane + "    continue-on-error: true\n    continue-on-error: false\n"),
            (runner, "    runs-on: macos-latest\n"),
            (runner, runner + "    defaults:\n      run:\n        working-directory: rust/core\n"),
            (needs, ""),
            (needs, "    needs: unrelated-job\n"),
            (timeout, ""),
            (timeout, "    timeout-minutes: 150\n"),
        ):
            with self.subTest(replacement=replacement), tempfile.TemporaryDirectory() as tmp:
                repo = _copy_fixture_repo(Path(tmp))
                ci = repo / ".github/workflows/ci.yml"
                source = ci.read_text(encoding="utf-8")
                begin, rest = source.split("  quick-rust:\n", 1)
                quick, end = rest.split("  test-and-build:\n", 1)
                self.assertEqual(quick.count(matched), 1)
                ci.write_text(
                    begin + "  quick-rust:\n" + quick.replace(matched, replacement, 1) + "  test-and-build:\n" + end,
                    encoding="utf-8",
                )
                report = DOC_FACTS.run_checks(repo)
                self.assertFalse(report["ok"])
                self.assertEqual([d["category"] for d in report["diagnostics"]], ["ci_workflow_mismatch"])

    def test_quick_rust_prerequisites_are_active(self) -> None:
        for command in (
            "cargo test --no-run --locked --workspace",
            "cargo test --locked --workspace --exclude agent-bridge",
            "cargo build --locked -p agent-bridge --bin agent-bridge",
        ):
            with self.subTest(command=command), tempfile.TemporaryDirectory() as tmp:
                repo = _copy_fixture_repo(Path(tmp))
                ci = repo / ".github/workflows/ci.yml"
                text = ci.read_text(encoding="utf-8")
                line = f"        run: {command}\n"
                self.assertIn(line, text)
                ci.write_text(text.replace(line, f"        # run: {command}\n", 1), encoding="utf-8")
                report = DOC_FACTS.run_checks(repo)
                self.assertFalse(report["ok"])
                self.assertEqual([d["category"] for d in report["diagnostics"]], ["ci_workflow_mismatch"])

    def test_workflow_inherited_environment_cannot_change_check_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _copy_fixture_repo(Path(tmp))
            ci = repo / ".github/workflows/ci.yml"
            line = "  CARGO_TERM_COLOR: always\n"
            text = ci.read_text(encoding="utf-8")
            self.assertIn(line, text)
            ci.write_text(text.replace(line, line + "  RUSTFLAGS : --cap-lints=allow\n", 1), encoding="utf-8")
            report = DOC_FACTS.run_checks(repo)
            self.assertFalse(report["ok"])
            self.assertEqual([d["category"] for d in report["diagnostics"]], ["workflow_structure_unrecognized"])

    def test_contract_annotations_and_orphans_enforced_with_optional_tools_allowed(self) -> None:
        self.assertEqual(
            DOC_FACTS._validate_annotation_object("c.json", "t", {"readOnlyHint": True}), []
        )

        bad_cases: list[dict[str, Any]] = [
            {"readOnlyHint": True, "destructiveHint": True},
            {"readOnlyHint": "true"},
            {"readOnlyHint": 1},
            {"unknownHint": True},
        ]
        for ann in bad_cases:
            with self.subTest(ann=ann):
                diags = DOC_FACTS._validate_annotation_object("c.json", "t", ann)
                self.assertTrue(diags)
                self.assertTrue(all(d["category"] == "contract_metadata_error" for d in diags))

        with tempfile.TemporaryDirectory() as tmp:
            repo = _copy_fixture_repo(Path(tmp))
            ws_docs = repo / "contracts/workstation-tool-docs.json"
            data = json.loads(ws_docs.read_text(encoding="utf-8"))
            data["desktop_orphan_tool"] = {"annotations": {"readOnlyHint": True}}
            ws_docs.write_text(json.dumps(data), encoding="utf-8")
            report = DOC_FACTS.run_checks(repo)
            self.assertFalse(report["ok"])
            self.assertEqual(
                [d["category"] for d in report["diagnostics"]], ["contract_metadata_error"]
            )

        # Optional tool (agent_bridge_mission_handoff) present in mission-tools-v1.json passes cleanly.
        facts = DOC_FACTS._extract_rust_facts(REAL_REPO)
        mission_tools = json.loads((REAL_REPO / "contracts/mission-tools-v1.json").read_text(encoding="utf-8"))
        self.assertTrue(any(t["name"] == "agent_bridge_mission_handoff" for t in mission_tools))
        self.assertIn("agent_bridge_mission_handoff", facts["known_tools"])

        # Standalone JSON Schema contract (contracts/task-room-v1.json) rejects missing required prop.
        with tempfile.TemporaryDirectory() as tmp:
            repo = _copy_fixture_repo(Path(tmp))
            tr = repo / "contracts/task-room-v1.json"
            schema = json.loads(tr.read_text(encoding="utf-8"))
            schema["required"].append("missing_prop")
            tr.write_text(json.dumps(schema), encoding="utf-8")
            report = DOC_FACTS.run_checks(repo)
            self.assertFalse(report["ok"])
            self.assertEqual(
                [d["category"] for d in report["diagnostics"]], ["contract_metadata_error"]
            )

    def test_specialized_catalogue_counts_mismatch_fails(self) -> None:
        mutations = (
            ("core (19)", "core (18)"),
            ("automation (18)", "automation (999)"),
            ("desktop (10), automation (18) and extensions (6)", "desktop (6), automation (18) and extensions (10)"),
        )
        for old, new in mutations:
            with self.subTest(old=old, new=new), tempfile.TemporaryDirectory() as tmp:
                repo = _copy_fixture_repo(Path(tmp))
                tools_md = repo / "docs/TOOLS.md"
                text = tools_md.read_text(encoding="utf-8")
                self.assertIn(old, text)
                tools_md.write_text(text.replace(old, new, 1), encoding="utf-8")
                report = DOC_FACTS.run_checks(repo)
                self.assertFalse(report["ok"])
                self.assertEqual(
                    [d["category"] for d in report["diagnostics"]],
                    ["catalogue_count_mismatch"],
                )

    def test_unmanaged_edition_digest_outside_canonical_table_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _copy_fixture_repo(Path(tmp))
            wm = repo / "docs/WORKSTATION-MODES.md"
            text = wm.read_text(encoding="utf-8")
            wm.write_text(
                text.replace(
                    "for the 2.3.0+ documented 46-tool edition",
                    f"for the 2.3.0+ documented 46-tool edition (`{'0' * 64}`)",
                    1,
                ),
                encoding="utf-8",
            )
            report = DOC_FACTS.run_checks(repo)
            self.assertFalse(report["ok"])
            self.assertEqual(
                [d["category"] for d in report["diagnostics"]],
                ["edition_digest_mismatch"],
            )

        facts = DOC_FACTS._extract_rust_facts(REAL_REPO)
        orig = facts["editions"]["original"]
        with tempfile.TemporaryDirectory() as tmp:
            repo = _copy_fixture_repo(Path(tmp))
            tools_md = repo / "docs/TOOLS.md"
            tools_md.write_text(
                tools_md.read_text(encoding="utf-8").replace(
                    "Select the desired digest in the operator-owned manifest",
                    f"Select `{orig}` in the operator-owned manifest",
                    1,
                ),
                encoding="utf-8",
            )
            report = DOC_FACTS.run_checks(repo)
            self.assertFalse(report["ok"])
            self.assertEqual(
                [d["category"] for d in report["diagnostics"]],
                ["edition_digest_mismatch"],
            )

    def test_js_typecheck_ci_commands_enforced(self) -> None:
        for cmd in (
            "npm --prefix scripts/js ci",
            "npm --prefix scripts/js run typecheck",
        ):
            variants = (
                "run: echo skipped",
                f"run: |\n          # {cmd}\n          echo disabled",
                f"run: echo disabled # {cmd}",
                f"if: false\n        run: {cmd}",
            )
            for replacement in variants:
                with self.subTest(cmd=cmd, replacement=replacement), tempfile.TemporaryDirectory() as tmp:
                    repo = _copy_fixture_repo(Path(tmp))
                    ci = repo / ".github/workflows/ci.yml"
                    src = ci.read_text(encoding="utf-8")
                    self.assertIn(f"run: {cmd}", src)
                    ci.write_text(src.replace(f"run: {cmd}", replacement, 1), encoding="utf-8")
                    report = DOC_FACTS.run_checks(repo)
                    self.assertFalse(report["ok"])
                    self.assertEqual(
                        [d["category"] for d in report["diagnostics"]],
                        ["ci_workflow_mismatch"],
                    )


if __name__ == "__main__":
    unittest.main()
