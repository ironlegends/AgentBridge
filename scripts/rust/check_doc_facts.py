#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic verifier linking active documentation, CI lanes, and contracts to code."""
from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

DOC_OVERLAY_CONTRACTS: tuple[str, ...] = (
    "contracts/stdio-workspace-tool-docs.json",
    "contracts/workstation-tool-docs.json",
)
TOOL_LIST_CONTRACTS: tuple[str, ...] = (
    "contracts/mission-tools-v1.json",
    "contracts/browser-tools-v1.json",
    "contracts/windows-tools-v1.json",
)
JSON_SCHEMA_CONTRACTS: tuple[str, ...] = (
    "contracts/task-room-v1.json",
)

ANNOTATION_BOOL_KEYS: frozenset[str] = frozenset(
    {"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}
)
ANNOTATION_KEYS: frozenset[str] = ANNOTATION_BOOL_KEYS | {"title"}

EDITION_CONSTANTS: tuple[tuple[str, str], ...] = (
    ("original", "ORIGINAL_CATALOGUE_SHA256"),
    ("documented", "DOCUMENTED_CATALOGUE_SHA256"),
    ("invitations", "INVITATIONS_CATALOGUE_SHA256"),
)

OPTIONAL_KNOWN_TOOLS: tuple[str, ...] = (
    "agent_bridge_mission_attempt",
    "desktop_read_batch",
    "agent_bridge_mission_tool_search",
    "agent_bridge_mission_tool_call",
)


def _diag(category: str, detail: str, *, path: str | None = None) -> dict[str, Any]:
    entry: dict[str, Any] = {"category": category, "detail": detail}
    if path is not None:
        entry["path"] = path
    return entry


def _read_text(repo: Path, rel: str) -> str:
    return (repo / rel).read_text(encoding="utf-8")


def _extract_string_slice(rust_src: str, const_name: str) -> list[str]:
    pattern = rf"pub\(crate\)\s+const\s+{re.escape(const_name)}\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\];"
    match = re.search(pattern, rust_src, re.DOTALL)
    if match is None:
        raise ValueError(f"cannot locate slice constant {const_name}")
    items = re.findall(r'"([a-z0-9_]+)"', match.group(1))
    if not items:
        raise ValueError(f"empty slice constant {const_name}")
    return items


def _extract_slice_with_consts(rust_src: str, const_name: str) -> list[str]:
    str_consts = dict(
        re.findall(
            r'(?:pub(?:\([^)]*\))?\s+)?const\s+([A-Z0-9_]+)\s*:\s*&str\s*=\s*"([^"]+)";',
            rust_src,
        )
    )
    pattern = rf"pub\(crate\)\s+const\s+{re.escape(const_name)}\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\];"
    match = re.search(pattern, rust_src, re.DOTALL)
    if match is None:
        raise ValueError(f"cannot locate slice constant {const_name}")
    items: list[str] = []
    for raw_token in match.group(1).split(","):
        token = raw_token.strip()
        if not token:
            continue
        if len(token) >= 2 and token.startswith('"') and token.endswith('"'):
            items.append(token[1:-1])
        elif token in str_consts:
            items.append(str_consts[token])
        else:
            raise ValueError(f"unresolved token {token!r} in slice constant {const_name}")
    if not items:
        raise ValueError(f"empty slice constant {const_name}")
    return items


def _extract_rust_facts(repo: Path) -> dict[str, Any]:
    manifest_rs = _read_text(repo, "rust/cli/src/capability_manifest.rs")
    manifest_cli_rs = _read_text(repo, "rust/cli/src/manifest_cli.rs")
    core_lib_rs = _read_text(repo, "rust/core/src/lib.rs")
    mission_focus_rs = _read_text(repo, "rust/cli/src/mission_focus.rs")
    catalogue_sel_rs = _read_text(repo, "rust/cli/src/catalogue_selection.rs")

    editions: dict[str, str] = {}
    for edition, const_name in EDITION_CONSTANTS:
        m = re.search(
            rf'pub\(crate\)\s+const\s+{const_name}\s*:\s*&str\s*=\s*"([0-9a-f]{{64}})";',
            manifest_rs,
        )
        if m is None:
            raise ValueError(f"missing {const_name} in capability_manifest.rs")
        editions[edition] = m.group(1)

    cli_match = re.search(r'((?:"[a-z]+"(?:\s*\|\s*)?)+)\s*=>\s*edition\s*=', manifest_cli_rs)
    if cli_match is None:
        raise ValueError("cannot locate --edition arms in manifest_cli.rs")
    cli_editions = set(re.findall(r'"([a-z]+)"', cli_match.group(1)))
    if cli_editions != set(editions):
        raise ValueError(
            f"manifest_cli --edition arms {sorted(cli_editions)} differ from editions {sorted(editions)}"
        )

    schema_match = re.search(r"pub\s+const\s+CURRENT_SCHEMA_VERSION:\s*u32\s*=\s*(\d+);", core_lib_rs)
    if schema_match is None:
        raise ValueError("missing CURRENT_SCHEMA_VERSION in rust/core/src/lib.rs")
    schema_version = int(schema_match.group(1))

    migration_nums = [
        int(m.group(1))
        for path in (repo / "contracts/sqlite").iterdir()
        if path.is_file() and (m := re.fullmatch(r"(\d{3})_[A-Za-z0-9_]+\.sql", path.name))
    ]
    if not migration_nums or max(migration_nums) != schema_version:
        raise ValueError(
            f"latest SQLite migration {max(migration_nums) if migration_nums else None} "
            f"!= CURRENT_SCHEMA_VERSION {schema_version}"
        )

    cargo_data = tomllib.loads(_read_text(repo, "Cargo.toml"))
    members = cargo_data.get("workspace", {}).get("members")
    if not isinstance(members, list) or not members:
        raise ValueError("Cargo.toml missing [workspace].members")
    crate_count = len(members)

    complete_names = _extract_string_slice(manifest_rs, "COMPLETE_TOOL_NAMES")
    default_unified_count = sum(1 for n in complete_names if n != "agent_bridge_mission_handoff")

    stdio_overlay = json.loads(_read_text(repo, "contracts/stdio-workspace-tool-docs.json"))
    if not isinstance(stdio_overlay, dict):
        raise ValueError("contracts/stdio-workspace-tool-docs.json must be a JSON object")
    stdio_readonly_count = len(stdio_overlay)

    focus_bootstrap = _extract_slice_with_consts(mission_focus_rs, "BOOTSTRAP")
    common_match = re.search(r"const\s+COMMON:\s*&\[&str\]\s*=\s*&\[(.*?)\];", catalogue_sel_rs, re.DOTALL)
    if common_match is None:
        raise ValueError("missing COMMON slice in catalogue_selection.rs")
    common_tools = re.findall(r'"([a-z0-9_]+)"', common_match.group(1))
    mission_focus_count = len(set(focus_bootstrap) | set(common_tools))

    known_tools = set(complete_names) | set(focus_bootstrap) | set(OPTIONAL_KNOWN_TOOLS)

    return {
        "editions": editions,
        "schema_version": schema_version,
        "crate_count": crate_count,
        "unified_count": default_unified_count,
        "stdio_count": stdio_readonly_count,
        "mission_focus_count": mission_focus_count,
        "known_tools": known_tools,
    }


def _parse_edition_table(markdown: str, doc_rel: str) -> dict[str, str]:
    lines = markdown.splitlines()
    for idx, line in enumerate(lines):
        cells = [c.strip().strip("`") for c in line.strip().strip("|").split("|")]
        if len(cells) >= 2 and cells[0] == "Edition" and cells[1] == "Catalogue SHA-256":
            if idx + 1 >= len(lines) or "---" not in lines[idx + 1]:
                raise ValueError(f"{doc_rel}: edition table missing header separator")
            parsed: dict[str, str] = {}
            for row_idx in range(idx + 2, len(lines)):
                row = lines[row_idx].strip()
                if not row.startswith("|"):
                    break
                row_cells = [c.strip().strip("`") for c in row.strip("|").split("|")]
                if len(row_cells) < 2:
                    raise ValueError(f"{doc_rel}: malformed edition table row: {row}")
                edition, digest = row_cells[0], row_cells[1]
                if edition in parsed:
                    raise ValueError(f"{doc_rel}: duplicate edition '{edition}' in table")
                parsed[edition] = digest
            return parsed
    raise ValueError(f"{doc_rel}: missing canonical '| Edition | Catalogue SHA-256 |' table")


def _section(markdown: str, heading_prefix: str) -> str | None:
    lines = markdown.splitlines()
    start: int | None = None
    level = heading_prefix.count("#")
    for idx, line in enumerate(lines):
        stripped = line.lstrip()
        if start is None:
            if stripped.startswith(heading_prefix):
                start = idx
        else:
            if stripped.startswith("#"):
                hashes = len(stripped) - len(stripped.lstrip("#"))
                if hashes <= level and stripped[hashes : hashes + 1] == " ":
                    return "\n".join(lines[start:idx])
    return "\n".join(lines[start:]) if start is not None else None


def _before_heading(markdown: str, heading_exact: str) -> str:
    lines = markdown.splitlines()
    for idx, line in enumerate(lines):
        if line.strip() == heading_exact:
            return "\n".join(lines[:idx])
    return markdown


def _extract_manifest_check_paragraph(workstation_md: str) -> str:
    marker = "agent-bridge manifest check"
    pos = workstation_md.find(marker)
    if pos < 0:
        raise ValueError("docs/WORKSTATION-MODES.md missing 'agent-bridge manifest check' command block")
    fence_end = workstation_md.find("```", pos)
    if fence_end < 0:
        raise ValueError("docs/WORKSTATION-MODES.md missing closing code fence after manifest check")
    tail = workstation_md[fence_end + 3 :].lstrip("\r\n")
    paragraphs = re.split(r"\r?\n\s*\r?\n", tail, maxsplit=1)
    if not paragraphs or not paragraphs[0].strip():
        raise ValueError("docs/WORKSTATION-MODES.md missing explanatory paragraph after manifest check")
    return paragraphs[0]


def _check_editions(repo: Path, expected: dict[str, str]) -> list[dict[str, Any]]:
    diagnostics: list[dict[str, Any]] = []
    for doc_rel in ("docs/TOOLS.md", "docs/WORKSTATION-MODES.md"):
        try:
            md = _read_text(repo, doc_rel)
        except OSError as exc:
            diagnostics.append(_diag("edition_table_missing", str(exc), path=doc_rel))
            continue
        try:
            table = _parse_edition_table(md, doc_rel)
        except ValueError as exc:
            diagnostics.append(_diag("edition_table_missing", str(exc), path=doc_rel))
            continue
        if table != expected:
            diagnostics.append(
                _diag(
                    "edition_digest_mismatch",
                    f"{doc_rel}: edition table {table} != expected {expected}",
                    path=doc_rel,
                )
            )

        if doc_rel == "docs/WORKSTATION-MODES.md":
            try:
                paragraph = _extract_manifest_check_paragraph(md)
            except ValueError as exc:
                diagnostics.append(_diag("edition_digest_mismatch", str(exc), path=doc_rel))
            else:
                missing_names = [
                    name
                    for name in sorted(expected)
                    if not re.search(rf"\b{re.escape(name)}\b", paragraph)
                ]
                if missing_names:
                    diagnostics.append(
                        _diag(
                            "edition_digest_mismatch",
                            f"{doc_rel}: manifest check paragraph omits edition(s) {missing_names}",
                            path=doc_rel,
                        )
                    )
    return diagnostics


def _check_schema_version(repo: Path, expected_version: int) -> list[dict[str, Any]]:
    diagnostics: list[dict[str, Any]] = []
    tools_md = _read_text(repo, "docs/TOOLS.md")
    missions_sec = _section(tools_md, "## 1. Missions")
    if missions_sec is None:
        diagnostics.append(
            _diag("schema_version_mismatch", "docs/TOOLS.md missing '## 1. Missions' section", path="docs/TOOLS.md")
        )
    else:
        m = re.search(r"Backed by SQLite schema v(\d+)", missions_sec)
        if m is None or int(m.group(1)) != expected_version:
            found = m.group(1) if m else "missing"
            diagnostics.append(
                _diag(
                    "schema_version_mismatch",
                    f"docs/TOOLS.md declares active SQLite schema v{found}, expected v{expected_version}",
                    path="docs/TOOLS.md",
                )
            )

    # Check README.md strictly outside historical Releases section if an active SQLite schema exists there.
    readme_active = _before_heading(_read_text(repo, "README.md"), "### Releases")
    for m in re.finditer(r"SQLite schema\s+v?(\d+)", readme_active):
        if int(m.group(1)) != expected_version:
            diagnostics.append(
                _diag(
                    "schema_version_mismatch",
                    f"README.md active text declares SQLite schema {m.group(1)}, expected {expected_version}",
                    path="README.md",
                )
            )
    return diagnostics


def _check_crate_and_catalogue_counts(repo: Path, facts: dict[str, Any]) -> list[dict[str, Any]]:
    diagnostics: list[dict[str, Any]] = []
    contributing = _read_text(repo, "CONTRIBUTING.md")
    build_sec = _section(contributing, "### Build & Test")
    if build_sec is None:
        diagnostics.append(
            _diag("workspace_crate_count_mismatch", "CONTRIBUTING.md missing '### Build & Test'", path="CONTRIBUTING.md")
        )
    else:
        m = re.search(r"across all (\d+) crates", build_sec)
        if m is None or int(m.group(1)) != facts["crate_count"]:
            found = m.group(1) if m else "missing"
            diagnostics.append(
                _diag(
                    "workspace_crate_count_mismatch",
                    f"CONTRIBUTING.md mentions '{found} crates', Cargo.toml has {facts['crate_count']} workspace members",
                    path="CONTRIBUTING.md",
                )
            )

    tools_md = _read_text(repo, "docs/TOOLS.md")
    checks_tools = (
        (r"^# MCP Tool Reference \((\d+) Tools\)", facts["unified_count"], "MCP Tool Reference heading", re.MULTILINE),
        (r"foreground workspace `stdio` catalogue declares object output schemas for all (\d+) tools", facts["stdio_count"], "stdio tool count", 0),
        (r"The unified catalogue contains (\d+) tools with the default options", facts["unified_count"], "unified catalogue default count", 0),
    )
    for pattern, expected_val, label, flags in checks_tools:
        m = re.search(pattern, tools_md, flags)
        if m is None or int(m.group(1)) != expected_val:
            found = m.group(1) if m else "missing"
            diagnostics.append(
                _diag(
                    "catalogue_count_mismatch",
                    f"docs/TOOLS.md {label} is {found}, expected {expected_val}",
                    path="docs/TOOLS.md",
                )
            )

    readme_active = _before_heading(_read_text(repo, "README.md"), "### Releases")
    checks_readme = (
        (r"default Windows unified catalogue exposes (\d+) MCP tools", facts["unified_count"], "active unified count"),
        (r"the (\d+)-tool foreground `stdio` catalogue", facts["stdio_count"], "active stdio count"),
        (r"the (\d+)-tool Mission Focus catalogue", facts["mission_focus_count"], "active Mission Focus count"),
    )
    for pattern, expected_val, label in checks_readme:
        m = re.search(pattern, readme_active)
        if m is None or int(m.group(1)) != expected_val:
            found = m.group(1) if m else "missing"
            diagnostics.append(
                _diag(
                    "catalogue_count_mismatch",
                    f"README.md {label} is {found}, expected {expected_val}",
                    path="README.md",
                )
            )
    return diagnostics


def _extract_job_run_commands(workflow_text: str) -> dict[str, list[str]]:
    """Parse top-level GitHub Actions `jobs.<name>.steps[].run` commands (active lines only)."""
    lines = workflow_text.splitlines()
    jobs_start: int | None = None
    for idx, line in enumerate(lines):
        if line.rstrip() == "jobs:":
            jobs_start = idx + 1
            break
    if jobs_start is None:
        raise ValueError("missing top-level 'jobs:' section in .github/workflows/ci.yml")

    job_blocks: dict[str, list[str]] = {}
    current_job: str | None = None
    for line in lines[jobs_start:]:
        if line and not line[0].isspace():
            if line.lstrip().startswith("#"):
                continue
            break
        m_job = re.match(r"^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$", line)
        if m_job:
            current_job = m_job.group(1)
            job_blocks[current_job] = []
            continue
        if current_job is not None:
            job_blocks[current_job].append(line)

    result: dict[str, list[str]] = {}
    for job_name, jlines in job_blocks.items():
        steps_idx: int | None = None
        for idx, line in enumerate(jlines):
            if re.match(r"^    steps:\s*(?:#.*)?$", line):
                steps_idx = idx + 1
                break
        if steps_idx is None:
            continue
        runs: list[str] = []
        i = steps_idx
        while i < len(jlines):
            line = jlines[i]
            if re.match(r"^    [A-Za-z0-9_-]+:", line):
                break
            m_run = re.match(r"^(\s*)(?:-\s+)?run:\s*(.*)$", line)
            if m_run and not line.lstrip().startswith("#"):
                run_indent = len(m_run.group(1))
                rhs = m_run.group(2).strip()
                if rhs in {"|", "|-", ">", ">-"}:
                    i += 1
                    block: list[str] = []
                    while i < len(jlines):
                        sub = jlines[i]
                        if not sub.strip():
                            i += 1
                            continue
                        sub_indent = len(sub) - len(sub.lstrip(" "))
                        if sub_indent <= run_indent:
                            break
                        stripped = sub.strip()
                        if not stripped.startswith("#"):
                            block.append(stripped)
                        i += 1
                    if block:
                        runs.append("\n".join(block))
                    continue
                if rhs and not rhs.startswith("#"):
                    runs.append(rhs)
            i += 1
        result[job_name] = runs
    return result


def _check_ci_and_docs(repo: Path) -> list[dict[str, Any]]:
    diagnostics: list[dict[str, Any]] = []
    ci_path = ".github/workflows/ci.yml"
    try:
        jobs = _extract_job_run_commands(_read_text(repo, ci_path))
    except ValueError as exc:
        return [_diag("workflow_structure_unrecognized", str(exc), path=ci_path)]

    required_in_job: dict[str, tuple[tuple[str, ...], ...]] = {
        "hygiene-and-source-archive": (
            ("ruff check",),
            ("ty check",),
            ("app/tests/live-profile.test.cjs",),
            ("skills/agent-bridge-web-dispatch/web-dispatch.test.mjs",),
            ("workers/browser-playwright", "test:unit"),
            ("scripts/rust/comment_ratchet.py",),
            ("scripts/rust/repository_hygiene.py",),
            ("scripts/rust/check_doc_facts.py",),
            ("scripts/rust/source-release.py",),
        ),
        "quick-rust": (
            ("scripts/rust/check_dependency_sync.py",),
            ("catalogue_metadata_tests",),
            ("catalogue_selection::tests",),
            ("skills/agent-bridge-web-dispatch/portable-contract.test.mjs",),
        ),
    }

    for job_name, requirements in required_in_job.items():
        if job_name not in jobs or not jobs[job_name]:
            diagnostics.append(
                _diag(
                    "workflow_structure_unrecognized",
                    f"{ci_path}: job '{job_name}' missing or has no parsed run steps",
                    path=ci_path,
                )
            )
            continue
        run_commands = jobs[job_name]
        for tokens in requirements:
            if not any(all(tok in cmd for tok in tokens) for cmd in run_commands):
                diagnostics.append(
                    _diag(
                        "ci_workflow_mismatch",
                        f"{ci_path}: job '{job_name}' lacks active run step matching {list(tokens)}",
                        path=ci_path,
                    )
                )

    contributing = _read_text(repo, "CONTRIBUTING.md")
    build_sec = _section(contributing, "### Build & Test") or ""
    comment_policy_sec = _section(contributing, "## Comment policy") or ""
    ci_budget = _read_text(repo, "docs/CI-BUDGET.md")
    ci_budget_active = _before_heading(ci_budget, "## Full native qualification")

    doc_requirements: tuple[tuple[str, str, tuple[str, ...]], ...] = (
        (
            "CONTRIBUTING.md",
            build_sec,
            (
                "app/tests/live-profile.test.cjs",
                "skills/agent-bridge-web-dispatch/web-dispatch.test.mjs",
                "workers/browser-playwright",
                "test:unit",
                "cargo build --locked -p agent-bridge --bin agent-bridge",
                "skills/agent-bridge-web-dispatch/portable-contract.test.mjs",
                "catalogue_metadata_tests",
                "catalogue_selection::tests",
                "scripts/rust/check_dependency_sync.py",
                "scripts/rust/check_doc_facts.py",
                "scripts/rust/repository_hygiene.py",
                "ruff check",
                "ty check",
            ),
        ),
        (
            "CONTRIBUTING.md",
            comment_policy_sec,
            ("scripts/rust/comment_ratchet.py",),
        ),
        (
            "docs/CI-BUDGET.md",
            ci_budget_active,
            (
                "live-profile.test.cjs",
                "web-dispatch.test.mjs",
                "workers/browser-playwright",
                "check_doc_facts.py",
                "check_dependency_sync.py",
                "catalogue_metadata_tests",
                "catalogue_selection::tests",
                "portable-contract.test.mjs",
            ),
        ),
    )
    for doc_rel, text, tokens in doc_requirements:
        for tok in tokens:
            if tok not in text:
                diagnostics.append(
                    _diag(
                        "ci_workflow_mismatch",
                        f"{doc_rel}: active fast-lane documentation missing '{tok}'",
                        path=doc_rel,
                    )
                )
    return diagnostics


def _validate_annotation_object(
    contract_rel: str, tool_name: str, annotations: Any
) -> list[dict[str, Any]]:
    diagnostics: list[dict[str, Any]] = []
    if not isinstance(annotations, dict):
        return [
            _diag(
                "contract_metadata_error",
                f"{contract_rel}: {tool_name}.annotations must be a JSON object",
                path=contract_rel,
            )
        ]
    unknown = sorted(set(annotations) - ANNOTATION_KEYS)
    if unknown:
        diagnostics.append(
            _diag(
                "contract_metadata_error",
                f"{contract_rel}: {tool_name} has unknown annotation key(s) {unknown}",
                path=contract_rel,
            )
        )
    if "title" in annotations and not isinstance(annotations["title"], str):
        diagnostics.append(
            _diag(
                "contract_metadata_error",
                f"{contract_rel}: {tool_name}.annotations.title must be a string",
                path=contract_rel,
            )
        )
    for key in ANNOTATION_BOOL_KEYS:
        if key in annotations and type(annotations[key]) is not bool:
            diagnostics.append(
                _diag(
                    "contract_metadata_error",
                    f"{contract_rel}: {tool_name}.annotations.{key} must be a boolean",
                    path=contract_rel,
                )
            )
    if (
        annotations.get("readOnlyHint") is True
        and annotations.get("destructiveHint") is True
    ):
        diagnostics.append(
            _diag(
                "contract_metadata_error",
                f"{contract_rel}: {tool_name} declares readOnlyHint=true with destructiveHint=true",
                path=contract_rel,
            )
        )
    return diagnostics


def _check_closed_contracts(repo: Path, known_tools: set[str]) -> list[dict[str, Any]]:
    diagnostics: list[dict[str, Any]] = []
    for rel in DOC_OVERLAY_CONTRACTS:
        try:
            payload = json.loads(_read_text(repo, rel))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            diagnostics.append(_diag("contract_metadata_error", f"{rel}: {exc}", path=rel))
            continue
        if not isinstance(payload, dict) or not payload:
            diagnostics.append(
                _diag("contract_metadata_error", f"{rel}: expected non-empty JSON object", path=rel)
            )
            continue
        for tool_name, entry in payload.items():
            if tool_name not in known_tools:
                diagnostics.append(
                    _diag(
                        "contract_metadata_error",
                        f"{rel}: orphan tool '{tool_name}' absent from known tools",
                        path=rel,
                    )
                )
            if not isinstance(entry, dict) or "annotations" not in entry:
                diagnostics.append(
                    _diag(
                        "contract_metadata_error",
                        f"{rel}: {tool_name} missing annotations object",
                        path=rel,
                    )
                )
                continue
            diagnostics.extend(
                _validate_annotation_object(rel, tool_name, entry["annotations"])
            )

    for rel in TOOL_LIST_CONTRACTS:
        try:
            items = json.loads(_read_text(repo, rel))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            diagnostics.append(_diag("contract_metadata_error", f"{rel}: {exc}", path=rel))
            continue
        if not isinstance(items, list) or not items:
            diagnostics.append(
                _diag("contract_metadata_error", f"{rel}: expected non-empty JSON list", path=rel)
            )
            continue
        seen_names: set[str] = set()
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
                diagnostics.append(
                    _diag("contract_metadata_error", f"{rel}: tool entry missing non-empty name", path=rel)
                )
                continue
            name = item["name"]
            if name in seen_names:
                diagnostics.append(
                    _diag("contract_metadata_error", f"{rel}: duplicate tool '{name}'", path=rel)
                )
            seen_names.add(name)
            if name not in known_tools:
                diagnostics.append(
                    _diag("contract_metadata_error", f"{rel}: unknown tool '{name}'", path=rel)
                )
            if not isinstance(item.get("inputSchema"), dict):
                diagnostics.append(
                    _diag("contract_metadata_error", f"{rel}: {name} missing inputSchema object", path=rel)
                )

    for rel in JSON_SCHEMA_CONTRACTS:
        try:
            schema = json.loads(_read_text(repo, rel))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            diagnostics.append(_diag("contract_metadata_error", f"{rel}: {exc}", path=rel))
            continue
        if not isinstance(schema, dict) or schema.get("type") != "object":
            diagnostics.append(
                _diag("contract_metadata_error", f"{rel}: expected top-level JSON Schema object", path=rel)
            )
            continue
        props = schema.get("properties")
        if not isinstance(props, dict) or not props:
            diagnostics.append(
                _diag("contract_metadata_error", f"{rel}: missing non-empty properties object", path=rel)
            )
            continue
        required = schema.get("required")
        if not isinstance(required, list) or not all(
            isinstance(field, str) and field in props for field in required
        ):
            diagnostics.append(
                _diag(
                    "contract_metadata_error",
                    f"{rel}: required entries must be strings present in properties",
                    path=rel,
                )
            )
    return diagnostics


def run_checks(repo: Path) -> dict[str, Any]:
    """Run all deterministic documentary, CI-lane, and contract metadata checks."""
    resolved = repo.resolve()
    try:
        facts = _extract_rust_facts(resolved)
    except (OSError, ValueError, KeyError, json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
        return {
            "ok": False,
            "diagnostics": [_diag("source_extraction_error", str(exc))],
        }

    diagnostics: list[dict[str, Any]] = []
    diagnostics.extend(_check_editions(resolved, facts["editions"]))
    diagnostics.extend(_check_schema_version(resolved, facts["schema_version"]))
    diagnostics.extend(_check_crate_and_catalogue_counts(resolved, facts))
    diagnostics.extend(_check_ci_and_docs(resolved))
    diagnostics.extend(_check_closed_contracts(resolved, facts["known_tools"]))

    return {
        "ok": not diagnostics,
        "facts": {
            "editions": sorted(facts["editions"]),
            "schema_version": facts["schema_version"],
            "crate_count": facts["crate_count"],
            "unified_count": facts["unified_count"],
            "stdio_count": facts["stdio_count"],
            "mission_focus_count": facts["mission_focus_count"],
        },
        "diagnostics": diagnostics,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Git checkout root path.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON report to stdout.",
    )
    args = parser.parse_args(argv)
    report = run_checks(args.repo)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif report["ok"]:
        facts = report["facts"]
        print(
            "Doc facts OK: "
            f"editions={len(facts['editions'])}, schema=v{facts['schema_version']}, "
            f"crates={facts['crate_count']}, unified={facts['unified_count']}, "
            f"stdio={facts['stdio_count']}, focus={facts['mission_focus_count']}"
        )
    else:
        print(
            f"Doc facts FAILED ({len(report['diagnostics'])} diagnostic(s)):",
            file=sys.stderr,
        )
        for item in report["diagnostics"]:
            loc = f" ({item['path']})" if item.get("path") else ""
            print(f"- [{item['category']}]{loc}: {item['detail']}", file=sys.stderr)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
