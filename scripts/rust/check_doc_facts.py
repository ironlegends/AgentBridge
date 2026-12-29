#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic verifier linking active documentation, CI lanes, and contracts to code."""
from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
import tomllib
from collections.abc import Callable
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
    ("restricted-original", "RESTRICTED_ORIGINAL_CATALOGUE_SHA256"),
    ("restricted-documented", "RESTRICTED_DOCUMENTED_CATALOGUE_SHA256"),
    ("restricted-invitations", "RESTRICTED_INVITATIONS_CATALOGUE_SHA256"),
    ("web-code", "WEB_CODE_CATALOGUE_SHA256"),
    ("code-mode", "CODE_MODE_CATALOGUE_SHA256"),
    ("restricted-code-mode", "RESTRICTED_CODE_MODE_CATALOGUE_SHA256"),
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

    table = manifest_cli_rs.partition("const EDITIONS:")[2].partition("];")[0]
    entries = re.findall(r'\("([a-z-]+)",\s*([A-Z_]+_SHA256)\)', table)
    usage = re.search(r"--edition <([a-z|-]+)>", manifest_cli_rs)
    if sorted(entries) != sorted(EDITION_CONSTANTS) or not usage or sorted(usage[1].split("|")) != sorted(editions):
        raise ValueError("manifest_cli --edition names or digest bindings differ from supported editions")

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
    base_unified_count = sum(1 for n in complete_names if n != "agent_bridge_mission_handoff")

    code_tools = re.search(r"const\s+TOOLS:\s*\[&str;\s*(\d+)\]", _read_text(repo, "rust/cli/src/code_mode.rs"))
    if code_tools is None:
        raise ValueError("missing TOOLS array in code_mode.rs")
    # Both unified Code Mode editions add desktop_read_batch and the Code Mode tools.
    generated_unified_count = base_unified_count + 1 + int(code_tools[1])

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

    spec_variants_match = re.search(
        r"const\s+SPECIALIZED\s*:\s*\[CatalogueSelection;\s*\d+\]\s*=\s*\[(.*?)\];",
        catalogue_sel_rs,
        re.DOTALL,
    )
    if spec_variants_match is None:
        raise ValueError("missing SPECIALIZED array in catalogue_selection.rs")
    spec_names = [
        name.lower()
        for name in re.findall(r"CatalogueSelection::([A-Za-z]+)", spec_variants_match.group(1))
    ]
    spec_counts_match = re.search(
        r"let\s+expected\s*=\s*\[([0-9,\s]+)\];",
        catalogue_sel_rs,
    )
    if spec_counts_match is None:
        raise ValueError("missing expected specialized counts array in catalogue_selection.rs")
    spec_counts = [int(n.strip()) for n in spec_counts_match.group(1).split(",") if n.strip()]
    if not spec_names or len(spec_names) != len(spec_counts):
        raise ValueError(
            f"SPECIALIZED {spec_names} length differs from expected counts {spec_counts}"
        )
    specialized_counts = dict(zip(spec_names, spec_counts, strict=True))

    known_tools = set(complete_names) | set(focus_bootstrap) | set(OPTIONAL_KNOWN_TOOLS)

    return {
        "editions": editions,
        "schema_version": schema_version,
        "crate_count": crate_count,
        "unified_count": base_unified_count,
        "generated_unified_count": generated_unified_count,
        "stdio_count": stdio_readonly_count,
        "mission_focus_count": mission_focus_count,
        "specialized_counts": specialized_counts,
        "known_tools": known_tools,
    }


def _parse_edition_table_with_span(markdown: str, doc_rel: str) -> tuple[dict[str, str], int, int]:
    lines = markdown.splitlines()
    for idx, line in enumerate(lines):
        cells = [c.strip().strip("`") for c in line.strip().strip("|").split("|")]
        if len(cells) >= 2 and cells[0] == "Edition" and cells[1] == "Catalogue SHA-256":
            if idx + 1 >= len(lines) or "---" not in lines[idx + 1]:
                raise ValueError(f"{doc_rel}: edition table missing header separator")
            parsed: dict[str, str] = {}
            end_idx = idx + 2
            for row_idx in range(idx + 2, len(lines)):
                row = lines[row_idx].strip()
                if not row.startswith("|"):
                    break
                end_idx = row_idx + 1
                row_cells = [c.strip().strip("`") for c in row.strip("|").split("|")]
                if len(row_cells) < 2:
                    raise ValueError(f"{doc_rel}: malformed edition table row: {row}")
                edition, digest = row_cells[0], row_cells[1]
                if edition in parsed:
                    raise ValueError(f"{doc_rel}: duplicate edition '{edition}' in table")
                parsed[edition] = digest
            return parsed, idx, end_idx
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
            table, span_start, span_end = _parse_edition_table_with_span(md, doc_rel)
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
        for line_idx, line_text in enumerate(md.splitlines()):
            if span_start <= line_idx < span_end:
                continue
            if re.search(r"\b[0-9a-f]{64}\b", line_text):
                diagnostics.append(
                    _diag(
                        "edition_digest_mismatch",
                        f"{doc_rel}: unmanaged 64-hex digest outside canonical edition table on line {line_idx + 1}",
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
                    if not re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", paragraph)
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
        (r"three (\d+)-tool editions", facts["unified_count"], "base unified count", 0),
        (r"foreground workspace `stdio` catalogue declares object output schemas for all (\d+) tools", facts["stdio_count"], "stdio tool count", 0),
        (r"one (\d+)-tool Code Mode edition", facts["generated_unified_count"], "Code Mode count", 0),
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

    spec_clause = re.search(r"The five smaller catalogues overlap:\s*([^\n.]+)\.", tools_md)
    if spec_clause is None:
        diagnostics.append(
            _diag(
                "catalogue_count_mismatch",
                "docs/TOOLS.md missing specialized catalogue count breakdown",
                path="docs/TOOLS.md",
            )
        )
    else:
        pairs = re.findall(r"\b([a-z]+)\s*\((\d+)\)", spec_clause.group(1))
        doc_specialized: dict[str, int] = {}
        duplicate_spec: list[str] = []
        for cat_name, count_text in pairs:
            if cat_name in doc_specialized:
                duplicate_spec.append(cat_name)
            doc_specialized[cat_name] = int(count_text)
        expected_spec: dict[str, int] = facts["specialized_counts"]
        if duplicate_spec or doc_specialized != expected_spec:
            diagnostics.append(
                _diag(
                    "catalogue_count_mismatch",
                    f"docs/TOOLS.md specialized counts {doc_specialized} != expected {expected_spec}"
                    + (f" (duplicates: {duplicate_spec})" if duplicate_spec else ""),
                    path="docs/TOOLS.md",
                )
            )

    readme_active = _before_heading(_read_text(repo, "README.md"), "### Releases")
    checks_readme = (
        (r"defaults to `restricted-code-mode` \((\d+) tools\)", facts["generated_unified_count"], "generated unified count"),
        (r"previous (\d+)-tool default with `--edition original`", facts["unified_count"], "original unified count"),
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


SHELL_CONTROL_TOKENS: frozenset[str] = frozenset(
    {"&&", "||", ";", "|", "&", "(", ")", "<", ">", ">>", "<<"}
)
DISALLOWED_SHELL_LEADERS: frozenset[str] = frozenset(
    {
        "if",
        "then",
        "elif",
        "else",
        "fi",
        "for",
        "while",
        "until",
        "do",
        "done",
        "case",
        "esac",
        "function",
        "select",
        "exit",
        "return",
        "exec",
        "eval",
        "trap",
        "set",
        "break",
        "continue",
        "{",
        "}",
    }
)


def _strip_yaml_comment(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1].strip()
    out: list[str] = []
    quote: str | None = None
    for idx, ch in enumerate(value):
        if quote is not None:
            if ch == quote:
                quote = None
            out.append(ch)
        elif ch in {"'", '"'}:
            quote = ch
            out.append(ch)
        elif ch == "#" and (idx == 0 or value[idx - 1].isspace()):
            break
        else:
            out.append(ch)
    cleaned = "".join(out).strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in {"'", '"'}:
        return cleaned[1:-1].strip()
    return cleaned


def _tokenize_unconditional_shell_block(
    script_lines: list[str], *, allow_setup: bool = True
) -> list[list[str]]:
    logical_lines: list[str] = []
    pending = ""
    for raw in script_lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            if pending:
                return []
            continue
        if stripped.endswith("\\"):
            part = stripped[:-1].rstrip()
            pending = f"{pending} {part}".strip() if pending else part
            continue
        combined = f"{pending} {stripped}".strip() if pending else stripped
        pending = ""
        logical_lines.append(combined)
    if pending:
        return []

    commands: list[list[str]] = []
    for line in logical_lines:
        if re.fullmatch(
            r"if\s+\[\[[^;]+\]\];\s*then\s+[A-Za-z_][A-Za-z0-9_]*=[^;\s]+;\s*fi",
            line,
        ):
            if not allow_setup:
                return []
            continue
        if line.endswith(">/dev/null"):
            prefix = line[: -len(">/dev/null")].rstrip()
            try:
                lexer = shlex.shlex(prefix, posix=True, punctuation_chars=True)
                lexer.whitespace_split = True
                lexer.commenters = "#"
                prefix_tokens = list(lexer)
            except ValueError:
                return []
            if (
                allow_setup
                and len(prefix_tokens) >= 2
                and prefix_tokens[:2] == ["git", "rev-parse"]
                and not any(tok in SHELL_CONTROL_TOKENS for tok in prefix_tokens)
            ):
                continue
            return []
        try:
            lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            lexer.commenters = "#"
            tokens = list(lexer)
        except ValueError:
            return []
        if not tokens:
            continue
        if any(tok in SHELL_CONTROL_TOKENS or "<<" in tok for tok in tokens):
            return []
        if len(tokens) == 1 and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", tokens[0]):
            if not allow_setup:
                return []
            continue
        leader = tokens[0]
        if leader in DISALLOWED_SHELL_LEADERS or leader.endswith("()"):
            return []
        commands.append(tokens)
    return commands


def _parse_single_step(step_lines: list[str]) -> dict[str, Any]:
    step_if: str | None = None
    continue_on_error: str | None = None
    step_shell: str | None = None
    working_directory: str | None = None
    custom_execution = False
    unsupported = False
    seen_options: set[str] = set()
    script_lines: list[str] = []
    i = 0
    while i < len(step_lines):
        line = step_lines[i]
        m_cond = re.match(r"^        (if|continue-on-error|shell|working-directory)[ \t]*:\s*(.*)$", line)
        if m_cond:
            key = m_cond.group(1)
            if key in seen_options:
                unsupported = True
            seen_options.add(key)
            val = _strip_yaml_comment(m_cond.group(2))
            if key == "if":
                step_if = val if val else "<multiline>"
            elif key == "continue-on-error":
                continue_on_error = val if val else "<multiline>"
            elif key == "shell":
                step_shell = val if val else "<multiline>"
            else:
                working_directory = val if val else "<multiline>"
            i += 1
            continue
        if re.match(r"^        (env|uses)[ \t]*:", line):
            custom_execution = True
        if re.match(r"^        (?:['\"]|<<[ \t]*:)", line):
            unsupported = True
        m_run = re.match(r"^(        )run[ \t]*:\s*(.*)$", line)
        if m_run:
            if "run" in seen_options:
                unsupported = True
            seen_options.add("run")
            run_indent = len(m_run.group(1))
            rhs = m_run.group(2).strip()
            if rhs in {"|", "|-", "|+"}:
                i += 1
                while i < len(step_lines):
                    sub = step_lines[i]
                    if not sub.strip():
                        i += 1
                        continue
                    sub_indent = len(sub) - len(sub.lstrip(" "))
                    if sub_indent <= run_indent:
                        break
                    script_lines.append(sub)
                    i += 1
                continue
            if rhs.startswith((">", "|")):
                unsupported = True
                i += 1
                while i < len(step_lines):
                    sub = step_lines[i]
                    if not sub.strip():
                        i += 1
                        continue
                    sub_indent = len(sub) - len(sub.lstrip(" "))
                    if sub_indent <= run_indent:
                        break
                    i += 1
                continue
            rhs_clean = _strip_yaml_comment(rhs)
            i += 1
            has_plain_cont = False
            while i < len(step_lines):
                sub = step_lines[i]
                if not sub.strip():
                    i += 1
                    continue
                sub_indent = len(sub) - len(sub.lstrip(" "))
                if sub_indent <= run_indent:
                    break
                if not sub.lstrip().startswith("#"):
                    has_plain_cont = True
                i += 1
            if has_plain_cont or not rhs_clean:
                unsupported = True
            else:
                script_lines.append(rhs_clean)
            continue
        i += 1
    commands = [] if unsupported else _tokenize_unconditional_shell_block(script_lines)
    return {
        "if": step_if,
        "continue_on_error": continue_on_error,
        "shell": step_shell,
        "working_directory": working_directory,
        "unsupported": unsupported,
        "commands": commands,
        "standalone_commands": (
            [] if unsupported or custom_execution
            else _tokenize_unconditional_shell_block(script_lines, allow_setup=False)
        ),
    }


def _require_known_workflow_settings(lines: list[str]) -> None:
    if any(re.match(r"""^(?:defaults|'defaults'|"defaults")[ \t]*:""", line) for line in lines):
        raise ValueError("workflow-level defaults can change required step execution")
    env_count = 0
    for index, line in enumerate(lines):
        header = re.match(r"""^(?:env|'env'|"env")[ \t]*:\s*(.*)$""", line)
        if not header:
            continue
        env_count += 1
        inherited: list[str] = []
        for item in lines[index + 1 :]:
            stripped = item.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if not item[0].isspace():
                break
            inherited.append(_strip_yaml_comment(item))
        if env_count != 1 or _strip_yaml_comment(header.group(1)) or inherited != ["CARGO_TERM_COLOR: always"]:
            raise ValueError("workflow-level environment can change required step execution")


def _extract_job_steps(workflow_text: str) -> dict[str, dict[str, Any]]:
    """Parse the workflow's flat job and step controls, not arbitrary YAML."""
    lines = workflow_text.splitlines()
    _require_known_workflow_settings(lines)
    jobs_start: int | None = None
    for idx, line in enumerate(lines):
        if re.fullmatch(r"jobs[ \t]*:\s*(?:#.*)?", line):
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
        m_job = re.match(r"^  ([A-Za-z0-9_-]+)[ \t]*:\s*(?:#.*)?$", line)
        if m_job:
            current_job = m_job.group(1)
            if current_job in job_blocks:
                raise ValueError(f"duplicate workflow job {current_job!r}")
            job_blocks[current_job] = []
            continue
        if current_job is not None:
            job_blocks[current_job].append(line)

    result: dict[str, dict[str, Any]] = {}
    for job_name, jlines in job_blocks.items():
        job_if: str | None = None
        job_continue_on_error: str | None = None
        runner: str | None = None
        needs: str | None = None
        timeout: str | None = None
        duplicate_options = False
        custom_execution = False
        seen_options: set[str] = set()
        saw_steps = False
        in_steps = False
        raw_steps: list[list[str]] = []
        current_step: list[str] | None = None
        for line in jlines:
            if re.match(r"^    (?:['\"]|<<[ \t]*:)", line):
                custom_execution = True
            m_job_key = re.match(r"^    ([A-Za-z0-9_-]+)[ \t]*:\s*(.*)$", line)
            if m_job_key:
                if current_step is not None:
                    raw_steps.append(current_step)
                    current_step = None
                in_steps = False
                key = m_job_key.group(1)
                raw_val = m_job_key.group(2)
                if key in {"if", "continue-on-error", "runs-on", "steps", "defaults", "env", "needs", "timeout-minutes"}:
                    if key in seen_options:
                        duplicate_options = True
                    seen_options.add(key)
                if key == "if":
                    cleaned = _strip_yaml_comment(raw_val)
                    job_if = cleaned if cleaned else "<multiline>"
                elif key == "continue-on-error":
                    cleaned = _strip_yaml_comment(raw_val)
                    job_continue_on_error = cleaned if cleaned else "<multiline>"
                elif key == "runs-on":
                    runner = _strip_yaml_comment(raw_val)
                elif key == "needs":
                    needs = _strip_yaml_comment(raw_val)
                elif key == "timeout-minutes":
                    timeout = _strip_yaml_comment(raw_val)
                elif key in {"defaults", "env"}:
                    custom_execution = True
                elif key == "steps":
                    saw_steps = True
                    in_steps = True
                continue
            if in_steps:
                m_step = re.match(r"^      -\s*(.*)$", line)
                if m_step:
                    if current_step is not None:
                        raw_steps.append(current_step)
                    rest = m_step.group(1)
                    current_step = [f"        {rest}"] if rest else []
                elif current_step is not None:
                    current_step.append(line)
        if current_step is not None:
            raw_steps.append(current_step)
        if not saw_steps:
            continue
        result[job_name] = {
            "if": job_if,
            "continue_on_error": job_continue_on_error,
            "runner": runner,
            "needs": needs,
            "timeout": timeout,
            "duplicate_options": duplicate_options,
            "custom_execution": custom_execution,
            "steps": [_parse_single_step(s) for s in raw_steps],
        }
    return result


def _parse_options(
    args: list[str],
    *,
    valued_flags: dict[str, str],
    bool_flags: dict[str, str],
) -> tuple[dict[str, str], set[str], list[str]] | None:
    values: dict[str, str] = {}
    seen_bools: set[str] = set()
    positional: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in valued_flags:
            if i + 1 >= len(args):
                return None
            canon = valued_flags[tok]
            if canon in values:
                return None
            values[canon] = args[i + 1]
            i += 2
            continue
        if "=" in tok:
            flag_part, val_part = tok.split("=", 1)
            if flag_part in valued_flags:
                canon = valued_flags[flag_part]
                if canon in values:
                    return None
                values[canon] = val_part
                i += 1
                continue
        if tok in bool_flags:
            canon = bool_flags[tok]
            if canon in seen_bools:
                return None
            seen_bools.add(canon)
            i += 1
            continue
        if tok.startswith("-"):
            return None
        positional.append(tok)
        i += 1
    return values, seen_bools, positional


def _is_step_active(step: dict[str, Any]) -> bool:
    return (
        not step["unsupported"]
        and step["if"] is None
        and step["continue_on_error"] in {None, "false"}
        and step["shell"] in {None, "bash", "sh"}
        and step["working_directory"] in {None, "."}
    )


def _is_ty_check(argv: list[str]) -> bool:
    if argv[:2] != ["ty", "check"]:
        return False
    parsed = _parse_options(
        argv[2:],
        valued_flags={
            "--python-version": "python-version",
            "--python-platform": "python-platform",
            "--baseline": "baseline",
        },
        bool_flags={},
    )
    if parsed is None:
        return False
    values, _seen_bools, positional = parsed
    return values.get("baseline") == "scripts/rust/ty-baseline.json" and positional == ["scripts/rust"]


def _is_python_unittest_scripts(argv: list[str]) -> bool:
    if not argv or argv[0] not in {"python3", "python"} or argv[1:4] != ["-m", "unittest", "discover"]:
        return False
    parsed = _parse_options(
        argv[4:],
        valued_flags={
            "-s": "start",
            "--start-directory": "start",
            "-p": "pattern",
            "--pattern": "pattern",
        },
        bool_flags={
            "-v": "verbose",
            "--verbose": "verbose",
            "-f": "failfast",
            "--failfast": "failfast",
        },
    )
    if parsed is None:
        return False
    values, _seen_bools, positional = parsed
    return (
        values.get("start") == "scripts/rust"
        and values.get("pattern") == "test_*.py"
        and positional == []
    )


def _is_comment_ratchet(argv: list[str]) -> bool:
    if not argv or argv[0] not in {"python3", "python"} or len(argv) < 3 or argv[1] != "scripts/rust/comment_ratchet.py":
        return False
    parsed = _parse_options(argv[2:], valued_flags={"--base-ref": "base-ref"}, bool_flags={})
    if parsed is None:
        return False
    values, _seen_bools, positional = parsed
    return bool(values.get("base-ref")) and positional == []


def _is_source_release(argv: list[str]) -> bool:
    if not argv or argv[0] not in {"python3", "python"} or len(argv) < 4 or argv[1] != "scripts/rust/source-release.py":
        return False
    parsed = _parse_options(
        argv[2:],
        valued_flags={"--repo": "repo", "--out-dir": "out-dir"},
        bool_flags={},
    )
    if parsed is None:
        return False
    values, _seen_bools, positional = parsed
    return values.get("repo") == "." and bool(values.get("out-dir")) and positional == []


def _is_dep_sync(argv: list[str]) -> bool:
    if not argv or argv[0] not in {"python3", "python"} or len(argv) < 5 or argv[1] != "scripts/rust/check_dependency_sync.py":
        return False
    parsed = _parse_options(
        argv[2:],
        valued_flags={"--repo": "repo"},
        bool_flags={"--fetch": "fetch"},
    )
    if parsed is None:
        return False
    values, seen_bools, positional = parsed
    return values.get("repo") == "." and "fetch" in seen_bools and positional == []


PORTABLE_CLI_FILTERS = (
    "runtime::catalogue_metadata_tests",
    "catalogue_selection::tests",
    "manifest_cli::tests",
    "capability_manifest::tests",
    "backend::tests::portable_unified_bearers",
    "client_sessions::tests",
    "session_profile::tests",
    "runtime::stdio_output::tests",
    "actor_proof::",
    "unix_stdio_actor_requires_a_separate_inherited_key_on_restart",
    "terminal::unix_local_revision::",
    "unix_stdio_local_attempt_verifies_one_preapproved_revision_without_a_process",
    "on_demand",
    "cua_driver::tests::private_worker_contract",
)

QUICK_CLIPPY_COMMANDS = (
    "cargo clippy --locked --workspace --all-targets",
    (
        "cargo clippy --locked --all-targets -p agent-bridge-core -p agent-bridge-import"
        " -p agent-bridge-gateway -p agent-bridge-http -p agent-bridge-leases -p agent-bridge-web-launch -- -D warnings"
    ),
    "cargo clippy --locked --manifest-path app/src-tauri/Cargo.toml --all-targets",
    "cargo clippy --locked --target x86_64-pc-windows-gnu --workspace --all-targets",
)
QUICK_CARGO_PREREQUISITES = (
    "cargo test --no-run --locked --workspace",
    "cargo test --locked --workspace --exclude agent-bridge",
    "cargo build --locked -p agent-bridge --bin agent-bridge",
)


def _is_active_cargo_portable_cli_test(argv: list[str]) -> bool:
    if argv[:2] != ["cargo", "test"]:
        return False
    rest = argv[2:]
    if rest.count("--") != 1:
        return False
    sep = rest.index("--")
    cargo_args = rest[:sep]
    test_args = rest[sep + 1 :]
    parsed_cargo = _parse_options(
        cargo_args,
        valued_flags={"-p": "package", "--package": "package", "--test": "test"},
        bool_flags={
            "--locked": "locked",
            "--offline": "offline",
            "--lib": "lib",
            "-q": "quiet",
            "--quiet": "quiet",
            "-v": "verbose",
            "--verbose": "verbose",
        },
    )
    if parsed_cargo is None:
        return False
    cargo_values, cargo_bools, cargo_pos = parsed_cargo
    if (
        cargo_values != {"package": "agent-bridge", "test": "cli_and_gaps_regression"}
        or not {"locked", "lib"} <= cargo_bools
        or cargo_pos != []
    ):
        return False
    parsed_test = _parse_options(
        test_args,
        valued_flags={"--test-threads": "test-threads"},
        bool_flags={"--nocapture": "nocapture", "--show-output": "show-output"},
    )
    if parsed_test is None:
        return False
    _test_values, _test_bools, test_pos = parsed_test
    return len(test_pos) == len(PORTABLE_CLI_FILTERS) and set(test_pos) == set(PORTABLE_CLI_FILTERS)


def _check_ci_and_docs(repo: Path) -> list[dict[str, Any]]:
    diagnostics: list[dict[str, Any]] = []
    ci_path = ".github/workflows/ci.yml"
    try:
        jobs = _extract_job_steps(_read_text(repo, ci_path))
    except ValueError as exc:
        return [_diag("workflow_structure_unrecognized", str(exc), path=ci_path)]

    allowed_job_ifs: dict[str, set[str | None]] = {
        "hygiene-and-source-archive": {None},
        "quick-rust": {"needs.hygiene-and-source-archive.outputs.lane == 'quick'"},
    }
    required_in_job: dict[str, tuple[tuple[str, Callable[[list[str]], bool]], ...]] = {
        "hygiene-and-source-archive": (
            ("ruff check .", lambda a: a == ["ruff", "check", "."]),
            ("ty check ... scripts/rust", _is_ty_check),
            (
                "node --test app/tests/live-profile.test.cjs",
                lambda a: a == ["node", "--test", "app/tests/live-profile.test.cjs"],
            ),
            (
                "node --test skills/agent-bridge-web-dispatch/web-dispatch.test.mjs",
                lambda a: a == ["node", "--test", "skills/agent-bridge-web-dispatch/web-dispatch.test.mjs"],
            ),
            (
                "npm --prefix workers/browser-playwright run test:unit",
                lambda a: a == ["npm", "--prefix", "workers/browser-playwright", "run", "test:unit"],
            ),
            (
                "npm --prefix scripts/js ci",
                lambda a: a == ["npm", "--prefix", "scripts/js", "ci"],
            ),
            (
                "npm --prefix scripts/js run typecheck",
                lambda a: a == ["npm", "--prefix", "scripts/js", "run", "typecheck"],
            ),
            ("python unittest scripts/rust", _is_python_unittest_scripts),
            ("scripts/rust/comment_ratchet.py --base-ref", _is_comment_ratchet),
            (
                "scripts/rust/repository_hygiene.py --repo .",
                lambda a: (
                    bool(a)
                    and a[0] in {"python3", "python"}
                    and a[1:] == ["scripts/rust/repository_hygiene.py", "--repo", "."]
                ),
            ),
            (
                "scripts/rust/check_doc_facts.py --repo .",
                lambda a: (
                    bool(a)
                    and a[0] in {"python3", "python"}
                    and a[1:]
                    in (
                        ["scripts/rust/check_doc_facts.py", "--repo", "."],
                        ["scripts/rust/check_doc_facts.py", "--repo", ".", "--json"],
                    )
                ),
            ),
            ("scripts/rust/source-release.py --repo .", _is_source_release),
        ),
        "quick-rust": (
            ("scripts/rust/check_dependency_sync.py --repo . --fetch", _is_dep_sync),
            (
                "node --test skills/agent-bridge-web-dispatch/portable-contract.test.mjs",
                lambda a: a == ["node", "--test", "skills/agent-bridge-web-dispatch/portable-contract.test.mjs"],
            ),
        ),
    }
    required_quick_steps: tuple[tuple[str, Callable[[list[str]], bool]], ...] = (
        (
            "python3 scripts/rust/check_gateway_boundary.py --repo .",
            lambda argv: argv == ["python3", "scripts/rust/check_gateway_boundary.py", "--repo", "."],
        ),
        *(
            (command, lambda argv, command=command: argv == command.split())
            for command in (*QUICK_CLIPPY_COMMANDS, *QUICK_CARGO_PREREQUISITES)
        ),
        (
            "cargo test --locked -p agent-bridge --lib --test cli_and_gaps_regression -- " + " ".join(PORTABLE_CLI_FILTERS),
            _is_active_cargo_portable_cli_test,
        ),
    )

    for job_name, requirements in required_in_job.items():
        if job_name not in jobs or not jobs[job_name]["steps"]:
            diagnostics.append(
                _diag(
                    "workflow_structure_unrecognized",
                    f"{ci_path}: job '{job_name}' missing or has no parsed steps",
                    path=ci_path,
                )
            )
            continue
        job = jobs[job_name]
        if job["duplicate_options"] or (
            job_name == "quick-rust"
            and (
                job["runner"] != "ubuntu-latest"
                or job["needs"] != "hygiene-and-source-archive"
                or job["timeout"] != "15"
                or job["custom_execution"]
            )
        ):
            diagnostics.append(
                _diag("ci_workflow_mismatch", f"{ci_path}: job '{job_name}' has unexpected execution settings", path=ci_path)
            )
            continue
        if job["continue_on_error"] not in {None, "false"}:
            diagnostics.append(
                _diag(
                    "ci_workflow_mismatch",
                    f"{ci_path}: job '{job_name}' sets continue-on-error={job['continue_on_error']!r}",
                    path=ci_path,
                )
            )
            continue
        if job["if"] not in allowed_job_ifs[job_name]:
            diagnostics.append(
                _diag(
                    "ci_workflow_mismatch",
                    f"{ci_path}: job '{job_name}' has unexpected if condition {job['if']!r}",
                    path=ci_path,
                )
            )
            continue
        active_steps = [step for step in job["steps"] if _is_step_active(step)]
        active_commands = [argv for step in active_steps for argv in step["commands"]]
        standalone_commands = [
            step["standalone_commands"][0]
            for step in active_steps
            if len(step["standalone_commands"]) == 1
        ]
        for checks, commands in (
            (requirements, active_commands),
            (required_quick_steps if job_name == "quick-rust" else (), standalone_commands),
        ):
            for label, matcher in checks:
                if not any(matcher(argv) for argv in commands):
                    diagnostics.append(
                        _diag(
                            "ci_workflow_mismatch",
                            f"{ci_path}: job '{job_name}' lacks unconditional active invocation '{label}'",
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
                "scripts/js",
                "typecheck",
                "cargo build --locked -p agent-bridge --bin agent-bridge",
                "skills/agent-bridge-web-dispatch/portable-contract.test.mjs",
                "cargo clippy --locked --workspace --all-targets",
                "cargo clippy --locked --manifest-path app/src-tauri/Cargo.toml --all-targets",
                "cargo clippy --locked --target x86_64-pc-windows-gnu --workspace --all-targets",
                "-D warnings",
                *PORTABLE_CLI_FILTERS,
                "scripts/rust/check_dependency_sync.py",
                "scripts/rust/check_gateway_boundary.py",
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
                "scripts/js",
                "typecheck",
                "check_doc_facts.py",
                "check_dependency_sync.py",
                "check_gateway_boundary.py",
                "cargo clippy --locked --workspace --all-targets",
                "cargo clippy --locked --manifest-path app/src-tauri/Cargo.toml --all-targets",
                "cargo clippy --locked --target x86_64-pc-windows-gnu --workspace --all-targets",
                "-D warnings",
                *PORTABLE_CLI_FILTERS,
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
            "generated_unified_count": facts["generated_unified_count"],
            "stdio_count": facts["stdio_count"],
            "mission_focus_count": facts["mission_focus_count"],
            "specialized_counts": facts["specialized_counts"],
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
            f"crates={facts['crate_count']}, unified={facts['unified_count']}, generated={facts['generated_unified_count']}, "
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
