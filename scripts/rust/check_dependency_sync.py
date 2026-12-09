#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Pre-check locked Cargo graphs, pinned notices, and Unix review records."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from types import ModuleType
from typing import Any, Literal

sys.dont_write_bytecode = True

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))


def _load_script(module_name: str, filename: str) -> ModuleType:
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, _SCRIPTS_DIR / filename)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load helper script: {filename}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


NOTICES = _load_script("ab_dep_sync_release_notices", "release-notices.py")
UNIX_PKG = _load_script("ab_dep_sync_package_desktop_unix", "package-desktop-unix.py")
COMMON = UNIX_PKG.COMMON

WORKSPACES: tuple[tuple[str, str, bool], ...] = (
    ("Cargo.toml", "agent-bridge", False),
    ("app/src-tauri/Cargo.toml", "agent-bridge-desktop-app", True),
)
UNIX_REVIEWED_TARGETS: tuple[str, ...] = (
    "x86_64-unknown-linux-gnu",
    "aarch64-apple-darwin",
)
BLOCKING_ONLY_TARGETS: tuple[str, ...] = ("x86_64-pc-windows-msvc",)
DEFAULT_TARGETS: tuple[str, ...] = (*UNIX_REVIEWED_TARGETS, *BLOCKING_ONLY_TARGETS)

TargetPolicy = Literal["unix_reviewed", "blocking_only"]


def target_policy(target: str) -> TargetPolicy:
    """Return the explicit notice/review policy for a supported target triple."""
    if target in UNIX_REVIEWED_TARGETS:
        return "unix_reviewed"
    if target in BLOCKING_ONLY_TARGETS:
        return "blocking_only"
    raise ValueError(
        f"unsupported target triple (no explicit notice/review policy): {target}"
    )


def _validate_targets(targets: list[str]) -> list[dict[str, Any]]:
    if not targets:
        return [
            _diagnostic(
                "unsupported_target",
                "at least one supported target triple is required",
                hint=f"Supported targets: {', '.join(DEFAULT_TARGETS)}",
            )
        ]
    diagnostics: list[dict[str, Any]] = []
    for target in targets:
        try:
            target_policy(target)
        except ValueError as exc:
            diagnostics.append(
                _diagnostic(
                    "unsupported_target",
                    str(exc),
                    target=target,
                    hint=f"Supported targets: {', '.join(DEFAULT_TARGETS)}",
                )
            )
    return diagnostics

FETCH_TIMEOUT_SECONDS = 180
OFFLINE_FETCH_TIMEOUT_SECONDS = 60
NOTICES_TIMEOUT_SECONDS = 60

_OFFLINE_CACHE_MARKERS: tuple[str, ...] = (
    "attempting to make an http request, but --offline was specified",
    "offline mode (via `--offline`)",
    "offline mode (via --offline)",
    "failed to download",
    "no matching package named",
    "failed to select a version",
)

_PINNED_NOTICE_MARKERS: tuple[str, ...] = (
    "reviewed notice",
    "reviewed upstream notice",
    "reviewed native sdk",
    "reviewed crate provenance",
    "empty reviewed notice selection",
    "invalid reviewed notice",
)


def _diagnostic(
    category: str,
    detail: str,
    *,
    manifest: str | None = None,
    target: str | None = None,
    package: str | None = None,
    findings: list[dict[str, Any]] | None = None,
    hint: str | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {"category": category, "detail": detail}
    if manifest is not None:
        entry["manifest"] = manifest
    if target is not None:
        entry["target"] = target
    if package is not None:
        entry["package"] = package
    if findings is not None:
        entry["findings"] = findings
    if hint is not None:
        entry["hint"] = hint
    return entry


def _last_line(text: str, fallback: str) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[-1] if lines else fallback


def _extract_cargo_detail(stderr: str, returncode: int) -> str:
    lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    for line in lines:
        if line.lower().startswith("error:"):
            return line
    return _last_line(stderr, f"cargo fetch --locked failed ({returncode})")


def _extract_notice_detail(stderr: str, returncode: int) -> str:
    for line in reversed(stderr.splitlines()):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict) and isinstance(payload.get("detail"), str):
            return payload["detail"]
    return _last_line(stderr, f"release-notices.py exited with status {returncode}")


def _is_lockfile_drift(lower_text: str) -> bool:
    if any(
        marker in lower_text
        for marker in (
            "cannot update the lock file",
            "cannot create the lock file",
            "lock file is missing",
        )
    ):
        return True
    return "--locked" in lower_text and (
        "needs to be updated" in lower_text or "needs to be created" in lower_text
    )


def classify_cargo_error(stderr: str, offline: bool) -> str:
    """Classify a failed `cargo fetch --locked` error into a distinct cause."""
    lower = stderr.lower()
    if _is_lockfile_drift(lower):
        return "lockfile_out_of_sync"
    if offline and any(marker in lower for marker in _OFFLINE_CACHE_MARKERS):
        return "incomplete_cargo_cache"
    return "cargo_fetch_failed"


def classify_notice_error(detail: str) -> str:
    """Classify a non-zero `release-notices.py` failure into a distinct cause."""
    lower = detail.lower()
    if _is_lockfile_drift(lower):
        return "lockfile_out_of_sync"
    # release-notices.py always runs cargo metadata with --locked --offline.
    if any(marker in lower for marker in _OFFLINE_CACHE_MARKERS):
        return "incomplete_cargo_cache"
    if any(marker in lower for marker in _PINNED_NOTICE_MARKERS):
        return "pinned_notice_manifest_error"
    return "notice_collection_error"


def _hint_for_cargo(category: str, manifest_rel: str) -> str:
    if category == "lockfile_out_of_sync":
        return (
            f"Run `cargo update` or `cargo generate-lockfile` for {manifest_rel} "
            "and commit the synchronized Cargo.lock without bypassing --locked."
        )
    if category == "incomplete_cargo_cache":
        return (
            f"Populate Cargo cache for {manifest_rel} with "
            f"`cargo fetch --locked --manifest-path {manifest_rel}` (or re-run with --fetch)."
        )
    return f"Inspect Cargo toolchain and manifest configuration for {manifest_rel}."


def _check_pinned_manifest(repo: Path) -> dict[str, Any] | None:
    try:
        NOTICES.pinned_notice_manifest(repo)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        return _diagnostic(
            "pinned_notice_manifest_error",
            str(exc),
            manifest=f"{NOTICES.PINNED_NOTICE_ROOT}/pins.json",
            hint=(
                "Manually verify licenses/rust-fallbacks/ contents and update "
                "PINNED_NOTICE_MANIFEST_SHA256 only after upstream notice review."
            ),
        )
    return None


def _run_cargo_fetch(
    repo: Path,
    manifest_rel: str,
    fetch: bool,
    env: dict[str, str],
) -> tuple[bool, dict[str, Any] | None]:
    offline = not fetch
    cmd = ["cargo", "fetch", "--locked"]
    if offline:
        cmd.append("--offline")
    cmd.extend(["--manifest-path", str(repo / manifest_rel)])
    timeout = FETCH_TIMEOUT_SECONDS if fetch else OFFLINE_FETCH_TIMEOUT_SECONDS
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=timeout,
        )
    except OSError as exc:
        return False, _diagnostic(
            "cargo_fetch_failed",
            f"Failed to execute cargo fetch: {exc}",
            manifest=manifest_rel,
            hint=_hint_for_cargo("cargo_fetch_failed", manifest_rel),
        )
    except subprocess.TimeoutExpired:
        return False, _diagnostic(
            "cargo_fetch_failed",
            f"cargo fetch timed out after {timeout}s",
            manifest=manifest_rel,
            hint=_hint_for_cargo("cargo_fetch_failed", manifest_rel),
        )
    if res.returncode == 0:
        return True, None
    category = classify_cargo_error(res.stderr, offline=offline)
    detail = _extract_cargo_detail(res.stderr, res.returncode)
    return False, _diagnostic(
        category,
        detail,
        manifest=manifest_rel,
        hint=_hint_for_cargo(category, manifest_rel),
    )


def _check_closure(
    repo: Path,
    manifest_rel: str,
    package_name: str,
    uses_project_root: bool,
    target: str,
    root_notice: str,
    env: dict[str, str],
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    helper = _SCRIPTS_DIR / "release-notices.py"
    with tempfile.TemporaryDirectory(prefix="ab-dep-sync-") as tmp:
        out_dir = Path(tmp) / "notices"
        cmd = [
            sys.executable,
            str(helper),
            "--manifest-path",
            str(repo / manifest_rel),
            "--package",
            package_name,
            "--target",
            target,
            "--out-dir",
            str(out_dir),
        ]
        if uses_project_root:
            cmd.extend(["--project-root", str(repo)])
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                timeout=NOTICES_TIMEOUT_SECONDS,
            )
        except OSError as exc:
            return None, [
                _diagnostic(
                    "notice_collection_error",
                    f"Failed to execute release-notices.py: {exc}",
                    manifest=manifest_rel,
                    target=target,
                    package=package_name,
                )
            ]
        except subprocess.TimeoutExpired:
            return None, [
                _diagnostic(
                    "notice_collection_error",
                    f"release-notices.py timed out after {NOTICES_TIMEOUT_SECONDS}s",
                    manifest=manifest_rel,
                    target=target,
                    package=package_name,
                )
            ]
        if res.returncode != 0:
            detail = _extract_notice_detail(res.stderr, res.returncode)
            category = classify_notice_error(detail)
            return None, [
                _diagnostic(
                    category,
                    detail,
                    manifest=manifest_rel,
                    target=target,
                    package=package_name,
                    hint=_hint_for_cargo(category, manifest_rel)
                    if category in {"lockfile_out_of_sync", "incomplete_cargo_cache"}
                    else None,
                )
            ]
        index_path = out_dir / "index.json"
        try:
            index = json.loads(index_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, [
                _diagnostic(
                    "notice_collection_error",
                    f"Missing or invalid notice index.json: {exc}",
                    manifest=manifest_rel,
                    target=target,
                    package=package_name,
                )
            ]

    if (index.get("package"), index.get("target")) != (package_name, target):
        return None, [
            _diagnostic(
                "notice_collection_error",
                "Notice index identity differs from requested package/target",
                manifest=manifest_rel,
                target=target,
                package=package_name,
            )
        ]

    diagnostics: list[dict[str, Any]] = []
    policy = target_policy(target)
    acked: set[str] = set()
    if policy == "unix_reviewed":
        try:
            acked = UNIX_PKG.tracked_review_keys(repo, index)
        except (ValueError, KeyError, OSError, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
            diagnostics.append(
                _diagnostic(
                    "review_matrix_error",
                    str(exc),
                    manifest=manifest_rel,
                    target=target,
                    package=package_name,
                    hint=f"Check {UNIX_PKG.REVIEW_MATRIX} tracking, JSON syntax, and entry schema.",
                )
            )
            return None, diagnostics

    blocking, unacked, acknowledged = COMMON.evaluate_anomalies(index, root_notice, acked)
    missing_cached = [item for item in blocking if item.get("code") == "missing_cached_source"]
    real_blocking = [item for item in blocking if item.get("code") != "missing_cached_source"]

    if missing_cached:
        diagnostics.append(
            _diagnostic(
                "incomplete_cargo_cache",
                f"{len(missing_cached)} locked crate source(s) missing from Cargo cache",
                manifest=manifest_rel,
                target=target,
                package=package_name,
                findings=missing_cached,
                hint=_hint_for_cargo("incomplete_cargo_cache", manifest_rel),
            )
        )
    if real_blocking:
        diagnostics.append(
            _diagnostic(
                "blocking_notice_finding",
                f"{len(real_blocking)} blocking notice finding(s)",
                manifest=manifest_rel,
                target=target,
                package=package_name,
                findings=real_blocking,
                hint=(
                    "Review missing or invalid crate attributions (add reviewed pin if upstream "
                    "omits a notice) or SQLite/NOTICE requirements."
                ),
            )
        )
    if policy == "unix_reviewed" and unacked:
        diagnostics.append(
            _diagnostic(
                "unreviewed_dependency_finding",
                f"{len(unacked)} unreviewed Unix dependency finding(s)",
                manifest=manifest_rel,
                target=target,
                package=package_name,
                findings=unacked,
                hint=(
                    f"Manually review each finding and update {UNIX_PKG.REVIEW_MATRIX} "
                    "only after confirming the exact dependency license/linkage."
                ),
            )
        )

    closure_summary: dict[str, Any] = {
        "manifest": manifest_rel,
        "package": package_name,
        "target": target,
        "packages": len(index.get("packages", [])),
        "blocking": len(real_blocking),
        "missing_cached_source": len(missing_cached),
        "acknowledged_reviews": len(acknowledged),
    }
    if policy == "blocking_only":
        closure_summary["windows_review_items"] = len(unacked)
    return closure_summary, diagnostics


def run_checks(
    repo: Path,
    targets: list[str] | tuple[str, ...] | None = None,
    fetch: bool = False,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run pinned manifest, locked Cargo, notice, and Unix review matrix checks."""
    resolved_repo = repo.resolve()
    selected_targets = list(DEFAULT_TARGETS if targets is None else targets)
    target_diags = _validate_targets(selected_targets)
    if target_diags:
        return {
            "ok": False,
            "mode": "fetch" if fetch else "offline",
            "targets": selected_targets,
            "manifests": [],
            "closures": [],
            "diagnostics": target_diags,
        }
    child_env = dict(os.environ if env is None else env)
    child_env["PYTHONDONTWRITEBYTECODE"] = "1"

    diagnostics: list[dict[str, Any]] = []

    pin_diag = _check_pinned_manifest(resolved_repo)
    if pin_diag is not None:
        diagnostics.append(pin_diag)

    manifest_results: list[dict[str, Any]] = []
    ok_manifests: set[str] = set()
    for manifest_rel, _package_name, _uses_root in WORKSPACES:
        ok_fetch, fetch_diag = _run_cargo_fetch(resolved_repo, manifest_rel, fetch, child_env)
        manifest_results.append({"manifest": manifest_rel, "ok": ok_fetch})
        if ok_fetch:
            ok_manifests.add(manifest_rel)
        elif fetch_diag is not None:
            diagnostics.append(fetch_diag)

    root_notice: str | None = None
    try:
        root_notice = COMMON.require_regular_file(
            resolved_repo / "NOTICE", "NOTICE", COMMON.MAX_TEXT_FILE_BYTES
        ).decode("utf-8")
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        diagnostics.append(
            _diagnostic(
                "notice_collection_error",
                f"Cannot read repository NOTICE file: {exc}",
                manifest="NOTICE",
            )
        )

    closures: list[dict[str, Any]] = []
    if root_notice is not None:
        for target in selected_targets:
            for manifest_rel, package_name, uses_project_root in WORKSPACES:
                required = (
                    {"Cargo.toml", manifest_rel} if uses_project_root else {manifest_rel}
                )
                if not required.issubset(ok_manifests):
                    continue
                summary, closure_diags = _check_closure(
                    resolved_repo,
                    manifest_rel,
                    package_name,
                    uses_project_root,
                    target,
                    root_notice,
                    child_env,
                )
                if summary is not None:
                    closures.append(summary)
                diagnostics.extend(closure_diags)

    expected_closures = len(selected_targets) * len(WORKSPACES)
    return {
        "ok": not diagnostics and len(closures) == expected_closures,
        "mode": "fetch" if fetch else "offline",
        "targets": selected_targets,
        "manifests": manifest_results,
        "closures": closures,
        "diagnostics": diagnostics,
    }


def _format_human_failure(report: dict[str, Any]) -> str:
    lines = [
        f"Dependency sync pre-check FAILED (mode={report['mode']}, "
        f"{len(report['diagnostics'])} diagnostic(s)):"
    ]
    for item in report["diagnostics"]:
        location_parts = [
            part
            for part in (
                item.get("manifest"),
                item.get("package"),
                item.get("target"),
            )
            if part
        ]
        location = f" ({', '.join(location_parts)})" if location_parts else ""
        lines.append(f"- [{item['category']}]{location}: {item['detail']}")
        for finding in item.get("findings", []):
            lines.append(f"    finding: {json.dumps(finding, ensure_ascii=False)}")
        if item.get("hint"):
            lines.append(f"    hint: {item['hint']}")
    return "\n".join(lines)


def _format_human_success(report: dict[str, Any]) -> str:
    lines = [
        f"Dependency sync pre-check OK (mode={report['mode']}, "
        f"{len(report['closures'])} closures verified):"
    ]
    for closure in report["closures"]:
        extra = (
            f", windows_review_items={closure['windows_review_items']}"
            if "windows_review_items" in closure
            else f", acked_reviews={closure['acknowledged_reviews']}"
        )
        lines.append(
            f"- {closure['target']} {closure['package']} ({closure['manifest']}): "
            f"{closure['packages']} packages{extra}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Git checkout root path.",
    )
    parser.add_argument(
        "--fetch",
        action="store_true",
        help="Run cargo fetch --locked online before checking notices (CI mode).",
    )
    parser.add_argument(
        "--target",
        action="append",
        dest="targets",
        help="Target triple to verify (repeatable; defaults to Linux, macOS, and Windows).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON report to stdout.",
    )
    args = parser.parse_args(argv)

    targets = list(DEFAULT_TARGETS) if not args.targets else list(args.targets)
    report = run_checks(args.repo, targets=targets, fetch=args.fetch)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif report["ok"]:
        print(_format_human_success(report))
    else:
        print(_format_human_failure(report), file=sys.stderr)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
