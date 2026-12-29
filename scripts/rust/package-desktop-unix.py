#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and qualify a host-native Agent Bridge desktop distribution offline."""
from __future__ import annotations

import argparse
import importlib.util
import itertools
import json
import os
import platform
import plistlib
import re
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from collections import Counter
from pathlib import Path

# Share the existing desktop provenance/frontend helpers and CLI release policy.
# Do not invoke the Windows packager's main() or stage its automation payload.
# Avoid creating untracked __pycache__ files in a clean release checkout.
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    "agent_bridge_desktop_release", Path(__file__).with_name("package-desktop.py"))
DESKTOP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DESKTOP)
COMMON, RES = DESKTOP.COMMON, DESKTOP.resources
APP, CLI = DESKTOP.APP, DESKTOP.INSPECTOR
TITLE, IDENTIFIER = "Agent Bridge", "io.github.ironlegends.agentbridge"
DEB_PACKAGE = "agent-bridge-desktop"
LINUX_BIN = Path("usr/lib") / APP
LINUX_DOC = Path("usr/share/doc") / DEB_PACKAGE
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-(?:alpha|beta|rc)\.[0-9]+)?\Z")
SMOKE_SECONDS = 60
CLI_VERSION_SECONDS = 10
REVIEW_MATRIX = "scripts/rust/desktop-unix-reviews.json"
CUA_LINUX_PIN = "native/cua-patches/cua-driver-linux-x64.sha256"
CUA_MAC_PIN = "native/cua-patches/cua-driver-macos-arm64.sha256"
CUA_RUNTIME = Path("cua-runtime/cua-driver")
CUA_NOTICES = COMMON.CUA_NOTICE_PINS


def run(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def text(*args, timeout=60, **kwargs) -> str:
    return run(*args, capture_output=True, text=True, timeout=timeout, **kwargs).stdout


def host_target() -> str:
    host, machine = platform.system(), platform.machine()
    if host == "Darwin" and machine == "arm64":
        return "aarch64-apple-darwin"
    if host == "Linux" and machine == "x86_64":
        release = platform.freedesktop_os_release()
        if (release.get("ID"), release.get("VERSION_ID")) == ("ubuntu", "24.04"):
            return "x86_64-unknown-linux-gnu"
    raise ValueError("requires native macOS arm64 or Ubuntu 24.04 x86_64")


def committed_files(repo: Path, relative: str) -> set[str]:
    raw = run("git", "-C", repo, "ls-files", "-z", "--", relative,
              capture_output=True).stdout
    return {os.fsdecode(item) for item in raw.split(b"\0") if item}


def frontend_sources(repo: Path, env: dict[str, str]) -> list[Path]:
    # In addition to the common Tauri config checks, refuse ignored/untracked
    # frontend files: git status alone does not describe the embedded payload.
    sources = DESKTOP.frontend_files(repo, env)
    config = repo / "app/src-tauri/tauri.conf.json"
    RES.plain_root(config.parent)
    RES.plain(config, False)
    data = json.loads(config.read_text(encoding="utf-8"))
    if (data["productName"], data["identifier"], data["build"]["frontendDist"]) != (
            TITLE, IDENTIFIER, "../ui") or "version" in data:
        raise ValueError("unexpected desktop configuration")
    if data["bundle"].get("resources") or data["bundle"].get("externalBin"):
        raise ValueError("unexpected additional Tauri bundle resources")
    root = repo / "app/ui"
    expected = {f"app/ui/{name}" for name in RES.inventory(root)}
    if len({name.casefold() for name in expected}) != len(expected):
        raise ValueError("case-colliding frontend files")
    if not expected or expected != committed_files(repo, "app/ui") or expected != {
            path.relative_to(repo).as_posix() for path in sources}:
        raise ValueError("embedded frontend differs from the tracked file inventory")
    # Tauri also embeds the configured icons, including its tray/window icon.
    icon_names = data["bundle"]["icon"]
    if len(set(icon_names)) != len(icon_names) or not {
            "icons/32x32.png", "icons/128x128.png", "icons/128x128@2x.png"}.issubset(icon_names):
        raise ValueError("required native icons are not uniquely configured")
    icons = []
    for relative in icon_names:
        path = config.parent / RES.relative_path(relative)
        RES.plain_root(path.parent)
        RES.plain(path, False)
        icons.append(path)
    extra = [config, *icons]
    for path in extra:
        relative = path.relative_to(repo).as_posix()
        if committed_files(repo, relative) != {relative}:
            raise ValueError("untracked Tauri configuration or icon")
    return [*sources, *extra]


def snapshot(root: Path) -> dict[str, tuple[int, int, str]]:
    """Inventory bytes and POSIX modes; reject links and case aliases."""
    result, spellings = {}, {}
    total = 0
    for name in sorted(RES.inventory(root)):
        parts = RES.relative_path(name).split("/")
        for i in range(1, len(parts) + 1):
            prefix = "/".join(parts[:i])
            if spellings.setdefault(prefix.casefold(), prefix) != prefix:
                raise ValueError("case-colliding package path")
        path = root / name
        info = RES.plain(path, False)
        mode = stat.S_IMODE(info.st_mode)
        total += info.st_size
        if mode not in (0o644, 0o755) or info.st_size > RES.MAX_FILE_BYTES or total > RES.MAX_TOTAL_BYTES:
            raise ValueError("unexpected package mode or byte budget")
        result[name] = (mode, info.st_size, COMMON.sha256_file(path))
    return result


def put(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as writer:
        writer.write(data)
    path.chmod(mode)


def tracked_review_keys(repo: Path, index: dict) -> set[str]:
    # Only reviewed records from this target and closure may yield a key for
    # the shared gate. The gate itself also enforces blocking/SQLite findings.
    if committed_files(repo, REVIEW_MATRIX) != {REVIEW_MATRIX}:
        raise ValueError("Unix notice review matrix must be tracked")
    path = repo / REVIEW_MATRIX
    RES.plain_root(path.parent)
    matrix = json.loads(COMMON.require_regular_file(path, REVIEW_MATRIX, COMMON.MAX_TEXT_FILE_BYTES))
    platform_records = matrix["targets"][index["target"]]
    reviewed = matrix["all"] + platform_records["all"]
    if index["package"] == APP:
        reviewed += matrix["app"] + platform_records["app"]
    elif index["package"] != CLI:
        raise ValueError("unknown Unix notice review closure")

    def key(item):
        return f"{item.get('code', '')}:{item.get('package', '')}"

    # Canonical JSON compares all visible metadata, including JSON types
    # (unlike Python dict equality, true is not equal to 1).
    def exact(item):
        return json.dumps(item, sort_keys=True, separators=(",", ":"))

    allowed = {key(item): exact(item) for item in reviewed}
    if len(allowed) != len(reviewed) or any(item["code"] not in COMMON.REVIEW_CODES
                                           or item["code"] in COMMON.BLOCKING_CODES for item in reviewed):
        raise ValueError("ambiguous or non-reviewable Unix notice matrix entry")
    actual = index.get("to_verify", [])
    counts = Counter(key(item) for item in actual)
    # The common gate acknowledges by key, so never admit an ambiguous key,
    # even when one of its actual records matches the reviewed record.
    return {key(item) for item in actual
            if counts[key(item)] == 1 and allowed.get(key(item)) == exact(item)}


def notices(repo, manifest, package, version, target, temp, docs, env, root_notice):
    stage = temp / (package + "-notices")
    index = COMMON.run_release_notices(manifest, target, stage, env, package, repo)
    if (index.get("package"), index.get("version"), index.get("target")) != (package, version, target):
        raise ValueError("notice identity differs from Cargo metadata")
    blocking, pending, acknowledged = COMMON.evaluate_anomalies(index, root_notice, tracked_review_keys(repo, index))
    if blocking or pending:
        print(json.dumps({"status": "refused", "package": package, "blocking": blocking,
                          "unacknowledged_review": pending}, ensure_ascii=False), file=sys.stderr)
        raise ValueError("dependency notice review is incomplete")
    entries, packages = COMMON.collect_notice_entries(stage, index, "payload")
    for entry in entries:
        relative = RES.relative_path(entry.arcname.removeprefix("payload/"))
        put(docs / relative, entry.data)
    return {"package": package, "package_id": f"{package}@{version}", "version": version,
            "target": target, "packages": packages, "sqlite": index.get("sqlite", []),
            "acknowledged_reviews": acknowledged}


def png_icon(repo: Path, size: int, filename: str) -> bytes:
    path = repo / "app/src-tauri/icons" / filename
    data = COMMON.require_regular_file(path, "Tauri icon", COMMON.MAX_TEXT_FILE_BYTES)
    if data[:16] != b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" or data[16:24] != struct.pack(">II", size, size):
        raise ValueError("unexpected Tauri icon dimensions")
    return data


def mac_layout(repo: Path, stage: Path, version: str) -> tuple[Path, Path, Path]:
    app = stage / (TITLE + ".app")
    contents = app / "Contents"
    core_version = version.split("-", 1)[0]
    put(contents / "Info.plist", plistlib.dumps({
        "CFBundleIdentifier": IDENTIFIER, "CFBundleName": TITLE, "CFBundleDisplayName": TITLE,
        "CFBundleExecutable": APP, "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": core_version, "CFBundleVersion": core_version,
        "AgentBridgeVersion": version, "CFBundleIconFile": "AgentBridge.icns",
        "NSHighResolutionCapable": True,
    }))
    # ICNS supports PNG representations at these exact sizes. No downloaded
    # icons, extra converters or platform-specific Tauri config are necessary.
    chunks = []
    for kind, size, filename in ((b"icp5", 32, "32x32.png"), (b"ic07", 128, "128x128.png"),
                                 (b"ic08", 256, "128x128@2x.png")):
        data = png_icon(repo, size, filename)
        chunks.append(kind + struct.pack(">I", len(data) + 8) + data)
    body = b"".join(chunks)
    put(contents / "Resources/AgentBridge.icns", b"icns" + struct.pack(">I", len(body) + 8) + body)
    return app, contents / "MacOS", contents / "Resources"


def linux_layout(repo: Path, stage: Path) -> tuple[Path, Path]:
    desktop = ("[Desktop Entry]\nType=Application\nName=Agent Bridge\n"
               f"Exec=/{LINUX_BIN.as_posix()}/{APP}\nIcon={DEB_PACKAGE}\n"
               "Terminal=false\nCategories=Development;Utility;\n")
    put(stage / f"usr/share/applications/{DEB_PACKAGE}.desktop", desktop.encode())
    for size, filename in ((32, "32x32.png"), (128, "128x128.png"), (256, "128x128@2x.png")):
        put(stage / f"usr/share/icons/hicolor/{size}x{size}/apps/{DEB_PACKAGE}.png",
            png_icon(repo, size, filename))
    return stage / LINUX_BIN, stage / LINUX_DOC


def stage_unix_cua(repo: Path, source: Path, binaries: Path, docs: Path, target: str) -> Path:
    if target not in ("x86_64-unknown-linux-gnu", "aarch64-apple-darwin"):
        raise ValueError("unsupported Unix Cua target")
    for relative, (data, mode) in COMMON.cua_payload(repo, source, target, CUA_NOTICES).items():
        if relative.startswith("cua-runtime/"):
            put(binaries / relative, data, mode)
        else:
            put(docs / "cua" / Path(relative).name, data, mode)
    driver = binaries / CUA_RUNTIME
    if target.endswith("darwin"):
        run("/usr/bin/codesign", "--verify", "--strict", driver)
    return driver


def linux_dependencies(temp: Path, binaries: Path, cua: Path | None = None) -> str:
    # Ask dpkg about the actual linked ELF images, rather than maintaining a
    # duplicate list of GTK/WebKit/glibc SONAMEs. AppIndicator is dlopen'ed.
    control = (f"Source: {DEB_PACKAGE}\nSection: devel\nPriority: optional\n"
               "Maintainer: Agent Bridge contributors\n\n"
               f"Package: {DEB_PACKAGE}\nArchitecture: amd64\nDescription: Agent Bridge desktop\n")
    put(temp / "debian/control", control.encode())
    inputs = [binaries / APP, binaries / CLI] + ([cua] if cua else [])
    for binary in inputs:
        dynamic = text("readelf", "-d", binary)
        if re.search(r"\((?:RPATH|RUNPATH)\)", dynamic) or re.search(r"\(NEEDED\).*\[[^\]]*/", dynamic):
            raise ValueError("ELF carries a nonportable dynamic-library search path")
    dep_env = {"PATH": "/usr/bin:/bin", "LANG": "C", "HOME": str(Path.home())}
    output = text("dpkg-shlibdeps", "-O", "-l/usr/lib/x86_64-linux-gnu",
                  *(f"-e{binary}" for binary in inputs), cwd=temp, env=dep_env)
    match = re.fullmatch(r"shlibs:Depends=([^\r\n]+)\n?", output)
    if not match:
        raise ValueError("dpkg-shlibdeps did not produce one dependency field")
    depends = match.group(1)
    for package in ("libayatana-appindicator3-1", "libwebkit2gtk-4.1-0"):
        status = text("dpkg-query", "-W", "-f=${Status}\\n", package).strip()
        if status != "install ok installed":
            raise ValueError(f"required runtime package is not installed: {package}")
        if not re.search(rf"(?:^|,\s*){re.escape(package)}(?:\s*\(|,|$)", depends):
            depends += ", " + package
    return depends


def mac_sign(app: Path, binaries: Path) -> None:
    for binary in (binaries / APP, binaries / CLI):
        linked = text("/usr/bin/otool", "-L", binary).splitlines()[1:]
        if not linked or any(not line.strip().startswith(("/System/Library/", "/usr/lib/"))
                             for line in linked):
            raise ValueError("Mach-O depends on a non-system library; do not ship build-host dylibs")
    # Native arm64 execution requires a valid code signature. Ad-hoc signing
    # is deliberately not a Developer ID signature or notarization.
    run("/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", binaries / CLI)
    run("/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", app)
    run("/usr/bin/codesign", "--verify", "--deep", "--strict", app)


def smoke_env(temp: Path) -> dict[str, str]:
    # No inherited OAuth, provider, proxy, desktop-control or sandbox override
    # variables. A fresh real login account is also required on macOS (WebKit
    # and Foundation may use the account home independently of $HOME).
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C",
           "HOME": str(temp / "home"), "TMPDIR": str(temp / "tmp")}
    for key in ("DATA", "CONFIG", "CACHE", "STATE", "RUNTIME"):
        env[f"XDG_{key}_HOME" if key != "RUNTIME" else "XDG_RUNTIME_DIR"] = str(temp / key.lower())
    for key, value in env.items():
        if key not in ("PATH", "LANG"):
            Path(value).mkdir(mode=0o700, parents=True)
    env["CFFIXED_USER_HOME"] = env["HOME"]
    return env


def terminate(process: subprocess.Popen, group: bool = False) -> None:
    def send(sig):
        try:
            if group:
                os.killpg(process.pid, sig)
            elif process.poll() is None:
                process.send_signal(sig)
        except ProcessLookupError:
            pass
    send(signal.SIGTERM)
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    # Also reap an owned process group when its leader has already exited.
    send(signal.SIGKILL)
    process.wait(timeout=5)


def linux_window(pid: int) -> dict | None:
    try:
        clients = text("xprop", "-root", "_NET_CLIENT_LIST", timeout=3)
    except subprocess.CalledProcessError:
        return None
    if not clients.startswith("_NET_CLIENT_LIST(WINDOW):"):
        return None
    for window in re.findall(r"0x[0-9a-fA-F]+", clients):
        try:
            properties = text("xprop", "-id", window, "_NET_WM_PID", "_NET_WM_NAME", "WM_NAME", timeout=3)
            title = re.search(r'^(_NET_WM_NAME|WM_NAME)\((UTF8_STRING|STRING)\) = "Agent Bridge"$', properties, re.M)
            if (re.search(rf"^_NET_WM_PID\(CARDINAL\) = {pid}$", properties, re.M)
                    and title
                    and "Map State: IsViewable" in text("xwininfo", "-id", window, timeout=3)):
                return {"window_id": window, "owner_pid": pid, "title": TITLE,
                        "title_property": title.group(1), "map_state": "IsViewable"}
        except subprocess.CalledProcessError:
            continue  # A transient window can disappear between X11 queries.
    return None


MAC_WINDOW = r'''
import CoreGraphics
import Foundation
let pid = Int(CommandLine.arguments[1])!
let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] ?? []
// No screen capture, title lookup, or permission request. Return only the
// observed metadata of windows belonging to the launched process.
let records = windows.compactMap { w -> [String: Any]? in
    guard let owner = w[kCGWindowOwnerPID as String] as? Int, owner == pid,
          let id = w[kCGWindowNumber as String] as? Int,
          let layer = w[kCGWindowLayer as String] as? Int,
          let onscreen = w[kCGWindowIsOnscreen as String] as? Bool,
          let bounds = w[kCGWindowBounds as String] as? [String: Any] else { return nil }
    return ["window_id": id, "owner_pid": owner, "layer": layer, "onscreen": onscreen, "bounds": bounds]
}
FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: records))
'''


def mac_window(pid: int, probe: Path) -> dict | None:
    # CoreGraphics reports window bounds in screen points, matching the Tauri
    # logical panel constraints. Window names may be redacted by macOS privacy.
    matches = []
    for window in json.loads(text(probe, pid, timeout=5)):
        if (window["owner_pid"] == pid and window["layer"] == 0 and window["onscreen"] is True
                and window["window_id"] > 0
                and 340 <= window["bounds"]["Width"] <= 420
                and 490 <= window["bounds"]["Height"] <= 680):
            matches.append(window)
    return matches[0] if len(matches) == 1 else None


def wait_window(binary: Path, probe, group: bool = False) -> dict:
    with subprocess.Popen([str(binary)], cwd=binary.parent, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          start_new_session=group) as process:
        try:
            deadline, previous = time.monotonic() + SMOKE_SECONDS, None
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError("unpacked GUI exited before window qualification")
                observed = probe(process.pid)
                if (observed and previous and observed["window_id"] == previous["window_id"]
                        and process.poll() is None):
                    return {"owner_pid": process.pid, "observations": [previous, observed]}
                previous = observed
                time.sleep(0.5)
            raise RuntimeError("no sustained visible Agent Bridge panel owned by unpacked GUI PID")
        finally:
            terminate(process, group)


def linux_probe(binary: Path) -> dict:
    # Invoked only inside our own Xvfb and private session bus. No keystrokes,
    # accessibility automation or interactions with the runner's real desktop.
    with subprocess.Popen(["openbox", "--sm-disable"], stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as wm:
        try:
            return wait_window(binary, linux_window)
        finally:
            terminate(wm)


def companion_version(binary: Path, version: str, env: dict[str, str], name: str = CLI) -> dict:
    # Invoke the exact extracted companion, never a PATH lookup or build-tree CLI.
    expected = f"{name} {version}\n".encode("ascii")
    result = run(binary, "--version", cwd=binary.parent, env=env, stdin=subprocess.DEVNULL,
                 capture_output=True, timeout=CLI_VERSION_SECONDS)
    if result.stdout != expected:
        raise ValueError(f"extracted {name} --version differs from the expected package identity")
    return {"result": "pass", "method": "extracted companion --version", "exit_code": result.returncode,
            "stdout": result.stdout.decode("ascii"), "binary_sha256": COMMON.sha256_file(binary)}


def qualify(temp: Path, binary: Path, companion: Path, version: str, mac: bool) -> dict:
    env = smoke_env(temp)
    cli = companion_version(companion, version, env)
    # D-Bus/AT-SPI can write diagnostics to the session's stdout. Only the
    # observer writes the receipt, exclusively, in a fresh private directory.
    receipt = Path(tempfile.mkdtemp(prefix="window-proof-", dir=temp)) / "observation.json"
    if mac:
        source, probe = temp / "window.swift", temp / "window-probe"
        put(source, MAC_WINDOW.encode())
        run("/usr/bin/swiftc", source, "-o", probe, timeout=120)
        # Pass only the sanitized environment to the app and observation helper.
        # CGWindowListCopyWindowInfo never requests Screen Recording permission.
        command = [sys.executable, str(Path(__file__).resolve()), "--_mac-window", str(binary), str(probe), str(receipt)]
        method = "CoreGraphics onscreen normal-layer panel bounds and owner PID (two observations)"
    else:
        command = ["xvfb-run", "-a", "-s", "-screen 0 1280x800x24 -nolisten tcp",
                   "dbus-run-session", "--", sys.executable, str(Path(__file__).resolve()),
                   "--_linux-window", str(binary), str(receipt)]
        env["GDK_BACKEND"] = "x11"
        method = "X11 visible exact window title and owner PID (two observations)"
    with subprocess.Popen(command, env=env, cwd=temp, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          start_new_session=True) as runner:
        try:
            if runner.wait(timeout=SMOKE_SECONDS + 30) != 0:
                raise RuntimeError("GUI smoke failed; no package will be published")
        finally:
            terminate(runner, group=True)
    proof = json.loads(COMMON.require_regular_file(receipt, "GUI observation", COMMON.MAX_TEXT_FILE_BYTES))
    pid = proof.get("owner_pid") if isinstance(proof, dict) else None
    observations = proof.get("observations") if isinstance(proof, dict) else None
    if (type(pid) is not int or pid <= 0 or not isinstance(observations, list) or len(observations) != 2
            or not all(isinstance(item, dict) and item.get("owner_pid") == pid and item.get("window_id")
                       for item in observations)
            or observations[0]["window_id"] != observations[1]["window_id"]):
        raise ValueError("invalid GUI observation receipt")
    return {"result": "pass", "method": method, "proof": proof, "companion": cli,
            "fresh_environment": True,
            "session": "dedicated macOS GUI login" if mac else "private Xvfb and D-Bus",
            "binary_sha256": COMMON.sha256_file(binary), "os": platform.platform()}


def standalone_cli(archive, binary, binary_sha, docs, files, index, roots, cua=None):
    """Reuse the qualified companion, including the macOS ad-hoc signature."""
    prefix = RES.relative_path(archive.name.removesuffix(".tar.gz"))
    data = binary.read_bytes()
    if COMMON.sha256_bytes(data) != binary_sha:
        raise ValueError("qualified companion changed")
    manifest = {**index, "binary": {**index["binary"], "sha256": binary_sha}}
    if cua:
        manifest["cua_runtime"] = {path: COMMON.sha256_bytes(data) for path, (data, _) in cua.items()}
    payload = {**files, "notices/index.json": (json.dumps(manifest, indent=2) + "\n").encode()}
    for crate in index["packages"]:
        for notice in crate["notices"]:
            path = RES.relative_path(notice["packaged"])
            if not path.startswith(DESKTOP.INSPECTOR_NOTICE_ROOT + "/"):
                raise ValueError("unexpected companion notice path")
            if path not in payload:
                payload[path] = (docs / path).read_bytes()
            if COMMON.sha256_bytes(payload[path]) != notice["sha256"]:
                raise ValueError("companion notice changed")
    entries = [COMMON.ArchiveEntry(f"{prefix}/{CLI}", data, 0o755)]
    entries.extend(COMMON.ArchiveEntry(f"{prefix}/{path}", content, 0o644)
                   for path, content in sorted(payload.items()))
    entries.extend(COMMON.ArchiveEntry(f"{prefix}/{path}", content, mode)
                   for path, (content, mode) in sorted((cua or {}).items()))
    COMMON.assert_no_private_content(((e.arcname, e.data) for e in entries), roots)
    COMMON.write_targz_archive(archive, entries)
    compressed = archive.read_bytes()
    digest = COMMON.sha256_bytes(compressed)
    with COMMON.open_cli_archive(compressed) as tar:
        for member, entry in itertools.zip_longest(tar, entries):
            if (member is None or entry is None or member.type != tarfile.REGTYPE
                    or member.name != entry.arcname or member.mode != entry.mode
                    or member.size != len(entry.data) or (stream := tar.extractfile(member)) is None
                    or stream.read() != entry.data):
                raise ValueError("CLI archive round-trip differs from qualified payload")
    return {"archive": archive.name, "sha256": digest, "binary_sha256": binary_sha}


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--rust-stdlib-notice")
    parser.add_argument("--linux-cua-dir", type=Path, help="Pinned Linux x64 Cua runtime input.")
    parser.add_argument("--mac-cua-dir", type=Path, help="Pinned macOS arm64 Cua runtime input.")
    parser.add_argument("--standalone-cli", action="store_true",
                        help="Also package the qualified CLI companion as a standalone .tar.gz.")
    parser.add_argument("--release-channel", choices=COMMON.RELEASE_CHANNELS, default="development",
                        help="Compile both binaries for this channel; stable is a candidate, not a signed release.")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    target = host_target()
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        raise ValueError("qualification requires an ordinary disposable runner user, never root")
    mac = target.endswith("darwin")
    cua_dir = args.mac_cua_dir if mac else args.linux_cua_dir
    if (args.linux_cua_dir if mac else args.mac_cua_dir) is not None:
        raise ValueError("Cua input does not match the host target")
    if cua_dir is None and args.release_channel == "stable":
        raise ValueError("stable Unix packaging requires the qualified Cua runtime")
    if cua_dir is not None and not cua_dir.is_absolute():
        raise ValueError("Cua staging requires an absolute input directory")
    if not args.out_dir.is_absolute() or args.out_dir.is_symlink() or args.repo.is_symlink():
        raise ValueError("use an absolute output directory and a plain repository directory")
    repo, output = args.repo.resolve(strict=True), args.out_dir.resolve(strict=True)
    RES.plain_root(repo)
    RES.plain_root(output)
    if output.is_relative_to(repo) or repo.is_relative_to(output):
        raise ValueError("output must be outside the checkout, not an ancestor of it")
    if Path(__file__).resolve() != repo / "scripts/rust/package-desktop-unix.py":
        raise ValueError("run the packager from the selected release checkout")
    if Path(text("git", "-C", repo, "rev-parse", "--show-toplevel").strip()).resolve() != repo:
        raise ValueError("--repo must be the Git checkout root")
    source = DESKTOP.git_identity(repo)
    # A sparse/assume-unchanged checkout can hide modifications from status.
    tracked = run("git", "-C", repo, "ls-files", "-v", "-z", capture_output=True).stdout
    if any(item[:2] != b"H " for item in tracked.split(b"\0") if item):
        raise ValueError("release requires ordinary tracked files, no sparse or assume-unchanged entries")
    os.chdir(repo)  # Cargo configuration and Rust toolchain selection are repo-relative.
    cargo, rustc, env = COMMON.configured_tools()
    env["CARGO_NET_OFFLINE"] = "true"
    compiler, sysroot = COMMON.rustc_identity(rustc, env)
    if compiler["host"] != target:
        raise ValueError("cross compilation and Rosetta are not admitted")
    embedded = frontend_sources(repo, env)
    embedded_hashes = {path: COMMON.sha256_file(path) for path in embedded}
    core_schema = DESKTOP.release_core_schema(repo, source["commit"])
    app_manifest, cli_manifest = repo / "app/src-tauri/Cargo.toml", repo / "Cargo.toml"
    for manifest in (app_manifest, cli_manifest):
        RES.plain_root(manifest.parent)
        RES.plain(manifest, False)
        RES.plain(manifest.with_name("Cargo.lock"), False)
    work, app_id, version = COMMON.cargo_workspace_package(app_manifest, cargo, env, APP)
    cli_work, cli_id, cli_version = COMMON.cargo_workspace_package(cli_manifest, cargo, env, CLI)
    if (work, cli_work, cli_version) != (app_manifest.parent, repo, version) or not VERSION.fullmatch(version):
        raise ValueError("desktop/companion workspace or release version mismatch")
    name = f"{DEB_PACKAGE}-{version}-{target}-{source['commit'][:12]}"
    if args.release_channel == "development":
        name += "-development-candidate"
    destination = output / name
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("release destination exists")
    root_files = {filename: COMMON.require_regular_file(repo / filename, filename, COMMON.MAX_TEXT_FILE_BYTES)
                  for filename in ("LICENSE", "NOTICE")}
    root_files.update(COMMON.readme_files(repo))
    if b"Apache License" not in root_files["LICENSE"] or b"Version 2.0" not in root_files["LICENSE"]:
        raise ValueError("unexpected project license")
    stdlib, stdlib_source = COMMON.runtime_notice(sysroot, args.rust_stdlib_notice)
    flags = env.get("CARGO_ENCODED_RUSTFLAGS", "").split(chr(31)) if env.get("CARGO_ENCODED_RUSTFLAGS") else env.get("RUSTFLAGS", "").split()
    COMMON.remap_source_root(flags, repo, target, "agent-bridge")
    env["CARGO_ENCODED_RUSTFLAGS"] = chr(31).join(flags)
    old_umask = os.umask(0o022)
    try:
        with tempfile.TemporaryDirectory(prefix=".ab-desktop-unix-", dir=output) as temporary:
            temp = Path(temporary)
            stage, unpack, publish = (temp / item for item in ("stage", "unpacked", "publish"))
            for path in (stage, unpack, publish):
                path.mkdir()
            cua = None
            if mac:
                app, binaries, docs = mac_layout(repo, stage, version)
            else:
                binaries, docs = linux_layout(repo, stage)
            env.pop("AGENT_BRIDGE_CUA_MAC_ARM64_SHA256", None)
            if cua_dir is not None:
                cua = stage_unix_cua(repo, cua_dir, binaries, docs, target)
                cua_sha = COMMON.require_regular_file(repo / (CUA_MAC_PIN if mac else CUA_LINUX_PIN),
                                                       "Cua pin", 66).decode("ascii").strip()
                if COMMON.sha256_file(cua) != cua_sha:
                    raise ValueError("staged Cua driver differs from its pin")
                if mac:
                    env["AGENT_BRIDGE_CUA_MAC_ARM64_SHA256"] = cua_sha
            for filename, data in root_files.items():
                put(docs / filename, data)
            put(docs / COMMON.RUST_STDLIB_NOTICE_ARCNAME, stdlib)
            build = {"profile": "release", "locked": True, "offline": True, "target": target,
                     "release_channel": args.release_channel, "rustc": compiler}
            identities = {}
            for package, manifest, package_id, notice_root in (
                    (APP, app_manifest, app_id, docs),
                    (CLI, cli_manifest, cli_id, docs / DESKTOP.INSPECTOR_NOTICE_ROOT)):
                index = notices(repo, manifest, package, version, target, temp, notice_root, env,
                                root_files["NOTICE"].decode("utf-8"))
                artifact = COMMON.cargo_build_artifact(manifest, target, cargo, env, package_id,
                                                       temp / (package + "-target"), False, package,
                                                       release_channel=build["release_channel"])
                binary_name, data = COMMON.verify_binary(artifact, target, package)
                put(binaries / binary_name, data, 0o755)
                identities[package] = {"cargo_sha256": COMMON.sha256_bytes(data)}
                if package == CLI:
                    for crate in index["packages"]:
                        for notice in crate["notices"]:
                            notice["packaged"] = f"{DESKTOP.INSPECTOR_NOTICE_ROOT}/{notice['packaged']}"
                index.update({"build": build, "binary": {"name": binary_name, **identities[package]},
                              "rust_stdlib_notice": {"packaged": COMMON.RUST_STDLIB_NOTICE_ARCNAME,
                                                     "sha256": COMMON.sha256_bytes(stdlib),
                                                     "size": len(stdlib), "resolution": stdlib_source}})
                index_path = docs / ("notices/index.json" if package == APP else
                                     f"{DESKTOP.INSPECTOR_NOTICE_ROOT}/index.json")
                index_path.parent.mkdir(parents=True, exist_ok=True)
                DESKTOP.write_json(index_path, index)
                if package == CLI:
                    cli_index = index
            if mac:
                put(docs / "SYSTEM-RUNTIMES.txt", b"Apple system frameworks (including WebKit) are supplied by macOS, not redistributed.\n")
                mac_sign(app, binaries)
                archive = publish / (name + ".zip")
            else:
                depends = linux_dependencies(temp, binaries, cua)
                put(docs / "copyright", root_files["NOTICE"] + b"\n\n" + root_files["LICENSE"] +
                    b"\nThird-party license texts and source notices are in notices/.\n")
                put(docs / "SYSTEM-RUNTIMES.txt", ("Shared libraries are supplied by Ubuntu, not redistributed.\n"
                                                   f"Depends: {depends}\n").encode())
                deb_version = version.replace("-", "~", 1)
                put(stage / "DEBIAN/control", (f"Package: {DEB_PACKAGE}\nVersion: {deb_version}\n"
                    "Architecture: amd64\nSection: devel\nPriority: optional\n"
                    "Maintainer: Agent Bridge contributors\n"
                    f"Depends: {depends}\nDescription: Agent Bridge native desktop control panel\n").encode())
                archive = publish / (name + ".deb")
            records = snapshot(stage)
            roots = [Path.home(), repo, output, temp, sysroot,
                     Path(env.get("CARGO_HOME", Path.home() / ".cargo"))]
            if cua_dir is not None:
                roots.append(cua_dir.resolve())
            COMMON.assert_no_private_content(itertools.chain(
                ((name, (stage / name).read_bytes()) for name in records),
                (("embedded " + path.name, path.read_bytes()) for path in embedded)), roots)
            if mac:
                COMMON.write_zip_archive(archive, [COMMON.ArchiveEntry(name, (stage / name).read_bytes(), mode)
                                                    for name, (mode, _, _) in records.items()])
                run("/usr/bin/ditto", "-x", "-k", archive, unpack)
            else:
                run("dpkg-deb", "--root-owner-group", "--build", stage, archive)
                run("dpkg-deb", "--raw-extract", archive, unpack)
            archive_sha = COMMON.sha256_file(archive)
            if snapshot(unpack) != records or snapshot(stage) != records:
                raise ValueError("archive round-trip differs from staged payload")
            binary_rel = binaries.relative_to(stage)
            if mac:
                run("/usr/bin/codesign", "--verify", "--deep", "--strict", unpack / app.name)
            for package in (APP, CLI):
                path = unpack / binary_rel / package
                COMMON.verify_binary(path, target, package)
                identities[package].update({"path": (binary_rel / package).as_posix(),
                                            "packaged_sha256": COMMON.sha256_file(path)})
                if not mac and identities[package]["cargo_sha256"] != identities[package]["packaged_sha256"]:
                    raise ValueError("ELF artifact bytes changed during packaging")
            smoke = qualify(temp / "smoke", unpack / binary_rel / APP, unpack / binary_rel / CLI,
                            version, mac)
            components = {"windows_automation": "not included or qualified"}
            cua_entries = {}
            if cua is not None:
                driver = unpack / cua.relative_to(stage)
                _, data = COMMON.verify_binary(driver, target, CUA_RUNTIME.name)
                if COMMON.sha256_bytes(data) != cua_sha:
                    raise ValueError("Cua driver changed during packaging or signing")
                cua_env = smoke_env(temp / "cua-smoke") | {"DO_NOT_TRACK": "1", "CUA_DRIVER_RS_TELEMETRY_ENABLED": "false"}
                smoke["cua"] = companion_version(driver, RES.CUA_DRIVER_VERSION, cua_env, CUA_RUNTIME.name)
                if smoke["cua"]["binary_sha256"] != cua_sha:
                    raise ValueError("Cua version probe used different bytes")
                cua_entries[CUA_RUNTIME.as_posix()] = (data, 0o755)
                for notice, pin in CUA_NOTICES.items():
                    data = (unpack / docs.relative_to(stage) / "cua" / notice).read_bytes()
                    if COMMON.sha256_bytes(data) != pin:
                        raise ValueError("Cua notices changed during packaging")
                    cua_entries["notices/cua/" + notice] = (data, 0o644)
                components["cua"] = {"target": target, "sha256": cua_sha}
            extra = {}
            if args.standalone_cli:
                cli_archive = publish / (name.replace(DEB_PACKAGE, CLI, 1) + ".tar.gz")
                extra["standalone_cli"] = standalone_cli(
                    cli_archive, unpack / binary_rel / CLI, identities[CLI]["packaged_sha256"],
                    unpack / docs.relative_to(stage), {**root_files, COMMON.RUST_STDLIB_NOTICE_ARCNAME: stdlib},
                    cli_index, roots, cua_entries)
            if (snapshot(unpack) != records or COMMON.sha256_file(archive) != archive_sha
                    or args.standalone_cli and COMMON.sha256_file(cli_archive) != extra["standalone_cli"]["sha256"]
                    or snapshot(stage) != records or DESKTOP.git_identity(repo) != source
                    or COMMON.rustc_identity(rustc, env) != (compiler, sysroot)
                    or DESKTOP.release_core_schema(repo, source["commit"]) != core_schema
                    or {path: COMMON.sha256_file(path) for path in frontend_sources(repo, env)} != embedded_hashes
                    or smoke["binary_sha256"] != identities[APP]["packaged_sha256"]
                    or smoke["companion"]["binary_sha256"] != identities[CLI]["packaged_sha256"]):
                raise ValueError("source, compiler or qualified payload changed before publication")
            receipt = {"schema": 1, "status": "packaged", "source": source, "version": version,
                       "core_schema_version": core_schema, "build": build, "binaries": identities,
                       "archive": archive.name, "sha256": archive_sha, "smoke": smoke, **extra,
                       "release_status": "candidate",
                       "distribution": "ad-hoc signed, not notarized" if mac else "unsigned local Debian package",
                       "components": components,
                       "files": [{"path": name, "mode": oct(mode), "bytes": size, "sha256": sha}
                                 for name, (mode, size, sha) in records.items()]}
            DESKTOP.write_json(publish / "receipt.json", receipt)
            COMMON.assert_no_private_content([("receipt.json", (publish / "receipt.json").read_bytes())], roots)
            DESKTOP.publish_stage(publish, destination)
    finally:
        os.umask(old_umask)
    print(json.dumps({"status": "packaged", "archive": str(destination / archive.name),
                      "receipt": str(destination / "receipt.json"), "sha256": archive_sha, **extra,
                      "source": source, "version": version, "target": target,
                      "release_channel": args.release_channel, "release_status": "candidate"}, indent=2))
    return 0


if __name__ == "__main__":
    try:
        # Private child modes only observe the exact binary handed to them by
        # qualify(); they cannot build, sign or publish anything.
        if len(sys.argv) == 4 and sys.argv[1] == "--_linux-window":
            DESKTOP.write_json(Path(sys.argv[3]), linux_probe(Path(sys.argv[2])))
        elif len(sys.argv) == 5 and sys.argv[1] == "--_mac-window":
            DESKTOP.write_json(Path(sys.argv[4]),
                               wait_window(Path(sys.argv[2]), lambda pid: mac_window(pid, Path(sys.argv[3]))))
        else:
            raise SystemExit(main(sys.argv[1:]))
    except Exception as error:
        print(json.dumps({"status": "error", "detail": str(error)}), file=sys.stderr)
        raise SystemExit(1)
