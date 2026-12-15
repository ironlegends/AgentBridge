#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise the actual panel controls in a disposable native WebView on Unix CI."""
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import subprocess
import sys
import tempfile
import time


def open_port(port):
    with socket.socket() as sock:
        return sock.connect_ex(("127.0.0.1", port)) == 0


def qualify(work, archives):
    package = runpy.run_path(str(Path(__file__).with_name("package-desktop-unix.py")))
    mac = sys.platform == "darwin"
    archive, = archives.glob("*/*.zip" if mac else "*/*.deb")
    extracted = work / "package"
    if mac:
        subprocess.run(["ditto", "-x", "-k", archive, extracted], check=True)
        cli = extracted / "Agent Bridge.app/Contents/MacOS/agent-bridge"
    else:
        subprocess.run(["dpkg-deb", "-x", archive, extracted], check=True)
        cli = extracted / package["LINUX_BIN"] / "agent-bridge"

    ui = shutil.copytree("app/ui", work / "ui")
    with (ui / "app.js").open("a", encoding="utf-8") as app_js:
        app_js.write("\n;" + Path("app/tests/unix-panel-probe.js").read_text(encoding="utf-8"))
    build_env = dict(os.environ, TAURI_CONFIG=json.dumps({"build": {"frontendDist": str(ui)}}))
    subprocess.run(["cargo", "build", "--locked", "--offline", "--manifest-path",
                    "app/src-tauri/Cargo.toml", "--bin", package["APP"]], env=build_env, check=True)
    panel = Path(os.environ["CARGO_TARGET_DIR"]) / "debug" / package["APP"]
    env = package["smoke_env"](work / "environment")
    if not mac:
        for key in ("DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "XAUTHORITY"):
            if key in os.environ:
                env[key] = os.environ[key]
        env["GDK_BACKEND"] = "x11"

    # These two ports belong only to the disposable runner.
    with socket.socket() as gateway, socket.socket() as control:
        for sock in (gateway, control):
            sock.bind(("127.0.0.1", 0))
        port, ui_port = gateway.getsockname()[1], control.getsockname()[1]
    def workstation(root, issuer):
        for name in ("project", "db", "oauth", "missions", "settings", "lifecycle"):
            (root / name).mkdir(mode=0o700)
        db = root / "db/missions.sqlite"
        subprocess.run([cli, "db", "init", db], check=True, env=env, stdout=subprocess.DEVNULL)
        subprocess.run([cli, "settings", "init", root / "settings"], check=True, env=env, stdout=subprocess.DEVNULL)
        return ["gemini", "workstation", str(db), str(root / "oauth"), issuer, str(port),
                "--project", str(root / "project"), "--profile", "workspace-write", "--missions-state",
                str(root / "missions"), "--missions-origin", "https://missions.example.invalid",
                "--settings-dir", str(root / "settings"), "--lifecycle-dir", str(root / "lifecycle")]

    dcr = "https://workspace.example.invalid"
    args = workstation(work, dcr)
    config = work / "workstation-app.json"
    config.write_text(json.dumps({"version": 1, "arguments": args}), encoding="utf-8")

    data = (Path(env["HOME"]) / "Library/Application Support/AgentBridge" if mac
            else Path(env["XDG_DATA_HOME"]) / "agent-bridge")
    data.mkdir(parents=True, exist_ok=True)
    preferences = data / "panel-settings.json"

    def exercise(owned):
        before = json.loads(preferences.read_text())["theme"] if preferences.exists() else "system"
        expected = "light" if before == "dark" else "dark"
        command = [panel, "--config", config] if owned else [panel]
        with subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as app:
            try:
                _, events = app.communicate(timeout=60)
            finally:
                package["terminate"](app)
        if not preferences.exists() or json.loads(preferences.read_text())["theme"] != expected:
            raise RuntimeError("panel quit before the WebView confirmed the new profile")
        lines = [line.split()[1:] for line in events.splitlines()]
        marker = f"pid={app.pid}".encode()
        if (app.returncode or [marker, b"quit-clean"] not in lines
                or ([marker, b"native-started"] in lines) != owned or open_port(port) == owned):
            raise RuntimeError(f"unexpected panel Quit or gateway lifetime (owned={owned})")

    exercise(True)
    exercise(True)  # Relaunch with the same database, ports and OAuth state.

    # A pinned issuer needs its own origin and fresh state. Starting the
    # real panel also checks SQLite ownership and the assembled tool digest.
    cimd = work / "pinned"
    cimd.mkdir(mode=0o700)
    pinned = workstation(cimd, "https://pinned.example.invalid")
    (cimd / "private").mkdir(mode=0o700)
    settings = cimd / "settings"
    bounds = ["--project", cimd / "project"]
    for directory in ("db", "oauth", "missions", "lifecycle"):
        bounds.extend(["--protected-root", cimd / directory])
    subprocess.run([cli, "manifest", "generate", settings, "--portable", "--private-root",
                    cimd / "private", "--file-scope", "workspace", *bounds],
                   check=True, env=env, stdout=subprocess.DEVNULL)
    checked = subprocess.run([cli, "manifest", "check", settings, *bounds],
                             check=True, env=env, stdout=subprocess.PIPE)
    manifest = json.loads(checked.stdout)
    if (manifest["catalogue"], manifest["catalogue_edition"], manifest["catalogue_verification"]) != (
        "portable", "restricted-code-mode", "verified"
    ):
        raise RuntimeError("unexpected portable manifest")
    pinned.extend(["--unified-v1", "--cimd-separate-from", dcr, "--cimd-client",
                   "https://client.example.invalid/oauth/client.json", "https://client.example.invalid/callback"])
    config.write_text(json.dumps({"version": 1, "arguments": pinned}), encoding="utf-8")
    exercise(True)
    exercise(True)
    print("Packaged CLI manifest, portable CIMD owner, profile change and restart passed.")

    log = work / "workstation.log"
    (data / "operator-connection.json").write_text(json.dumps({
        "version": 1, "controlPort": ui_port, "gatewayPort": port, "stdoutLog": str(log),
    }), encoding="utf-8")
    with log.open("xb") as output:
        service = subprocess.Popen([cli, *args, "--ui-port", str(ui_port)], env=env, stdout=output)
        try:
            deadline = time.monotonic() + 30
            while not open_port(ui_port):
                if service.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("attached workstation did not start")
                time.sleep(0.1)
            exercise(False)
            if service.poll() is not None:
                raise RuntimeError("attached workstation exited with its panel")
        finally:
            package["terminate"](service)
    print("WebView profile change, owned Quit, relaunch and attached Quit passed.")


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix=".agent-bridge-panel-", dir=Path.home()) as scratch:
        qualify(Path(scratch).resolve(), Path(sys.argv[1]))
