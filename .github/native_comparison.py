"""Temporary hosted measurement only. The checked-out packagers are unchanged."""
import hashlib
import json
import os
import platform
import runpy
import shutil
import statistics
import subprocess as sp
import sys
import tarfile
import tempfile
import threading
import time
import zipfile
from pathlib import Path

BASE = "3c4da75404e8e6791dbfdd01af4b15a1dca42158"
RNG = "7fc3a1e0c09002302c4d2da82651e668057a8bad"
BINDINGS = "bae288843feed4be68985c9e351e2776a634401a"
REPO = Path.cwd()
APP = "agent-bridge-desktop-app"
CLI = "agent-bridge"
WIN = os.name == "nt"
LINKERS = {"link", "ld", "ld.lld", "lld", "lld-link", "rust-lld", "ld64", "ld-prime", "ld-classic"}


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def git(*args):
    return sp.check_output(["git", *args]).decode().strip()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def emit(kind, **values):
    print("AB_METRIC", json.dumps({"kind": kind, "os": platform.system(), **values}, sort_keys=True), flush=True)


if WIN:
    import ctypes as c
    from ctypes import wintypes as w

    class Entry(c.Structure):
        _fields_ = [(k, w.DWORD) for k in ("size", "usage", "pid")] + [
            ("heap", c.c_size_t), ("module", w.DWORD), ("threads", w.DWORD),
            ("parent", w.DWORD), ("priority", w.LONG), ("flags", w.DWORD), ("name", w.WCHAR * 260)]

    class Counters(c.Structure):
        _fields_ = [("cb", w.DWORD), ("faults", w.DWORD), ("peak", c.c_size_t),
                    ("rss", c.c_size_t), ("other", c.c_size_t * 6)]

    kernel = c.WinDLL("kernel32", use_last_error=True)
    kernel.CreateToolhelp32Snapshot.restype = kernel.OpenProcess.restype = w.HANDLE
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.Process32FirstW.argtypes = kernel.Process32NextW.argtypes = [w.HANDLE, c.POINTER(Entry)]
    kernel.K32GetProcessMemoryInfo.argtypes = [w.HANDLE, c.POINTER(Counters), w.DWORD]

    def snapshot():
        handle = kernel.CreateToolhelp32Snapshot(2, 0)
        if handle == w.HANDLE(-1).value:
            raise c.WinError(c.get_last_error())
        try:
            item = Entry(size=c.sizeof(Entry))
            more = kernel.Process32FirstW(handle, c.byref(item))
            while more:
                yield item.pid, item.parent, None, item.name.lower().removesuffix(".exe")
                more = kernel.Process32NextW(handle, c.byref(item))
        finally:
            kernel.CloseHandle(handle)

    def rss(pid):
        handle = kernel.OpenProcess(0x1000 | 0x10, False, pid)
        if not handle:
            return 0
        try:
            mem = Counters(cb=c.sizeof(Counters))
            if kernel.K32GetProcessMemoryInfo(handle, c.byref(mem), mem.cb):
                return mem.rss
            return 0
        finally:
            kernel.CloseHandle(handle)
else:
    def snapshot():
        for line in sp.check_output(["ps", "-axo", "pid=,ppid=,rss=,comm="], text=True, errors="replace").splitlines():
            fields = line.split(None, 3)
            if len(fields) == 4:
                pid, parent, kib, name = fields
                yield int(pid), int(parent), int(kib) * 1024, Path(name).name


def observe(pid):
    children = {}
    for child, parent, size, name in snapshot():
        if child != parent:
            children.setdefault(parent, []).append((child, size, name))
    stack, result = [pid], {}
    while stack:
        for child, size, name in children.get(stack.pop(), ()):
            if child not in result:
                result[child] = (name, rss(child) if WIN else size)
                stack.append(child)
    return result


def measure(command, env, case):
    start = last = time.perf_counter()
    peak = linked = samples = interval = 0
    runs = {}
    with sp.Popen(command, env=env) as job:
        while job.poll() is None:
            processes = observe(job.pid)
            now = time.perf_counter()
            delta = now - last
            last = now
            interval = max(interval, delta)
            samples += 1
            size = sum(size for name, size in processes.values())
            peak = max(peak, size)
            linking = any(name in LINKERS for name, size in processes.values())
            if linking:
                linked += delta
            for pid, (name, _) in processes.items():
                if name == "cargo":
                    row = runs.setdefault(pid, [now, 0, 0, 0])
                    row[1] += delta
                    row[2] += delta if linking else 0
                    row[3] = max(row[3], size)
            try:
                job.wait(timeout=0.12)
            except sp.TimeoutExpired:
                pass
    # Two large Cargo calls in order. Collapse concurrent rustup shims by start time.
    builds = []
    for t, elapsed, link, memory in sorted(runs.values()):
        if elapsed > 10 and (not builds or t - start >= builds[-1]["start_s"] + builds[-1]["wall_s"] - 1):
            builds.append(dict(start_s=round(t-start, 2), wall_s=round(elapsed, 2),
                               link_s=round(link, 2), peak_mib=round(memory / 2**20, 1)))
    emit("build", case=case, exit=job.returncode, wall_s=round(time.perf_counter()-start, 2),
         peak_mib=round(peak / 2**20, 1), link_s=round(linked, 2), cargo=builds,
         samples=samples, max_gap_s=round(interval, 3))
    require(job.returncode == 0 and peak > 0 and len(builds) == 2, "building or sampling failed")


def windows_diagnostic(out):
    # Public source has no qualified Windows resource bundles. This is never a release.
    sys.path.insert(0, str(REPO / "scripts/rust"))
    pack = runpy.run_path("scripts/rust/package-desktop.py")
    common = pack["COMMON"]
    target = pack["TARGET"]
    cargo, rustc, env = common.configured_tools()
    env["CARGO_NET_OFFLINE"] = "true"
    compiler, sysroot = common.rustc_identity(rustc, env)
    require(compiler["host"] == target, "not native MSVC")
    source = pack["git_identity"](REPO)
    schema = pack["release_core_schema"](REPO, source["commit"])
    frontend = pack["frontend_files"](REPO, env)
    stage = out / "binaries-only"
    stage.mkdir()
    flags = []
    common.remap_source_root(flags, REPO, target, "agent-bridge")
    env["CARGO_ENCODED_RUSTFLAGS"] = chr(31).join(flags)
    versions = set()
    for name, folder, verify in [(APP, REPO / "app/src-tauri", "verify_gui_image"),
                                 (CLI, REPO, "verify_core_inspector")]:
        manifest = folder / "Cargo.toml"
        root, package, version = common.cargo_workspace_package(manifest, cargo, env, name)
        require(root == folder, "unexpected workspace")
        versions.add(version)
        start = time.perf_counter()
        with tempfile.TemporaryDirectory(dir=out) as temp:
            artifact = common.cargo_build_artifact(manifest, target, cargo, env, package,
                                                   Path(temp) / "target", False, name,
                                                   out / (name + "-diagnostics"), release_channel="development")
            emit("msvc", case=out.name, package=name, seconds=round(time.perf_counter()-start, 2))
            filename, data = common.verify_binary(artifact, target, name)
        getattr(pack["resources"], verify)(data)
        (stage / filename).write_bytes(data)
        require(pack["git_identity"](REPO) == source and common.rustc_identity(rustc, env) == (compiler, sysroot)
                and schema == pack["release_core_schema"](REPO, source["commit"]), "identity changed")
    require(len(versions) == 1, "version mismatch")
    records = pack["stage_records"](stage)
    pack["assert_no_private_paths"](stage, records, [Path.home(), REPO, out, sysroot,
                                    Path(env.get("CARGO_HOME", Path.home() / ".cargo"))], frontend)
    archive = out / "binaries-only.zip"
    digest = pack["write_archive"](stage, archive, records)
    require(len(records) == 2 and sha(archive.read_bytes()) == digest, "diagnostic digest mismatch")
    with zipfile.ZipFile(archive) as z:
        require(len(z.namelist()) == 2, "invalid ZIP inventory")
        for row in records:
            data = z.read(stage.name + "/" + row["path"])
            require(len(data) == row["bytes"] and sha(data) == row["sha256"], "ZIP round trip failed")


def payload(out, commit):
    if WIN:
        stage = out / "binaries-only"
        archive = out / "binaries-only.zip"
        app, cli = stage / (APP + ".exe"), stage / (CLI + ".exe")
        return app.stat().st_size, cli, archive.stat().st_size, None
    receipt, = list(out.glob("*/receipt.json"))
    record = json.loads(receipt.read_bytes())
    require(record["status"] == "packaged" and record["source"]["commit"] == commit
            and record["build"]["release_channel"] == "development", "receipt mismatch")
    archive = receipt.parent / record["archive"]
    require(sha(archive.read_bytes()) == record["sha256"], "desktop archive identity")
    standalone = record["standalone_cli"]
    tar = receipt.parent / standalone["archive"]
    require(sha(tar.read_bytes()) == standalone["sha256"], "CLI archive identity")
    with tarfile.open(tar) as src:
        entry, = [m for m in src if m.isfile() and m.name.split("/")[1:] == [CLI]]
        data = src.extractfile(entry).read()
    require(sha(data) == standalone["binary_sha256"] == record["binaries"][CLI]["packaged_sha256"], "CLI identity")
    cli = out / CLI
    cli.write_bytes(data)
    cli.chmod(0o755)
    app = record["binaries"][APP]["path"]
    if sys.platform == "darwin":
        with zipfile.ZipFile(archive) as z:
            app_size = z.getinfo(app).file_size
        sp.run(["codesign", "--verify", "--strict", cli], check=True)
    else:
        # The packager already verified every extracted file. Read the one size we need.
        listing = sp.check_output(["dpkg-deb", "--contents", archive], text=True)
        size, = [int(row.split()[2]) for row in listing.splitlines() if row.endswith(" ./" + app)]
        app_size = size
    return app_size, cli, archive.stat().st_size, tar.stat().st_size


def runtime(cli, trial):
    db = cli.parent / f"disposable-{trial}.sqlite"
    sp.run([cli, "db", "init", db], stdout=sp.DEVNULL, check=True, timeout=45)
    clock = time.perf_counter_ns
    start = clock()
    with sp.Popen([cli, "stdio", db], stdin=sp.PIPE, stdout=sp.PIPE) as child:
        deadline = threading.Timer(75, child.kill)
        deadline.start()
        try:
            def send(method, number=None, params=None):
                packet = {"jsonrpc": "2.0", "method": method}
                if number is not None:
                    packet["id"] = number
                if params is not None:
                    packet["params"] = params
                data = json.dumps(packet).encode() + b"\n"
                begin = clock()
                child.stdin.write(data)
                child.stdin.flush()
                if number is not None:
                    while True:
                        raw = child.stdout.readline()
                        end = clock()
                        require(raw, "premature stdio close")
                        obj = json.loads(raw)
                        if obj.get("id") == number:
                            return obj["result"], (end-begin)/1000
            init, _ = send("initialize", 1, {"protocolVersion": "2025-03-26", "capabilities": {},
                                            "clientInfo": {"name": "perf-fixture", "version": "1"}})
            started = (clock()-start)/1000
            require(init["protocolVersion"], "invalid handshake")
            send("notifications/initialized")
            times, content = [], None
            for i in range(110):
                result, took = send("tools/list", 2+i)
                require(result["tools"] and (content is None or result == content), "catalogue changed")
                content = result
                if i >= 10:
                    times.append(took)
            child.stdin.close()
            require(child.wait(timeout=12) == 0, "stdio exit")
            require(min(times) > 0, "stdio samples below clock resolution")
            return started, times, sha(json.dumps(content, sort_keys=True).encode())
        finally:
            deadline.cancel()
            if child.poll() is None:
                child.kill()
                child.wait()


def bench_clients(clients):
    rows = {k: ([], []) for k in clients}
    fingerprints = set()
    for trial in range(8):
        order = list(clients)
        if trial % 4 in (1, 2):
            order.reverse()
        for case in order:
            startup, times, fingerprint = runtime(clients[case], trial)
            fingerprints.add(fingerprint)
            rows[case][0].append(startup)
            rows[case][1].extend(times)
    for case, (start, times) in rows.items():
        emit("stdio", case=case, handshake_us=[round(t, 1) for t in start],
             samples=len(times), p50_us=round(statistics.median(times), 1), p95_us=round(sorted(times)[len(times)*95//100-1], 1),
             medians_us=[round(statistics.median(times[i:i+100]), 1) for i in range(0, len(times), 100)])
    require(len(fingerprints) == 1, "different catalogues across builds")


def main():
    manifest = "app/src-tauri/Cargo.toml"
    require(git("rev-parse", "HEAD") == os.environ["GITHUB_SHA"], "checkout mismatch")
    require(git("rev-parse", RNG + "^^") == BASE and git("rev-parse", BINDINGS + "^") == RNG, "experiment ancestry")
    locks = {"Cargo.lock", "app/src-tauri/Cargo.lock"}
    require(set(git("diff", "--name-only", BASE, BINDINGS).splitlines()) == locks, "bindings scope")
    require(set(git("diff", "--name-only", BASE, RNG).splitlines()) == locks | {
        "rust/missions/Cargo.toml", "rust/missions/src/store.rs", "rust/missions/src/operator.rs"}, "entropy scope")
    require(not any(k.startswith("CARGO_PROFILE_RELEASE_") or k in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")
                    for k, v in os.environ.items() if v), "inherited build flags")
    git("switch", "--detach", BASE)
    sp.run(["rustc", "-vV"], check=True)
    sp.run(["rustup", "component", "add", "rust-docs"], check=True)
    for file in ["Cargo.toml", manifest]:
        sp.run(["cargo", "fetch", "--locked", "--manifest-path", file], check=True)
    test = "test_package_desktop.py" if WIN else "test_package_desktop_unix.py"
    sp.run([sys.executable, "scripts/rust/" + test, "-v"], check=True)
    if sys.platform == "darwin":
        sp.run(["launchctl", "print", f"gui/{os.getuid()}"], check=True, stdout=sp.DEVNULL)
    print("clock", time.get_clock_info("perf_counter"), flush=True)
    require(time.get_clock_info("perf_counter").resolution <= 1e-6, "clock resolution")
    clients = {}
    cases = [("base", BASE), ("rng", RNG), ("thin", BASE)]
    if WIN:
        cases.insert(2, ("bindings", BINDINGS))
    if sys.platform == "darwin":
        cases.reverse()
    with tempfile.TemporaryDirectory(prefix="comparison-", dir=os.environ["RUNNER_TEMP"]) as scratch:
        for case, commit in cases:
            git("switch", "--detach", commit)
            require(git("rev-parse", "HEAD") == commit and not git("status", "--porcelain"), "dirty input")
            out = Path(scratch).resolve() / case
            out.mkdir()
            env = os.environ.copy()
            if case == "thin":
                env["CARGO_PROFILE_RELEASE_LTO"] = "thin"
            emit("start", case=case, commit=commit, jobs=env["CARGO_BUILD_JOBS"], free_gib=round(shutil.disk_usage(out).free/2**30, 2))
            command = ([sys.executable, __file__, "diagnostic", out] if WIN else
                       [sys.executable, "scripts/rust/package-desktop-unix.py", "--repo", ".", "--out-dir", out,
                        "--release-channel", "development", "--standalone-cli"])
            measure(command, env, case)
            app_size, cli, size, standalone = payload(out, commit)
            require(git("rev-parse", "HEAD") == commit and not git("status", "--porcelain"), "changed source")
            emit("payload", case=case, commit=commit, app_bytes=app_size, cli_bytes=cli.stat().st_size,
                 archive_bytes=size, standalone_bytes=standalone, archive_kind="two PE files only" if WIN else "development")
            clients[case] = cli
        bench_clients(clients)
    git("switch", "--detach", RNG)
    sp.run(["cargo", "test", "--locked", "--offline", "-p", "agent-bridge-missions"], check=True)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        main()
    else:
        require(WIN and sys.argv[1] == "diagnostic", "wrong mode")
        windows_diagnostic(Path(sys.argv[2]))
