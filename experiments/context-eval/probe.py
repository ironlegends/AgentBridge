#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify native catalogue sizes or emit inputs for the Code Mode comparison."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys

PROFILES = {
    "unified": 46, "stdio-read": 22, "stdio-write": 27, "mission-focus": 10,
    "core": 19, "code": 19, "desktop": 10, "automation": 18, "extensions": 6,
}


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def verify(directory):
    rows = [json.loads(line) for line in (directory / "runs.jsonl").read_text(encoding="utf-8").splitlines()]
    expected = {(p, i, t) for p in PROFILES for i in (1, 2, 3) for t in ("cold", "warm")}
    observed = [(r["profile"], r["sequence"], r["first_or_repeat"]) for r in rows]
    check(len(observed) == len(expected) and set(observed) == expected, "missing or duplicate native listing")
    sidecar = directory / "catalogue-provenance.json"
    if sidecar.is_file():
        metadata = json.loads(sidecar.read_bytes())
        hashes = {p: sha((directory / f"{p}.json").read_bytes()) for p in PROFILES}
        check(metadata["kind"] == "native-router" and metadata["profiles"] == hashes, "snapshot provenance mismatch")
    print("Profile         n  tools array  JSON-RPC  median   max  cold/warm us (median)")
    for profile, count in PROFILES.items():
        raw = (directory / f"{profile}.json").read_bytes()
        wrapper = json.loads(raw)
        check(set(wrapper) == {"tools"}, f"bad snapshot shape: {profile}")
        tools = wrapper["tools"]
        check(len(tools) == len({t["name"] for t in tools}) == count, f"count/unique: {profile}")
        check(compact(wrapper) == raw, f"snapshot not compact UTF-8: {profile}")
        source_sizes = [len(compact(t)) for t in tools]
        tool_bytes = compact(tools)
        selected = [r for r in rows if r["profile"] == profile]
        check(len({r["application_jsonrpc_sha256"] for r in selected}) == 1, f"unstable native JSON-RPC: {profile}")
        check(len({r["application_jsonrpc_bytes"] for r in selected}) == 1, f"unstable JSON-RPC size: {profile}")
        app_bytes = len(compact({"jsonrpc": "2.0", "id": 1, "result": wrapper}))
        for r in selected:
            check(r["count"] == count and r["tools_array_sha256"] == sha(tool_bytes), f"array hash/count: {profile}")
            check(r["tools_array_bytes"] == len(tool_bytes), f"array length: {profile}")
            check(r["application_jsonrpc_bytes"] == app_bytes, f"JSON-RPC envelope length: {profile}")
            check(r["tool_median_bytes"] == statistics.median(source_sizes), f"median: {profile}")
            check(r["tool_max_bytes"] == max(source_sizes), f"max: {profile}")
            check(next(len(compact(t)) for t in tools if t["name"] == r["tool_max_name"]) == max(source_sizes), f"largest name: {profile}")
            check(r["network_bytes"] is None and r["tokens"] is None, f"unmeasured fields: {profile}")
        med_us = [statistics.median(r["elapsed_router_ns"] / 1000 for r in selected if r["first_or_repeat"] == t)
                  for t in ("cold", "warm")]
        print(f"{profile:<13} {count:3} {len(tool_bytes):11} {app_bytes:9} {statistics.median(source_sizes):7.1f} "
              f"{max(source_sizes):5} {med_us[0]:9.1f}/{med_us[1]:.1f}")
    print(f"PASS: {len(rows)} actual listings, {len(PROFILES)} snapshots, {len(expected) // 2} independently initialized pairs.")
    return 0


def run_probe(cargo):
    script = Path(__file__).resolve().parent
    root = script.parent.parent
    git = ["git", "-C", str(root), "rev-parse", "--path-format=absolute"]
    dirs = [Path(subprocess.check_output([*git, f], text=True).strip()).resolve() for f in ("--git-dir", "--git-common-dir")]
    if os.name != "nt" or dirs[0] == dirs[1]:
        sys.exit("The native probe requires a linked Windows worktree")
    rel = "rust/cli/src/integration_qualification_tests.rs"
    target = root / rel
    src = target.read_bytes()
    git_src = subprocess.check_output(["git", "-C", str(root), "show", f"HEAD:{rel}"])
    if src.replace(b"\r\n", b"\n") != git_src.replace(b"\r\n", b"\n"):
        sys.exit("Refusing to edit an unrelated working-tree change")
    for key in ("AB_EVAL_OUT", "AGENT_BRIDGE_BROWSER_BUNDLE", "AGENT_BRIDGE_BROWSER_MANIFEST_SHA256",
                "AGENT_BRIDGE_NATIVE_TEST_BUNDLE", "AGENT_BRIDGE_NATIVE_TEST_MANIFEST_SHA256"):
        if not os.environ.get(key):
            sys.exit(f"Missing required fixture setting: {key}")
    out = Path(os.environ["AB_EVAL_OUT"]).resolve()
    if not out.is_dir() or any(out.iterdir()):
        sys.exit("Use a fresh, empty evidence directory")
    appendix = b'\ninclude!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../experiments/context-eval/probe.rs"));\n'
    applied = src + appendix
    cmd = [cargo, "test", "--locked", "--offline", "-j", "2", "-p", "agent-bridge", "--features", "qualification",
           "--lib", "--", "--exact", "runtime::integration_qualification_tests::step5_catalogue_size_sample", "--nocapture"]
    print("probe sha256:", sha((script / "probe.rs").read_bytes()), flush=True)
    print("source head:", subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip(), flush=True)
    target.write_bytes(applied)
    try:
        rc = subprocess.run(cmd, cwd=root, check=False).returncode
        if rc == 0:
            verify(out)
        return rc
    finally:
        if target.read_bytes() != applied:
            raise RuntimeError("Source changed concurrently, refusing to overwrite")
        target.write_bytes(src)


def code_mode_cases():
    """Ordered tools/call parameters for the nine-document comparison in RESULTS.md."""
    paths = [f"docs/RELEASE-v2.{i}.0.md" for i in range(1, 9)]

    def call(name, **args):
        return {"name": name, "arguments": args}

    def search(**opts):
        return [call("desktop_search", path="docs", pattern=q, search_type="content", max_results=100, **opts)
                for q in ("Windows", "OAuth")]

    def batch(operation, field, n=8, **opts):
        steps = [{"operation": operation, "path": p, "projection": [field]} for p in paths[-n:]]
        return call("desktop_read_batch", steps=steps, **opts)

    def execute(code):
        return call("bridge_execute", code=code)

    read = call("desktop_read_file", path=paths[-1])
    short = call("desktop_read_file", path=paths[-1], offset=0, length=1)
    find = call("desktop_search", path="docs", search_type="files", literal_search=True, pattern="RELEASE-v2.")
    return {
        "direct": [*search(), read],
        "batch": [batch("read_file", "/content"), batch("file_info", "/bytes"), find,
                  batch("read_file", "/content", 5), short],
        "unified": [*search(output="locations"), read, *search(output="counts"),
                    call("desktop_list_directory", path="docs", output="names", limit=3, name_contains="RELEASE")],
        "regex": [find, call("desktop_search", path="docs", search_type="content", pattern=r"#\d+", max_results=100)],
        "web": [
            batch("read_file", "/content", output="values"),
            execute("return Array.from({length:8},(_,i)=>{const f=bridge.readFile('docs/RELEASE-v2.'+(i+1)+'.0.md');if(f.truncated)throw Error();const a=f.content.toLowerCase().split('\\n');return ['windows','oauth'].map(t=>a.filter(l=>l.includes(t)).length)})"),
            batch("file_info", "/bytes", output="values"),
            execute("return Array.from({length:8},(_,i)=>bridge.fileInfo('docs/RELEASE-v2.'+(i+1)+'.0.md').bytes)"),
            find, batch("read_file", "/content", 5, output="values"),
            execute("const f=bridge.findFiles('docs','RELEASE-v2.');if(f.truncated)throw Error();return f.matches.map(x=>x.path).sort().slice(-5).map(p=>{const t=bridge.readFile(p);if(t.truncated)throw Error();return [p,[...new Set(t.content.match(/#\\d+/g)||[])].sort()]})"),
            short, execute("return bridge.readFile('docs/RELEASE-v2.8.0.md',0,1).content"),
            call("desktop_get_file_info", path=paths[-1]), execute("return bridge.fileInfo('docs/RELEASE-v2.8.0.md')"),
            call("desktop_list_directory", path="docs"),
            execute("const d=bridge.listDirectory('docs');if(d.entries.length!==9)throw Error();return d.entries.map(e=>[e.path,e.bytes])"),
            call("bridge_search"), call("bridge_describe"),
        ],
    }


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_run = sub.add_parser("run")
    p_run.add_argument("--cargo", default="cargo")
    p_verify = sub.add_parser("verify")
    p_verify.add_argument("directory", type=Path)
    p_code = sub.add_parser("code-mode", help="emit ordered MCP calls without starting a server")
    p_code.add_argument("profile", choices=["direct", "batch", "unified", "regex", "web"])
    args = parser.parse_args()
    if args.cmd == "code-mode":
        print(compact(code_mode_cases()[args.profile]).decode())
        return 0
    return run_probe(args.cargo) if args.cmd == "run" else verify(args.directory)


if __name__ == "__main__":
    sys.exit(main())
