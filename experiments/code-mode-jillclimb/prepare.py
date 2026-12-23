"""Prepare one disposable Code Mode worker harness; never changes the shipping build."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from shutil import copyfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
CLI = REPO / "rust/cli/src"
JILL_REV = "0ebfe1cd020ea3e119eb54b6032e7ad606cece77"
EXPORT_SHA256 = "5e2059fdb68bba421eaba856cdfb35d6749e8f9420d612d2046091206a7b740b"

def verify_export(checkout):
    export = checkout / "bazel-bin/cargo_workspace"
    if not (export / "crates/jillclimb/Cargo.toml").is_file():
        raise SystemExit("Missing official Jillclimb Cargo export: build //:cargo_workspace first")
    inputs = sorted((p.relative_to(export).as_posix(), p) for p in export.rglob("*") if p.is_file())
    for key in ("host/lib/local_storage/lib.rs", "LICENSE", "NOTICE"):
        inputs.append((key, checkout / key))
    digest = sha256()
    for name, p in inputs:
        digest.update(name.encode() + b"\x00" + sha256(p.read_bytes()).digest())
    if digest.hexdigest() != EXPORT_SHA256:
        raise SystemExit(f"Unexpected workspace or host support; use clean Jillclimb {JILL_REV}")
    return export / "crates/jillclimb"

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory outside the repository")
    parser.add_argument("--jillclimb", type=Path, help="checkout containing the official Bazel Cargo export")
    args = parser.parse_args()
    out = args.output.resolve()
    checkout = args.jillclimb.resolve() if args.jillclimb else None
    if any(out == root or root in out.parents for root in (REPO, checkout) if root):
        raise SystemExit("Choose a new directory outside both repositories")
    engine = verify_export(checkout) if checkout else None
    out.mkdir(exist_ok=False)
    src = out / "src"
    src.mkdir()
    production = CLI / "code_mode"
    for name in ("sdk.rs", "worker.rs", "guest_contract.rs"):
        copyfile(production / name, src / name)
    copyfile((HERE if engine else production) / "guest.rs", src / "guest.rs")
    copyfile(HERE / "probe.rs", src / "main.rs")
    # One binary per engine: the reference still uses the shipping watchdog alone.
    if engine:
        copyfile(HERE / "worker_limits.rs", src / "worker_limits.rs")
        (out / "tests").mkdir()
        copyfile(HERE / "resource_fixture.rs", out / "tests/resource_fixture.rs")
    else:
        (src / "worker_limits.rs").write_text(
            'pub fn enter() -> std::io::Result<()> { Ok(()) }\n'
            'pub fn attach(_: &std::process::Child) -> std::io::Result<()> { Ok(()) }\n'
            'pub fn within(_: &(), _: &std::process::Child) -> bool { true }\n', encoding="utf-8")
    copyfile(REPO / "Cargo.lock", out / "Cargo.lock")
    item = next(s for s in (CLI / "read_batches.rs").read_text(encoding="utf-8").splitlines() if s.startswith("pub(crate) const MAX_ITEM:"))
    (src / "read_batches.rs").write_text(item + "\n", encoding="utf-8")
    manifest = '[package]\nname="code-mode-qualification"\nversion="0.1.0"\nedition="2024"\npublish=false\n[workspace]\n[dependencies]\nserde={version="1",features=["derive"]}\nserde_json="1"\n'
    if engine:
        jill_dep = "jillclimb={path=" + json.dumps(engine.as_posix(), ensure_ascii=False) + "}\n"
        helper = out / "local-storage"
        helper.mkdir()
        copyfile(checkout / "host/lib/local_storage/lib.rs", helper / "lib.rs")
        (helper / "Cargo.toml").write_text('[package]\nname="jillclimb_local_storage"\nversion="0.0.0"\nedition="2024"\npublish=false\n[lib]\npath="lib.rs"\n[dependencies]\n'+jill_dep, encoding="utf-8")
        manifest += jill_dep + 'jillclimb_local_storage={path="local-storage"}\n'
    else:
        # Use the shipping declarations (including Wasmi features) and resolution.
        names = ("tessera-quickjs-wasm =", "wasmi =", "flate2 =")
        manifest += "\n".join(s for s in (CLI.parent / "Cargo.toml").read_text(encoding="utf-8").splitlines() if s.startswith(names)) + "\n"
    if engine:
        dependencies = (CLI.parent / "Cargo.toml").read_text(encoding="utf-8").splitlines()
        manifest += ('[[test]]\nname="resource_fixture"\npath="tests/resource_fixture.rs"\nharness=false\n'
                     + "[target.'cfg(unix)'.dependencies]\n" + next(s for s in dependencies if s.startswith("libc =")) + "\n"
                     + "[target.'cfg(windows)'.dependencies]\n" + next(s for s in dependencies if s.startswith("windows-sys =")) + "\n")
    (out / "Cargo.toml").write_text(manifest, encoding="utf-8")

if __name__ == "__main__":
    main()
