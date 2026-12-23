#!/usr/bin/env python3
"""Build Windows native resources from verified offline inputs."""
from pathlib import Path
import argparse, hashlib, json, os, runpy, shutil, tempfile

from release_components import CUA_NOTICE_PINS, plain_root

ROOT = Path(__file__).resolve().parents[2]
PIN_DIR = ROOT / "native/cua-patches"

PINS = {
    "vda": ("VirtualDesktopAccessor.dll", "716c4ed3a38eaf3f318ae670949799f74d8030c7f79a117e903bcb73b14354b4"),
    "cua": ("cua-runtime/cua-driver.exe", (PIN_DIR/"cua-driver-windows-x64.sha256").read_text(encoding="ascii").strip()),
    "cua_uia": ("cua-runtime/cua-driver-uia.exe", (PIN_DIR/"cua-driver-uia-windows-x64.sha256").read_text(encoding="ascii").strip()),
}
VDA_COMMIT = "8172097993b1194e3d5e2ff38421ebb06f867b6c"

def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()

def plain_file(path):
    if not path.is_file() or path.is_symlink() or (os.name == "nt" and path.lstat().st_file_attributes & 0x400):
        raise ValueError(f"input must be a regular unredirected file: {path}")
    return path

def copy_verified(source, target, expected):
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(plain_file(source), target)
    if digest(target) != expected:
        raise ValueError("input changed during copy or does not match its pin")
    return {"sha256": expected, "size": target.stat().st_size}

def verified_cua_build(root, repo=ROOT):
    # The local build receipt is operator evidence, not a CI attestation.
    plain_root(root)
    record = plain_file(root / "receipt.json")
    if record.stat().st_size > 16384:
        raise ValueError("Cua build receipt exceeds the budget")
    prep = runpy.run_path(str(ROOT / "scripts/rust/prepare-cua.py"))
    builder = json.loads(record.read_text())["builder_commit"]
    evidence = prep["verify"](repo, root, prep["WINDOWS"], "local", builder, "local")
    if evidence["runtime"]["cua-driver.exe"] != PINS["cua"][1]:
        raise ValueError("Cua build receipt differs from the qualified driver pin")
    return evidence

def main():
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("helper-publish","cua-runtime","cua-notices","vda-dir","dotnet-dir","output"):
        ap.add_argument("--"+name, type=Path, required=True)
    ap.add_argument("--cua-build-dir", type=Path, required=True)
    args = ap.parse_args()
    cua_build = verified_cua_build(args.cua_build_dir.absolute())
    output=args.output.absolute()
    if os.path.lexists(output):
        raise FileExistsError(output)
    native=plain_file(args.helper_publish/"agent-bridge-native.exe")
    vda_source=plain_file(args.vda_dir/"SOURCE_COMMIT.txt")
    if vda_source.read_text().strip()!=VDA_COMMIT:
        raise ValueError("VDA source commit mismatch")
    binaries={
        "native":(native,"agent-bridge-native.exe",digest(native)),
        "vda":(args.vda_dir/"VirtualDesktopAccessor.dll",*PINS["vda"]),
        "cua":(args.cua_runtime/"cua-driver.exe",*PINS["cua"]),
        "cua_uia":(args.cua_runtime/"cua-driver-uia.exe",*PINS["cua_uia"]),
    }
    notices={
        "CUA-LICENSE.md":args.cua_notices/"LICENSE.md",
        "CUA-THIRD-PARTY-NOTICES.md":args.cua_notices/"THIRD_PARTY_NOTICES.md",
        "VDA-LICENSE.txt":args.vda_dir/"LICENSE.txt",
        "VDA-SOURCE-COMMIT.txt":vda_source,
        "DOTNET-LICENSE.txt":args.dotnet_dir/"LICENSE.txt",
        "DOTNET-THIRD-PARTY-NOTICES.txt":args.dotnet_dir/"ThirdPartyNotices.txt",
        "DESKMCP-APACHE-2.0.txt":plain_file(ROOT / "native/agent-bridge-native/notices/DESKMCP-APACHE-2.0.txt"),
        "NATIVE-PROVENANCE.md":ROOT/"native/agent-bridge-native/THIRD-PARTY-NOTICES.md",
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".native-bundle-", dir=output.parent) as tmp:
        stage=Path(tmp)/"resources"
        def write(source, relative, expected):
            return {"path":relative,**copy_verified(source, stage/relative, expected)}
        files={key:write(*entry) for key,entry in binaries.items()}
        records={name:write(source,"notices/"+name,
                            CUA_NOTICE_PINS.get(source.name) or digest(plain_file(source)))
                 for name,source in notices.items()}
        manifest={"schema":2,"platform":"windows-x64","protocol":1,"vda_commit":VDA_COMMIT,"files":files,"notices":records}
        marker=stage/"manifest.json"
        marker.write_text(json.dumps(manifest, sort_keys=True, indent=2)+"\n",encoding="utf-8",newline="\n")
        seal=digest(marker)
        stage.rename(output)
        print(json.dumps({"bundle_root":str(output),"manifest_sha256":seal,"files":files,
                          "cua_build":cua_build}, indent=2))

if __name__ == "__main__":
    main()
