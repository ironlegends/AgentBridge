#!/usr/bin/env python3
"""Package separately pinned native resources; never consult a live DeskMCP app."""
from pathlib import Path
import argparse, hashlib, json, os, shutil, tempfile

PINS = {
    "winapp": ("winapp/winapp.exe", "2251c7a7a476b6cc527982bc5846e2433f524ff88796b6e9d16362918bdc3cc3"),
    "skia": ("winapp/libSkiaSharp.dll", "9a0d95e8caaa852c70d085af6a40a744242172ad9ea3fd6bc7599875a8a1dbcd"),
    "vda": ("VirtualDesktopAccessor.dll", "716c4ed3a38eaf3f318ae670949799f74d8030c7f79a117e903bcb73b14354b4"),
}
VDA_COMMIT = "8172097993b1194e3d5e2ff38421ebb06f867b6c"
WINAPP_VERSION = "0.5.0-agentbridge.2"
WINAPP_PROVENANCE_SHA256 = "13408bcc2d802b5b3f1fc91ff969a1918ba975340b230b9bc6f5f9494548fa76"

EXACT_MANIFEST_SHA256 = "10fae9e8c70937daceb6f41199576f5f07e738164cc3869f5d9a8d0302e99f6e"
EXACT_WINAPP_SHA256 = "3c4405c5c57e717236ce09e1e715b3aa3231b2dcfd169a99b65d9b70d73f94ba"
EXACT_PROVENANCE_SHA256 = "2c6a70114c0e4acf1095b814154b0422ded38e2a8c9ae95ea91c9269d7189370"

def digest(path):
    with path.open("rb") as file: return hashlib.file_digest(file, "sha256").hexdigest()

def plain_file(path):
    if not path.is_file() or path.is_symlink(): raise ValueError("input must be a regular file: " + str(path))
    if os.name == "nt" and path.stat(follow_symlinks=False).st_file_attributes & 0x400:
        raise ValueError("reparse input is not allowed: " + str(path))
    return path

def verify_winapp(exe, provenance, exact):
    image_pin = EXACT_WINAPP_SHA256 if exact else PINS["winapp"][1]
    provenance_pin = EXACT_PROVENANCE_SHA256 if exact else WINAPP_PROVENANCE_SHA256
    if digest(exe) != image_pin: raise ValueError("winapp pin mismatch")
    data = provenance.read_bytes()
    if hashlib.sha256(data).hexdigest() != provenance_pin: raise ValueError("qualified WinApp derivative provenance mismatch")
    return ("0.5.0-agentbridge.3" if exact else WINAPP_VERSION), image_pin, json.loads(data)

def copy_verified(source, target, expected):
    shutil.copyfile(source, target)
    if digest(target) != expected: raise ValueError("input changed during copy")
    return expected

def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--exact-passive", action="store_true", help="Require the pinned exact-passive WinApp derivative")
    parser.add_argument("--helper-publish", type=Path, required=True)
    parser.add_argument("--winapp-dir", type=Path, required=True)
    parser.add_argument("--vda-dir", type=Path, required=True)
    parser.add_argument("--dotnet-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    destination = args.output.absolute()
    if destination.exists(): raise ValueError("output must not already exist")
    inputs = {
        "native": plain_file(args.helper_publish / "agent-bridge-native.exe"),
        "winapp": plain_file(args.winapp_dir / "winapp.exe"),
        "skia": plain_file(args.winapp_dir / "libSkiaSharp.dll"),
        "vda": plain_file(args.vda_dir / "VirtualDesktopAccessor.dll"),
    }
    if (args.vda_dir / "SOURCE_COMMIT.txt").read_text().strip() != VDA_COMMIT:
        raise ValueError("VDA source commit mismatch")
    provenance_path = plain_file(args.winapp_dir / "WINAPP-BUILD-PROVENANCE.json")
    version, image_pin, provenance = verify_winapp(inputs["winapp"], provenance_path, args.exact_passive)
    pins = {key: value[1] for key, value in PINS.items()}
    pins.update(winapp=image_pin, native=digest(inputs["native"]))
    for key in ("skia", "vda"):
        if digest(inputs[key]) != pins[key]: raise ValueError(key + " pin mismatch")
    if args.exact_passive and digest(Path(__file__).with_name("build-winapp-passive.py")) != provenance["build_script"]["sha256"]:
        raise ValueError("exact-passive build script mismatch")
    root = Path(__file__).resolve().parents[2]
    notices = {
        "WINAPP-LICENSE.txt": plain_file(args.winapp_dir / "LICENSE.txt"),
        "VDA-LICENSE.txt": plain_file(args.vda_dir / "LICENSE.txt"),
        "VDA-SOURCE-COMMIT.txt": plain_file(args.vda_dir / "SOURCE_COMMIT.txt"),
        "DOTNET-LICENSE.txt": plain_file(args.dotnet_dir / "LICENSE.txt"),
        "DOTNET-THIRD-PARTY-NOTICES.txt": plain_file(args.dotnet_dir / "ThirdPartyNotices.txt"),
        "DESKMCP-APACHE-2.0.txt": plain_file(root / "native/agent-bridge-native/notices/DESKMCP-APACHE-2.0.txt"),
        "NATIVE-PROVENANCE.md": plain_file(root / "native/agent-bridge-native/THIRD-PARTY-NOTICES.md"),
        "WINAPP-THIRD-PARTY-NOTICES.txt": plain_file(root / "native/agent-bridge-native/notices/WINAPP-THIRD-PARTY-NOTICES.txt"),
        "WINAPP-DEPENDENCIES.json": plain_file(root / "native/agent-bridge-native/notices/WINAPP-DEPENDENCIES.json"),
        "WINAPP-BUILD-PROVENANCE.json": provenance_path,
    }
    notice_pins = {name: digest(source) for name, source in notices.items()}
    notice_pins["WINAPP-BUILD-PROVENANCE.json"] = EXACT_PROVENANCE_SHA256 if args.exact_passive else WINAPP_PROVENANCE_SHA256
    notice_pins["WINAPP-LICENSE.txt"] = provenance["files"]["LICENSE.txt"]["sha256"]
    for name, record in provenance["notices"].items():
        if Path(name).name != name or "/" in name or "\\" in name or name in notices: raise ValueError("invalid derivative notice name")
        source = plain_file(args.winapp_dir / name)
        if source.stat().st_size != record["size"] or digest(source) != record["sha256"]: raise ValueError("derivative runtime notice mismatch")
        notices[name] = source
        notice_pins[name] = record["sha256"]
    for name, expected in {
        "WINAPP-THIRD-PARTY-NOTICES.txt": "a98bd7554d4080faaa5688439d438e131ebfe4140c2bb4ed863c4fe99043b7d6",
        "WINAPP-DEPENDENCIES.json": "8efaf9095916417abb6da9be23c0699ce2d70d38bb5f5bf9cd00cc5ca1989c24",
    }.items():
        if notice_pins[name] != expected: raise ValueError("qualified dependency notice changed: " + name)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=".native-bundle-", dir=destination.parent))
    try:
        files = {}
        for key, source in inputs.items():
            relative = "agent-bridge-native.exe" if key == "native" else PINS[key][0]
            target = temporary / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            sha = copy_verified(source, target, pins[key])
            files[key] = {"path": relative, "sha256": sha, "size": target.stat().st_size}
        notice_records = {}
        for name, source in notices.items():
            target = temporary / "notices" / name
            target.parent.mkdir(exist_ok=True)
            copy_verified(source, target, notice_pins[name])
            if name == "NATIVE-PROVENANCE.md":
                # Reproduce the Windows bundle from LF and CRLF source checkouts.
                notice = target.read_text(encoding="utf-8")
                if not args.exact_passive:
                    notice, marker, _ = notice.partition("## WinApp 0.5.0-agentbridge.3")
                    if not marker: raise ValueError("missing exact-passive notice")
                    notice = notice.rstrip("\n") + "\n"
                target.write_text(notice, encoding="utf-8", newline="\r\n")
            notice_records[name] = {"path": "notices/" + name, "sha256": digest(target), "size": target.stat().st_size}
        manifest = {"schema": 1, "platform": "windows-x64", "protocol": 1,
                    "winapp_version": version, "vda_commit": VDA_COMMIT,
                    "files": files, "notices": notice_records}
        manifest_path = temporary / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="utf-8", newline="\r\n")
        sha = digest(manifest_path)
        if args.exact_passive and sha != EXACT_MANIFEST_SHA256:
            raise ValueError("exact-passive bundle manifest mismatch")
        temporary.rename(destination)
        print(json.dumps({"bundle_root": str(destination), "manifest_sha256": sha,
                          "files": {key: value["sha256"] for key, value in files.items()}}, indent=2))
    finally:
        if temporary.exists(): shutil.rmtree(temporary)

if __name__ == "__main__": main()
