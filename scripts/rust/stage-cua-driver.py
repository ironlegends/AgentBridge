"""Stage a pinned Cua runtime offline. No PATH lookup, network or install scripts."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import tarfile
import tempfile
import zipfile

VERSION = "0.81.1"
PINS = {
    "windows-x86_64": "32e385fdd8c4ec0af95bb87bf5f1a4552f5d0d98214fb6f6663124b466641471",
    "linux-x86_64": "8df5b60b3f552e0f9800d606a029deb08e33cd2ac6d5e05b39f6cc791fd38707",
    "linux-arm64": "b0b95ecdee17120b6446a167ac2c54f236549cc8b799bb617f5e7ab545b1a039",
    "darwin-universal": "34c931d2bc803cdc64ecc989844c1ee2775ab1591d4636aa69697b39211ffe67",
}


def stage(target, archive, output):
    names = ("cua-driver.exe", "cua-driver-uia.exe") if target.startswith("windows") else ("cua-driver",)
    # The open handle is both verified and extracted. Do not reopen by path.
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != PINS[target]:
            raise ValueError("wrong archive or digest")
        stream.seek(0)
        if os.path.lexists(output):
            raise FileExistsError(output)
        with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
            staged = Path(tmp) / "runtime"
            staged.mkdir(mode=0o700)
            if target.startswith("windows"):
                with zipfile.ZipFile(stream) as z:
                    for name in names:
                        with z.open(name) as src, (staged / name).open("xb") as dest:
                            shutil.copyfileobj(src, dest)
            else:
                with tarfile.open(fileobj=stream, mode="r:gz") as tar:
                    for name in names:
                        entry = tar.getmember(name)
                        if not entry.isfile():
                            raise ValueError("expected regular executable")
                        with tar.extractfile(entry) as src, (staged / name).open("xb") as dest:
                            shutil.copyfileobj(src, dest)
                        (staged / name).chmod(0o755)
            # Parent must be private staging, not live application resources.
            staged.rename(output)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("target", choices=sorted(PINS))
    ap.add_argument("archive", type=Path)
    ap.add_argument("output", type=Path)
    args = ap.parse_args()
    stage(args.target, args.archive, args.output)
