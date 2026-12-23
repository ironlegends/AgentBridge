#!/usr/bin/env python3
"""Materialize the pinned Jillclimb source dependency before Cargo resolution, offline."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
import tarfile

ROOT = Path(__file__).resolve().parents[2] / "third_party/jillclimb"
ARCHIVE = "53fa850dcc78c0767ab40449fc42a0111e789af16cebf0bbb483e667ebdb04f7"
TREE = "ecadba9896f4bfec4ab80a1f8672d1d70e86c07e0723bbfa4945e4492b4bf57e"
ISSUER = "bazel-bin/cargo_workspace/crates/jillclimb_integer_id/lib.rs"

def verify_tree(root):
    if root.is_symlink() or getattr(root, "is_junction", lambda: False)():
        raise ValueError("unexpected Jillclimb source link")
    digest = sha256()
    for name, path in sorted((p.relative_to(root).as_posix(), p) for p in root.rglob("*")):
        if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
            raise ValueError("unexpected Jillclimb source link")
        if not path.is_dir():
            digest.update(name.encode() + b"\0" + sha256(path.read_bytes()).digest())
    if digest.hexdigest() != TREE:
        raise ValueError("Jillclimb source mismatch; do not build")

def prepare():
    dest = ROOT / "generated"
    if dest.exists():
        verify_tree(dest)
        return
    with TemporaryDirectory(dir=ROOT) as stage:
        tree = Path(stage) / "source"
        with (ROOT / "source.tar.gz").open("rb") as raw:
            if sha256(raw.read()).hexdigest() != ARCHIVE:
                raise ValueError("unexpected Jillclimb source archive")
            raw.seek(0)
            with tarfile.open(fileobj=raw, mode="r:gz") as archive:
                archive.extractall(tree, filter="data")
        shutil.copyfile(ROOT / "integer_id.rs", tree / ISSUER)
        verify_tree(tree)
        tree.rename(dest)

if __name__ == "__main__":
    prepare()
