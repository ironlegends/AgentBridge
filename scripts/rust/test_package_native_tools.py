import importlib.util
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("package_native", Path(__file__).with_name("package-native-tools.py"))
assert SPEC is not None and SPEC.loader is not None
PACKAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PACKAGE)


class NativePackagingTests(unittest.TestCase):
    def test_packager_and_compiled_runtime_share_exact_pin_files(self):
        pin_root = Path(PACKAGE.__file__).parents[2] / "native/cua-patches"
        for role, file in [("cua", "cua-driver"), ("cua_uia", "cua-driver-uia")]:
            self.assertEqual(PACKAGE.PINS[role][1], (pin_root / f"{file}-windows-x64.sha256").read_text().strip())

    def test_mutation_during_copy_fails_before_publication(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, target = Path(tmp) / "source", Path(tmp) / "target"
            source.write_bytes(b"approved")
            expected = PACKAGE.digest(source)
            source.write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "changed during copy"):
                PACKAGE.copy_verified(source, target, expected)
