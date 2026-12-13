import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SPEC = importlib.util.spec_from_file_location("package_native", Path(__file__).with_name("package-native-tools.py"))
assert SPEC is not None and SPEC.loader is not None
PACKAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PACKAGE)


class WinAppPackagingTests(unittest.TestCase):
    def test_profile_requires_matching_executable_and_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exe, provenance = root / "winapp.exe", root / "WINAPP-BUILD-PROVENANCE.json"
            exe.write_bytes(b"stable")
            provenance.write_bytes(b'{"profile":"stable"}')
            stable = ("winapp/winapp.exe", PACKAGE.digest(exe))
            stable_record = PACKAGE.digest(provenance)
            exe.write_bytes(b"exact")
            provenance.write_bytes(b'{"profile":"exact"}')
            with mock.patch.dict(PACKAGE.PINS, winapp=stable), mock.patch.multiple(
                PACKAGE, WINAPP_PROVENANCE_SHA256=stable_record, EXACT_WINAPP_SHA256=PACKAGE.digest(exe),
                EXACT_PROVENANCE_SHA256=PACKAGE.digest(provenance),
            ):
                for exact in (False, True):
                    for image in (False, True):
                        for record in (False, True):
                            exe.write_bytes(b"exact" if image else b"stable")
                            provenance.write_bytes(b'{"profile":"exact"}' if record else b'{"profile":"stable"}')
                            with self.subTest(exact=exact, image=image, record=record):
                                if exact == image == record:
                                    version, pin, data = PACKAGE.verify_winapp(exe, provenance, exact)
                                    self.assertEqual(version, "0.5.0-agentbridge.3" if exact else "0.5.0-agentbridge.2")
                                    self.assertEqual(pin, PACKAGE.digest(exe))
                                    self.assertEqual(data["profile"], "exact" if exact else "stable")
                                else:
                                    with self.assertRaises(ValueError):
                                        PACKAGE.verify_winapp(exe, provenance, exact)

    def test_mutation_during_copy_fails_before_publication(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, target = Path(tmp) / "source", Path(tmp) / "target"
            source.write_bytes(b"approved")
            expected = PACKAGE.digest(source)
            source.write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "changed during copy"):
                PACKAGE.copy_verified(source, target, expected)
