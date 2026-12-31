"""Tests for the exact-test qualification receipt gate."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

import qualification_inventory as gate


CANDIDATE = "a" * 40
BINARY = "b" * 64
TEST = "module::parent"
FIXTURE = "module::child_fixture"


class QualificationGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        # Windows can expose the temporary directory through an 8.3 alias.
        self.root = Path(self.temp.name).resolve(strict=True)
        self.plan = {
            "schema": 1, "candidate": CANDIDATE,
            "suites": [{
                "id": "cli-windows", "platform": "windows",
                "binary_sha256": BINARY,
                "discovered": [TEST, FIXTURE],
                "required": [TEST],
                "fixtures": {FIXTURE: [TEST]},
            }],
        }
        self.receipt = {"schema": 1, "candidate": CANDIDATE, "results": []}
        self.add_log(
            "parent.log",
            f"running 1 test\n"
            f"test {TEST} ... ok\n\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; "
            "0 measured; 1 filtered out; finished in 0.01s\n",
        )

    def add_log(self, name, content):
        raw = content.encode()
        (self.root / name).write_bytes(raw)
        self.receipt["results"] = [{
            "suite": "cli-windows", "test": TEST,
            "binary_sha256": BINARY, "exit_code": 0,
            "log": name, "log_sha256": hashlib.sha256(raw).hexdigest(),
        }]

    def check(self):
        return gate.verify(self.plan, self.receipt, self.root, CANDIDATE)

    def test_parent_proof_covers_only_declared_fixture(self):
        result = self.check()
        self.assertEqual(result["required"], 1)
        self.assertEqual(result["passed"], 1)
        self.assertEqual(result["fixtures"], 1)

    def test_missing_required_receipt_fails(self):
        self.receipt["results"] = []
        with self.assertRaises(gate.QualificationError):
            self.check()

    def test_duplicate_receipts_are_not_a_pass(self):
        self.receipt["results"] *= 2
        with self.assertRaises(gate.QualificationError):
            self.check()

    def test_wrong_candidate_is_rejected(self):
        self.receipt["candidate"] = "c" * 40
        with self.assertRaises(gate.QualificationError):
            self.check()

    def test_wrong_binary_is_rejected(self):
        self.receipt["results"][0]["binary_sha256"] = "c" * 64
        with self.assertRaises(gate.QualificationError):
            self.check()

    def test_ignored_or_zero_tests_cannot_be_success(self):
        for summary in (
            "ok. 0 passed; 0 failed; 1 ignored;",
            "ok. 0 passed; 0 failed; 0 ignored;",
            "FAILED. 0 passed; 1 failed; 0 ignored;",
        ):
            with self.subTest(summary=summary):
                self.add_log("parent.log", f"running 1 test\n"
                             f"test {TEST} ... ignored\n"
                             f"test result: {summary} 0 measured; 0 filtered out;\n")
                with self.assertRaises(gate.QualificationError):
                    self.check()

    def test_other_test_is_not_evidence(self):
        for line in ("test other ... ok", f"test {TEST} ... FAILED"):
            self.add_log("parent.log", f"running 1 test\n{line}\n"
                         "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured;\n")
            with self.assertRaises(gate.QualificationError):
                self.check()

    def test_nonzero_exit_fails_even_with_green_text(self):
        self.receipt["results"][0]["exit_code"] = 1
        with self.assertRaises(gate.QualificationError):
            self.check()

    def test_changed_log_is_rejected(self):
        (self.root / "parent.log").write_text("tampered")
        with self.assertRaises(gate.QualificationError):
            self.check()

    def test_unclassified_discovered_test_fails(self):
        self.plan["suites"][0]["discovered"].append("module::new")
        with self.assertRaises(gate.QualificationError):
            self.check()

    def test_fixture_needs_a_real_required_parent(self):
        self.plan["suites"][0]["fixtures"][FIXTURE] = ["unknown"]
        with self.assertRaises(gate.QualificationError):
            self.check()

    def test_unknown_suite_and_escaping_log_are_rejected(self):
        for field, value in (("suite", "unknown"), ("log", "../parent.log")):
            with self.subTest(field=field):
                original = copy.deepcopy(self.receipt)
                self.receipt["results"][0][field] = value
                with self.assertRaises(gate.QualificationError):
                    self.check()
                self.receipt = original

    def test_zero_suites_does_not_pass(self):
        self.plan["suites"] = []
        self.receipt["results"] = []
        with self.assertRaises(gate.QualificationError):
            self.check()

    def proof(self, name, value):
        path = self.root / name
        raw = value if isinstance(value, bytes) else json.dumps(value).encode()
        path.write_bytes(raw)
        return {"file": name, "sha256": hashlib.sha256(raw).hexdigest()}

    def promotion_fixture(self, tree="c" * 40):
        platforms, reviews = [], []
        suites, results = self.plan["suites"], self.receipt["results"]
        assert isinstance(suites, list) and isinstance(results, list)
        original = results[0]
        assert isinstance(original, dict)
        for platform, target in (("windows", "x86_64-pc-windows-msvc"),
                                 ("linux", "x86_64-unknown-linux-gnu"),
                                 ("macos", "aarch64-apple-darwin")):
            if platform != "windows":
                suite = copy.deepcopy(suites[0])
                suite.update(id=f"cli-{platform}", platform=platform,
                             binary_sha256=hashlib.sha256(platform.encode()).hexdigest())
                suites.append(suite)
                log = self.proof(platform + ".log", (self.root / "parent.log").read_bytes())
                results.append({**original, "suite": suite["id"], "binary_sha256": suite["binary_sha256"],
                                                "log": log["file"], "log_sha256": log["sha256"]})
            assert suites[-1]["platform"] == platform
            build = {"source": {"commit": CANDIDATE, "tree": tree},
                     "build": {"target": target, "release_channel": "stable", "profile": "release",
                               "locked": True, "offline": True}}
            if platform == "windows":
                manifest_bytes = json.dumps(build).encode()
                archive_path = self.root / "windows.zip"
                with zipfile.ZipFile(archive_path, "w") as archive:
                    archive.writestr("release/release-manifest.json", manifest_bytes)
                    archive.writestr("release/agent-bridge.exe", b"fixture binary")
                artifact = {"file": archive_path.name, "sha256": hashlib.sha256(archive_path.read_bytes()).hexdigest()}
                manifest = self.proof("windows-build.json", {"status": "packaged", "source": build["source"],
                    "archive": str(archive_path), "sha256": artifact["sha256"],
                    "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest()})
            else:
                artifact = self.proof(platform + ".tar.gz", b"fixture archive " + platform.encode())
                build.update(status="packaged", archive=artifact["file"], sha256=artifact["sha256"])
                manifest = self.proof(platform + "-build.json", build)
            record = {"candidate": CANDIDATE, "tree": tree, "platform": platform,
                      "target": target, "status": "native-tested", "suites": [f"cli-{platform}"],
                      "archive": artifact, "build_receipt": manifest, "commands": ["fixture smoke"],
                      "evidence": self.proof(platform + "-smoke.log", f"fixture-only {platform} test transcript".encode())}
            platforms.append(record)
        for role in ("normal", "adversarial"):
            reviews.append(self.proof(role + ".json", {"candidate": CANDIDATE, "tree": tree, "role": role,
                "reviewer": role + "-reviewer", "verdict": "APPROVE", "summary": "fixture review"}))
        plan, receipt = self.proof("plan.json", self.plan), self.proof("receipt.json", self.receipt)
        native_refs = [self.proof(f"{p['platform']}.json", {**p, "plan_sha256": plan["sha256"],
                        "receipt_sha256": receipt["sha256"]}) for p in platforms]
        return {"schema": 1, "candidate": CANDIDATE, "tree": tree, "plan": plan, "receipt": receipt,
                "reviews": reviews, "platforms": native_refs}

    def test_promotion_binds_all_native_platforms_and_distinct_reviews(self):
        promotion = self.promotion_fixture()
        self.assertTrue(hasattr(gate, "verify_promotion"), "missing executable promotion gate")
        result = gate.verify_promotion(promotion, self.root, CANDIDATE, "c" * 40)
        self.assertEqual(result["passed"], 3)
        self.assertEqual(result["platforms"], ["linux", "macos", "windows"])
        self.assertEqual(result["reviews"], ["adversarial", "normal"])

    def test_promotion_refuses_unqualified_platforms_stale_reviews_and_changed_bytes(self):
        promotion = self.promotion_fixture()
        alias = self.root / ".." / self.root.name
        with self.assertRaisesRegex(gate.QualificationError, "plain private proof directory"):
            gate.verify_promotion(promotion, alias, CANDIDATE, "c" * 40)
        first_native = json.loads((self.root / promotion["platforms"][0]["file"]).read_bytes())
        copied = self.proof("copied-smoke.log", (self.root / first_native["evidence"]["file"]).read_bytes())
        for key, index, field, value in (("reviews", 0, "candidate", "d" * 40),
                                          ("reviews", 1, "reviewer", "normal-reviewer"),
                                          ("platforms", 0, "status", "cross-compiled"),
                                          ("platforms", 0, "suites", ["cli-linux"]),
                                          ("platforms", 0, "tree", "d" * 40),
                                          ("platforms", 0, "plan_sha256", "d" * 64),
                                          ("platforms", 0, "receipt_sha256", "d" * 64),
                                          ("platforms", 1, "evidence", copied)):
            with self.subTest(key=key, field=field):
                changed = copy.deepcopy(promotion)
                path = self.root / promotion[key][index]["file"]
                original = path.read_bytes()
                data = json.loads(original)
                data[field] = value
                changed[key][index] = self.proof(path.name, data)
                try:
                    with self.assertRaises(gate.QualificationError):
                        gate.verify_promotion(changed, self.root, CANDIDATE, "c" * 40)
                finally:
                    path.write_bytes(original)
        for key in ("reviews", "platforms"):
            with self.subTest(missing=key):
                changed = copy.deepcopy(promotion)
                changed[key].pop()
                with self.assertRaises(gate.QualificationError):
                    gate.verify_promotion(changed, self.root, CANDIDATE, "c" * 40)
        for index, update in ((0, {"manifest_sha256": "d" * 64}),
                              (1, {"build": {"target": "x86_64-unknown-linux-gnu", "release_channel": "development",
                                             "locked": True, "offline": True}})):
            with self.subTest(build=index):
                changed = copy.deepcopy(promotion)
                native = json.loads((self.root / changed["platforms"][index]["file"]).read_bytes())
                path = self.root / native["build_receipt"]["file"]
                original = path.read_bytes()
                build = json.loads(original)
                build.update(update)
                native["build_receipt"] = self.proof("invalid-build.json", build)
                changed["platforms"][index] = self.proof("invalid-native.json", native)
                with self.assertRaises(gate.QualificationError):
                    gate.verify_promotion(changed, self.root, CANDIDATE, "c" * 40)
        changed = copy.deepcopy(promotion)
        plan, receipt = (json.loads((self.root / changed[key]["file"]).read_bytes()) for key in ("plan", "receipt"))
        plan["suites"][1]["binary_sha256"] = plan["suites"][0]["binary_sha256"]
        receipt["results"][1]["binary_sha256"] = plan["suites"][0]["binary_sha256"]
        changed["plan"] = self.proof("reused-plan.json", plan)
        changed["receipt"] = self.proof("reused-receipt.json", receipt)
        with self.assertRaisesRegex(gate.QualificationError, "Test binary reused across platforms"):
            gate.verify_promotion(changed, self.root, CANDIDATE, "c" * 40)
        # Updating only the promotion's archive hash cannot override the official report.
        changed = copy.deepcopy(promotion)
        native = json.loads((self.root / changed["platforms"][0]["file"]).read_bytes())
        archive_path = self.root / "windows.zip"
        original_archive = archive_path.read_bytes()
        with zipfile.ZipFile(archive_path) as archive:
            manifest_bytes = archive.read("release/release-manifest.json")
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("release/release-manifest.json", manifest_bytes)
            archive.writestr("release/agent-bridge.exe", b"different fixture binary")
        native["archive"]["sha256"] = hashlib.sha256(archive_path.read_bytes()).hexdigest()
        changed["platforms"][0] = self.proof("edited-native.json", native)
        try:
            with self.assertRaises(gate.QualificationError):
                gate.verify_promotion(changed, self.root, CANDIDATE, "c" * 40)
        finally:
            archive_path.write_bytes(original_archive)
        (self.root / "windows.zip").write_bytes(b"changed archive")
        with self.assertRaises(gate.QualificationError):
            gate.verify_promotion(promotion, self.root, CANDIDATE, "c" * 40)
    def test_unexpected_extra_result_is_not_accepted(self):
        extra = copy.deepcopy(self.receipt["results"][0])
        extra["test"] = FIXTURE
        self.receipt["results"].append(extra)
        with self.assertRaises(gate.QualificationError):
            self.check()


if __name__ == "__main__":
    unittest.main()
