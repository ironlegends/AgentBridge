"""Verify exact native test receipts; never turn missing or ignored tests into passes.

This gate checks a reviewed per-platform inventory against local libtest logs.
The caller must obtain each inventory from its exact built test executable and
review any subprocess-fixture mapping. It does not attest build provenance or
infer that the supplied suites cover the entire product.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import subprocess
import sys
import zipfile

SHA40 = re.compile(r"[0-9a-f]{40}")
SHA64 = re.compile(r"[0-9a-f]{64}")
LOG_LIMIT = 8 * 1024 * 1024
SUCCESS = re.compile(r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured;(?: .*)?")


class QualificationError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise QualificationError(message)


def fields(value, names, label):
    require(isinstance(value, dict) and set(value) == set(names), f"Invalid {label} fields")


def unique_names(values, label):
    require(isinstance(values, list) and all(isinstance(v, str) and v
            and len(v) <= 1024 and not any(c in v for c in "\r\n\0")
            for v in values), f"Invalid {label}")
    require(len(values) == len(set(values)), f"Duplicate {label}")
    return set(values)


def digest_value(value, pattern, label):
    require(isinstance(value, str) and pattern.fullmatch(value), f"Invalid {label}")


def proof_path(root, name):
    require(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,255}", name)
            and name not in (".", "..") and not name.endswith("."), "Unsafe proof name")
    path = root / name
    metadata = path.lstat()
    require(stat.S_ISREG(metadata.st_mode) and not getattr(metadata, "st_file_attributes", 0) & 0x400,
            "Proof must be an ordinary file")
    return path, metadata


def read_log(root, name, expected):
    digest_value(expected, SHA64, "log digest")
    path, metadata = proof_path(root, name)
    require(metadata.st_size <= LOG_LIMIT, "Log exceeds size limit")
    with path.open("rb") as handle:
        require(os.path.samestat(metadata, os.fstat(handle.fileno())), "Proof identity changed")
        raw = handle.read(LOG_LIMIT + 1)
    require(len(raw) <= LOG_LIMIT and hashlib.sha256(raw).hexdigest() == expected,
            "Log digest or size mismatch")
    return raw.decode("utf-8")


def verify(plan, receipt, proof_root, expected_candidate):
    digest_value(expected_candidate, SHA40, "expected candidate")
    fields(plan, ("schema", "candidate", "suites"), "plan")
    fields(receipt, ("schema", "candidate", "results"), "receipt")
    require(type(plan["schema"]) is int and plan["schema"] == 1
            and type(receipt["schema"]) is int and receipt["schema"] == 1, "Unsupported schema")
    require(plan["candidate"] == expected_candidate == receipt["candidate"], "Candidate mismatch")
    require(isinstance(plan["suites"], list) and plan["suites"], "No suites")
    require(isinstance(receipt["results"], list), "Invalid results")
    required = {}
    suite_ids = set()
    fixtures_count = 0
    for suite in plan["suites"]:
        fields(suite, ("id", "platform", "binary_sha256", "discovered", "required", "fixtures"), "suite")
        sid = suite["id"]
        require(isinstance(sid, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", sid)
                and sid not in suite_ids, "Invalid or duplicate suite ID")
        suite_ids.add(sid)
        require(suite["platform"] in ("windows", "linux", "macos"), "Invalid platform")
        digest_value(suite["binary_sha256"], SHA64, "binary digest")
        discovered = unique_names(suite["discovered"], "discovered test")
        runnable = unique_names(suite["required"], "required test")
        fixtures = suite["fixtures"]
        require(isinstance(fixtures, dict), "Invalid fixtures")
        children = unique_names(list(fixtures), "fixture")
        require(runnable and not (runnable & children)
                and discovered == runnable | children, "Incomplete or ambiguous inventory")
        for child, parents in fixtures.items():
            linked = unique_names(parents, f"parents for {child}")
            require(linked and linked <= runnable, f"Fixture has no declared required parent: {child}")
        fixtures_count += len(children)
        for name in runnable:
            required[(sid, name)] = suite["binary_sha256"]

    seen = set()
    log_names = set()
    root = Path(proof_root)
    for row in receipt["results"]:
        fields(row, ("suite", "test", "binary_sha256", "exit_code", "log", "log_sha256"), "result")
        require(isinstance(row["suite"], str) and isinstance(row["test"], str), "Invalid result identity")
        key = (row["suite"], row["test"])
        require(key in required and key not in seen, "Unexpected or duplicate test result")
        require(row["binary_sha256"] == required[key], "Binary mismatch")
        require(type(row["exit_code"]) is int and row["exit_code"] == 0, "Nonzero test exit")
        require(isinstance(row["log"], str) and row["log"] not in log_names, "Reused log")
        try:
            content = read_log(root, row["log"], row["log_sha256"])
        except (OSError, UnicodeError) as error:
            raise QualificationError(f"Cannot read proof: {key}") from error
        lines = content.splitlines()
        summaries = [line for line in lines if line.startswith("test result:")]
        names = [line for line in lines if line.startswith("test " + row["test"] + " ...")]
        require(lines.count("running 1 test") == 1 and names == [f"test {row['test']} ... ok"]
                and len(summaries) == 1 and SUCCESS.fullmatch(summaries[0]),
                f"Not an exact, nonignored passing test: {key}")
        seen.add(key)
        log_names.add(row["log"])
    missing = sorted(set(required) - seen)
    require(not missing, f"Missing required tests: {missing}")
    return {"candidate": expected_candidate, "suites": len(suite_ids),
            "required": len(required), "passed": len(seen), "fixtures": fixtures_count}


def parse_json(text):
    def no_duplicate_keys(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "Duplicate JSON key")
            result[key] = value
        return result
    return json.loads(text, object_pairs_hook=no_duplicate_keys)


def load_json(path):
    return parse_json(Path(path).read_text(encoding="utf-8"))


def bound_text(root, reference):
    fields(reference, ("file", "sha256"), "proof reference")
    return read_log(root, reference["file"], reference["sha256"])


def archive_proof(root, artifact, report, platform):
    fields(artifact, ("file", "sha256"), "archive reference")
    digest_value(artifact["sha256"], SHA64, "archive digest")
    path, metadata = proof_path(root, artifact["file"])
    with path.open("rb") as handle:
        require(os.path.samestat(metadata, os.fstat(handle.fileno())), "Archive identity changed")
        actual = hashlib.file_digest(handle, "sha256").hexdigest()
        require(actual == artifact["sha256"] == report.get("sha256") and report.get("status") == "packaged",
                "Archive differs from official packaging receipt")
        if platform == "windows":
            require(PureWindowsPath(report["archive"]).name == path.name, "Windows archive name differs")
            with zipfile.ZipFile(handle) as archive:
                manifests = [i for i in archive.infolist() if i.filename.endswith("/release-manifest.json")]
                require(len(manifests) == 1 and manifests[0].file_size <= LOG_LIMIT,
                        "Missing or ambiguous packaged release manifest")
                raw = archive.read(manifests[0])
                require(hashlib.sha256(raw).hexdigest() == report.get("manifest_sha256"),
                        "Packaged release manifest differs from official report")
                build = parse_json(raw)
                require(build.get("source") == report.get("source"), "Windows build source differs from report")
        else:
            require(report.get("archive") == path.name, "Unix archive name differs")
            build = report
    return actual, build


def verify_promotion(promotion, proof_root, expected_candidate, expected_tree):
    """Check private review and native evidence for a stable candidate before publication."""
    digest_value(expected_candidate, SHA40, "expected candidate")
    digest_value(expected_tree, SHA40, "expected tree")
    fields(promotion, ("schema", "candidate", "tree", "plan", "receipt", "reviews", "platforms"), "promotion")
    require(type(promotion["schema"]) is int and promotion["schema"] == 1
            and promotion["candidate"] == expected_candidate and promotion["tree"] == expected_tree,
            "Promotion source identity mismatch")
    root = Path(proof_root)
    require(root.is_dir() and root.resolve() == root.absolute(), "Use a plain private proof directory")
    plan = parse_json(bound_text(root, promotion["plan"]))
    receipt = parse_json(bound_text(root, promotion["receipt"]))
    result = verify(plan, receipt, root, expected_candidate)
    binary_platforms = {}
    for suite in plan["suites"]:
        require(binary_platforms.setdefault(suite["binary_sha256"], suite["platform"]) == suite["platform"],
                "Test binary reused across platforms")
    reviews, reviewers = set(), set()
    require(isinstance(promotion["reviews"], list) and len(promotion["reviews"]) == 2, "Invalid reviews")
    for ref in promotion["reviews"]:
        review = parse_json(bound_text(root, ref))
        fields(review, ("candidate", "tree", "role", "reviewer", "verdict", "summary"), "review receipt")
        require(review["candidate"] == expected_candidate and review["tree"] == expected_tree
                and review["verdict"] == "APPROVE" and review["role"] in ("normal", "adversarial")
                and review["role"] not in reviews, "Review is stale, duplicated or not approved")
        for name in ("reviewer", "summary"):
            require(isinstance(review[name], str) and review[name].strip(), "Empty review evidence")
        reviewer = review["reviewer"].strip().casefold()
        require(reviewer not in reviewers, "Independent reviews require distinct reviewers")
        reviews.add(review["role"])
        reviewers.add(reviewer)
    require(reviews == {"normal", "adversarial"}, "Missing independent review")
    targets = {"windows": "x86_64-pc-windows-msvc", "linux": "x86_64-unknown-linux-gnu",
               "macos": "aarch64-apple-darwin"}
    artifacts, evidence_digests = {}, set()
    require(isinstance(promotion["platforms"], list) and len(promotion["platforms"]) == len(targets),
            "Invalid native platform receipts")
    for ref in promotion["platforms"]:
        native = parse_json(bound_text(root, ref))
        fields(native, ("candidate", "tree", "platform", "target", "status", "suites", "archive",
                        "build_receipt", "commands", "evidence", "plan_sha256", "receipt_sha256"), "native receipt")
        platform = native["platform"]
        require(platform in targets and platform not in artifacts and native["target"] == targets[platform]
                and native["candidate"] == expected_candidate and native["tree"] == expected_tree,
                "Native source or target mismatch")
        require(native["plan_sha256"] == promotion["plan"]["sha256"]
                and native["receipt_sha256"] == promotion["receipt"]["sha256"], "Native inventory receipts differ")
        require(native["status"] == "native-tested", f"{platform} is not native-tested: {native['status']}")
        suites = unique_names(native["suites"], "native suites")
        require(suites and suites == {s["id"] for s in plan["suites"] if s["platform"] == platform},
                "Native inventory differs from tested suites")
        evidence = bound_text(root, native["evidence"])
        require(unique_names(native["commands"], "native commands") and evidence.strip()
                and native["evidence"]["sha256"] not in evidence_digests, "Missing or reused native operation evidence")
        evidence_digests.add(native["evidence"]["sha256"])
        report = parse_json(bound_text(root, native["build_receipt"]))
        actual, build = archive_proof(root, native["archive"], report, platform)
        require(build.get("source") == {"commit": expected_candidate, "tree": expected_tree}, "Build source differs")
        metadata = build.get("build", {})
        require(metadata.get("release_channel") == "stable" and metadata.get("target") == targets[platform]
                and metadata.get("profile") == "release" and metadata.get("locked") is True and metadata.get("offline") is True,
                "Development or mismatched build cannot be promoted")
        artifacts[platform] = actual
    require(set(artifacts) == set(targets), "Missing native platform")
    return {**result, "tree": expected_tree, "platforms": sorted(artifacts), "archives": artifacts,
            "reviews": sorted(reviews), "status": "promotion-evidence-verified"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--proof-root", type=Path, required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--promotion", type=Path, help="Private promotion manifest; replaces --plan and --receipt")
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args()
    try:
        if args.promotion is None:
            require(args.plan is not None and args.receipt is not None, "--plan and --receipt are required")
            result = verify(load_json(args.plan), load_json(args.receipt), args.proof_root, args.candidate)
        else:
            require(args.plan is None and args.receipt is None, "Promotion binds its own plan and receipt")
            repo, root = args.repo.resolve(), args.proof_root.absolute()
            def git(*argv):
                return subprocess.check_output(["git", "-C", str(repo), *argv], text=True).strip()
            require(Path(git("rev-parse", "--show-toplevel")).resolve() == repo, "Use the checkout root")
            require(root.resolve() == root and not root.is_relative_to(repo) and args.promotion.absolute().parent == root,
                    "Promotion evidence must stay in the private proof directory outside the source checkout")
            require(git("rev-parse", "HEAD") == args.candidate and not git("status", "--porcelain", "--untracked-files=all"),
                    "Promotion requires the clean exact candidate checkout")
            path, metadata = proof_path(root, args.promotion.name)
            require(metadata.st_size <= LOG_LIMIT, "Promotion manifest exceeds size limit")
            with path.open("rb") as handle:
                require(os.path.samestat(metadata, os.fstat(handle.fileno())), "Promotion manifest identity changed")
                raw = handle.read(LOG_LIMIT + 1)
            require(len(raw) <= LOG_LIMIT, "Promotion manifest exceeds size limit")
            tree = git("rev-parse", "HEAD^{tree}")
            result = verify_promotion(parse_json(raw), root, args.candidate, tree)
            require(git("rev-parse", "HEAD") == args.candidate and git("rev-parse", "HEAD^{tree}") == tree
                    and not git("status", "--porcelain", "--untracked-files=all"), "Promotion source changed during verification")
            result["promotion_sha256"] = hashlib.sha256(raw).hexdigest()
    except (QualificationError, OSError, ValueError, TypeError, KeyError, AttributeError,
            subprocess.SubprocessError, zipfile.BadZipFile) as error:
        print(f"Qualification refused: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
