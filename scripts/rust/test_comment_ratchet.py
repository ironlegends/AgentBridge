# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import comment_ratchet
from comment_ratchet import collect, findings, new_debt, scan_rust_comments


class CommentRatchetTests(unittest.TestCase):
    def test_base_tree_batches_duplicate_blobs_and_keeps_each_paths_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)

            def git(*args):
                return subprocess.check_output(["git", "-C", tmp, *args])

            git("init", "--quiet")
            git("config", "core.autocrlf", "false")
            for i in range(35):
                (repo / f"test {i}.rs").write_bytes(b"/// Docs\n// TODO: review\n")
            (repo / "empty.rs").write_bytes(b"")
            git("add", ".")
            tree = git("write-tree").decode().strip()
            expected = collect(repo)
            (repo / "test 0.rs").write_text("// Changed locally\n", encoding="utf-8")
            with patch.object(comment_ratchet, "scan_rust_comments", wraps=scan_rust_comments) as scan:
                self.assertEqual(collect(repo, tree), expected)
                self.assertEqual(scan.call_count, 36)
            self.assertEqual(len(new_debt(expected["findings"], collect(repo)["findings"])), 1)

    def test_base_tree_rejects_incomplete_or_mismatched_batch_output(self):
        tree = b"100644 blob abc\tfile.rs\0"
        for payload in (b"abc missing\n", b"def blob 0\n\n", b"abc blob 4\nabc\n", b"abc blob 0\n\nextra"):
            with self.subTest(payload=payload), patch("subprocess.check_output", side_effect=[tree, payload]):
                with self.assertRaises(ValueError):
                    collect(Path("."), "HEAD")

    def test_literals_are_not_comments_and_lifetimes_are_not_strings(self):
        source = '''
const RAW: &str = r###"// TODO: data, not a comment
/* FIXME: still data */"###;
const BYTE: &[u8] = br#"// HACK data"#;
let url = "https://example.test/TODO";
let escaped = "\\\" // XXX data";
let slash = '/';
fn value<'a>(input: &'a str) { // TODO: real work
}
'''
        comments = scan_rust_comments(source)
        self.assertEqual(len(comments), 1)
        self.assertEqual(comments[0]["line"], 8)
        self.assertIn("real work", comments[0]["text"])

    def test_nested_blocks_and_documentation_are_preserved(self):
        source = '''/** Public contract: input must outlive the operation. */
/* Safety: outer /* nested */ explanation. */
// SAFETY: the retained owner keeps this pointer alive.
// TODO: replace the temporary adapter.
// ----------------
'''
        comments = scan_rust_comments(source)
        self.assertEqual(len(comments), 5)
        self.assertTrue(comments[0]["documentation"])
        self.assertEqual([f["rule"] for f in findings("src/lib.rs", source)],
                         ["deferred-work", "decorative-divider"])

    def test_moving_a_comment_does_not_create_a_new_allowance(self):
        old = findings("src/lib.rs", "// TODO: existing debt\n")
        moved = findings("src/lib.rs", "\n\n// TODO: existing debt\n")
        self.assertEqual(new_debt(moved, old), [])
        changed = findings("src/lib.rs", "// TODO: unrelated debt\n")
        self.assertEqual(len(new_debt(changed, old)), 1)
        duplicated = findings("src/lib.rs", "// TODO: existing debt\n// TODO: existing debt\n")
        self.assertEqual(len(new_debt(duplicated, old)), 1)
        relocated = findings("src/other.rs", "// TODO: existing debt\n")
        self.assertEqual(len(new_debt(relocated, old)), 1)

    def test_urls_and_useful_explanations_are_not_debt(self):
        source = '''// https://example.test/docs
// Keep the handle open until the child has inherited it.
// SAFETY: only the owned process group is addressed.
/// Example: let value = 3;
'''
        self.assertEqual(findings("src/lib.rs", source), [])


if __name__ == "__main__":
    unittest.main()
