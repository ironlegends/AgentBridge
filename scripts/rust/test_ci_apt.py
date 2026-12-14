# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest


class AptSourcesTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux", "Ubuntu runner tools")
    def test_only_active_microsoft_entries_are_removed(self):
        workflows = Path(__file__).resolve().parents[2] / ".github/workflows"
        texts = [(workflows / name).read_text(encoding="utf-8").replace("\\\n", "") for name in ("ci.yml", "desktop-unix.yml")]
        commands = [
            shlex.split(line)
            for text in texts
            for line in text.splitlines()
            if line.strip().startswith("sudo find /etc/apt/sources.list.d ")
        ]
        self.assertEqual(len(commands), sum(text.count("apt-get update") for text in texts))
        for command in commands:
            with self.subTest(command=command), tempfile.TemporaryDirectory() as tmp:
                mixed = Path(tmp, "microsoft-prod.list")
                ubuntu = Path(tmp, "ubuntu.sources")
                keep = "deb http://archive.ubuntu.com/ubuntu noble main # packages.microsoft.com\n"
                stanza = "# packages.microsoft.com\nTypes: deb\nURIs: http://archive.ubuntu.com/ubuntu\n"
                mixed.write_text(keep + "deb [arch=amd64] https://packages.microsoft.com/ubuntu/24.04/prod noble main\n")
                ubuntu.write_text(stanza)
                subprocess.run(["find", tmp, *command[3:]], check=True)
                self.assertTrue(mixed.exists() and ubuntu.exists())
                self.assertEqual(mixed.read_text(), keep)
                self.assertEqual(ubuntu.read_text(), stanza)
