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
        commands = []
        for name in ("ci.yml", "desktop-unix.yml"):
            text = (workflows / name).read_text(encoding="utf-8").replace("\\\n", "")
            self.assertIn("apt-get update", text, name)
            for step in text.split("\n      - "):
                filters = [line for line in step.splitlines() if line.strip().startswith("sudo find /etc/apt/sources.list.d ")]
                if filters or "apt-get update" in step:
                    self.assertEqual(len(filters), 1, step)
                    self.assertEqual(step.count("apt-get update"), 1, step)
                    self.assertLess(step.index(filters[0]), step.index("apt-get update"), step)
                    commands.append(shlex.split(filters[0]))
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
