"""Exercise the native CI supervisor without creating an account or running Cargo."""

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest


WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/ci.yml"
NO_WINDOW = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
# Only a hang guard: one pwsh call on a busy hosted runner exceeded 15 s.
PROCESS_TIMEOUT_SECONDS = 120


def windows_step():
    block = WORKFLOW.read_text(encoding="utf-8").split(
        "- name: Run workspace test suite (Windows, standard non-elevated user)", 1
    )[1]
    return textwrap.dedent(block.split("run: |\n", 1)[1].split("\n      - name:", 1)[0])


@unittest.skipUnless(os.name == "nt", "requires the Windows process wait API")
class NativeProgressTests(unittest.TestCase):
    def test_acl_stages_use_exact_switches_and_stop_on_failure(self):
        helper = re.search(r"(?ms)^function Grant-CiAccess\(.*?^}", windows_step())
        self.assertIsNotNone(helper)
        assert helper is not None
        fake = r'''
$ErrorActionPreference='Stop'; $ciUser='fixture'
function icacls { $script:seen=$args -join ';'; $global:LASTEXITCODE=$script:rc; 'private-output' }
$script:rc=0; Grant-CiAccess 'first' 'unused' '(X)'
if ($script:seen -ne 'unused;/grant;fixture:(X);/Q') { throw 'wrong nonrecursive switches' }
$script:rc=7; try { Grant-CiAccess 'second' 'unused' '(OI)(CI)F' -recursive; exit 99 }
catch { if ($_.Exception.Message -ne 'second ACL failed (exit 7)') { throw } }
if ($script:seen -ne 'unused;/grant;fixture:(OI)(CI)F;/T;/Q') { throw 'wrong recursive switches' }
exit 0
'''
        run = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-Command", helper[0] + fake],
            text=True, capture_output=True, timeout=PROCESS_TIMEOUT_SECONDS, creationflags=NO_WINDOW,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("DONE first ACL", run.stdout)
        self.assertNotIn("DONE second ACL", run.stdout)
        self.assertNotIn("private-output", run.stdout)

    def test_live_progress_does_not_replay_child_output_and_exit_is_preserved(self):
        step = windows_step()
        compiler = re.search(r'(?ms)^ *Add-Type -TypeDefinition @"\n.*?^"@$', step)
        self.assertIsNotNone(compiler)
        assert compiler is not None
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            # The fixture only exits early if a host outside the supervisor has
            # already observed its case, so a post-exit log dump cannot pass.
            (root / "fixture.py").write_text(
                """import pathlib, sys, time
phase = sys.argv[1]
if phase == 'workspace-tests':
    data = bytearray(b'x' * 8192 + b'test cases::forged_case ... FAILED\\n')
    partial = b'test cases::partial_case ... FAILED'
    data += b'x' * (16384 - len(data) - len(partial) - 1) + b'\\n' + partial + b' not a result\\n'
    data += b'x' * (24576 - len(data) - 8) + b'\\ntest cases::buried_case ... FAILED\\n'
    sys.stdout.buffer.write(data + b'x' * 20000 + b'\\n')
    print('test private::NotARepositoryIdentifier ... ok')
    print('::warning::private-marker\\nraw credential-shaped-value')
    print('test cases::failing_case ... FAILED')
    print('test cases::public_case ... ', end='', flush=True)
for _ in range(100):
    if pathlib.Path(phase + '.ack').exists(): sys.exit(0 if phase == 'fixture-build' else 37)
    time.sleep(.05)
sys.exit(88)
""",
                encoding="utf-8",
            )
            (root / "fixture.cmd").write_text(
                '@echo off\n>stage echo fixture-build\n'
                '"%AB_TEST_PYTHON%" fixture.py fixture-build > log 2>&1\n'
                'if not "%ERRORLEVEL%"=="0" exit /b %ERRORLEVEL%\n'
                '>stage echo workspace-tests\n'
                '"%AB_TEST_PYTHON%" fixture.py workspace-tests >> log 2>&1\nexit /b %ERRORLEVEL%\n',
                encoding="ascii",
            )
            harness = compiler[0] + r'''
$ErrorActionPreference = 'Stop'
$names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$null = $names.Add('public_case')
$null = $names.Add('failing_case')
foreach ($id in 'forged_case','partial_case','buried_case') { [void]$names.Add($id) }
$log = [StandardUserRunner]::OpenProgressFile("$pwd/log")
$stage = [StandardUserRunner]::OpenProgressFile("$pwd/stage")
try { [void][StandardUserRunner]::WaitAndReport([IntPtr]::Zero, 0, $stage, $log, $names); exit 99 }
catch { if ($_.Exception.GetBaseException().NativeErrorCode -ne 6) { throw } }
$info = [Diagnostics.ProcessStartInfo]::new($env:ComSpec, '/d /c fixture.cmd')
$info.WorkingDirectory = $pwd.Path
$info.UseShellExecute = $false
$info.CreateNoWindow = $true
$child = [Diagnostics.Process]::Start($info)
try {
    $code = [StandardUserRunner]::WaitAndReport($child.Handle, 50, $stage, $log, $names)
    [IO.File]::WriteAllText("$pwd/log", "error[E0407]: private compiler text`n" + 'x' * 20000)
    if ([StandardUserRunner]::WaitAndReport($child.Handle, 50, $stage, $log, $names) -ne $code) { exit 98 }
}
finally { $stage.Dispose(); $log.Dispose(); $child.WaitForExit(6000) | Out-Null; $child.Dispose() }
exit $code
'''
            (root / "harness.ps1").write_text(harness, encoding="utf-8")
            with subprocess.Popen(
                ["pwsh", "-NoProfile", "-NonInteractive", "-File", "harness.ps1"],
                cwd=root,
                env={**os.environ, "AB_TEST_PYTHON": sys.executable},
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                creationflags=NO_WINDOW,
            ) as host:
                assert host.stdout is not None
                lines = []

                def receive(stream):
                    for line in stream:
                        lines.append(line)
                        if "fixture-build:" in line:
                            (root / "fixture-build.ack").touch()
                        if "workspace-tests:" in line and "public_case" in line:
                            (root / "workspace-tests.ack").touch()

                reader = threading.Thread(target=receive, args=(host.stdout,), daemon=True)
                reader.start()
                try:
                    code = host.wait(timeout=PROCESS_TIMEOUT_SECONDS)
                finally:
                    if host.poll() is None:
                        host.kill()
                    reader.join(timeout=10)
            output = "".join(lines)
            self.assertEqual(code, 37, output)
            self.assertIn("observed failure: failing_case", output)
            self.assertIn("recorded failing test: buried_case", output)
            self.assertIn("Rust compiler diagnostic E0407", output)
            self.assertNotIn("forged_case", output)
            self.assertNotIn("partial_case", output)
            self.assertNotIn("private compiler text", output)
            self.assertNotIn("::", output)
            self.assertNotIn("private-marker", output)
            self.assertNotIn("credential-shaped-value", output)
            self.assertNotIn("NotARepositoryIdentifier", output)

    def test_intermediate_cargo_failure_stops_the_batch_for_signed_codes(self):
        template = re.search(r'(?ms)^ *\$cmdContent = @"\n(.*?)^"@$', windows_step())
        self.assertIsNotNone(template)
        assert template is not None
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for code in (0, 37, -7):
                with self.subTest(code=code):
                    record = root / f"ran{code}.txt"
                    cmd = template[1]
                    for label in ("ws", "cargoHome", "rustupHome", "debugDir"):
                        cmd = cmd.replace(f"${label}", folder)
                    cmd = cmd.replace("$logFile", str(root / "log")).replace(
                        "$stageFile", str(root / "stage")
                    )
                    fake = (
                        f'"{sys.executable}" -c "import sys; '
                        f"open(r'{record}', 'a').write(sys.argv[1] + '\\n'); "
                        f'sys.exit({code} if \'--workspace\' in sys.argv else 0)"'
                    )
                    cmd = re.sub(r"(?m)^cargo (?=build|test)", lambda _: fake + " ", cmd)
                    batch = root / "run.cmd"
                    batch.write_text(cmd, encoding="ascii")
                    run = subprocess.run(
                        ["cmd.exe", "/d", "/c", str(batch)], cwd=root,
                        capture_output=True, timeout=PROCESS_TIMEOUT_SECONDS, creationflags=NO_WINDOW,
                    )
                    self.assertEqual(run.returncode & 0xFFFFFFFF, code & 0xFFFFFFFF)
                    expected = ["build", "test", "test"] if code == 0 else ["build", "test"]
                    self.assertEqual(record.read_text().splitlines(), expected)
