#requires -Version 7.2
# SPDX-License-Identifier: Apache-2.0
# No production paths or signing key. Every artifact, install root and
# synthetic GUI PE header lives in one disposable temporary directory.
# Optional CoreInspector must be a trusted checkout-built console CLI.
# Cargo may hard-link its executable. Copy it to a new independent file named
# agent-bridge.exe under target, and verify its SHA-256 against the built CLI
# before passing that absolute copy path to -CoreInspector.
[CmdletBinding()]
param([string]$CoreInspector)
Set-StrictMode -Version Latest
$qualifyCore=$PSBoundParameters.ContainsKey('CoreInspector')
$script:preserveTestRoot=$false
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'installer-core.ps1')
$testRoot=Join-Path ([IO.Path]::GetTempPath()) ('ab-i-'+[guid]::NewGuid().ToString('N'))
if ($qualifyCore -and [IO.Path]::GetPathRoot($testRoot) -ine 'C:\') { throw 'Core qualification requires a temporary directory on C:' }
[void][IO.Directory]::CreateDirectory($testRoot)
$key=[Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve]::CreateFromOid([Security.Cryptography.Oid]::new('1.2.840.10045.3.1.7')))
[byte[]]$spki=$key.ExportSubjectPublicKeyInfo()
$approved={param($operation,$destination,$version,$digest) $true}
$refused={param($operation,$destination,$version,$digest) $false}
$passed=[Collections.Generic.List[string]]::new()
function Check([bool]$Condition,[string]$Label) {
    if (!$Condition) { throw "Assertion failed: $Label" }
    $passed.Add($Label)
}
function Refuses([scriptblock]$Operation,[string]$Message,[string]$Label) {
    $err=$null
    try { & $Operation | Out-Null } catch { $err=$_.Exception.Message }
    Check ($null -ne $err -and $err -match $Message) "$Label (error=$err)"
}
function New-FixturePe([uint16]$Subsystem) {
    [byte[]]$pe=[byte[]]::new(256)
    $pe[0]=77;$pe[1]=90
    [BitConverter]::GetBytes([int]64).CopyTo($pe,60)
    [BitConverter]::GetBytes([uint32]0x4550).CopyTo($pe,64)
    [BitConverter]::GetBytes([uint16]0x8664).CopyTo($pe,68)
    [BitConverter]::GetBytes([uint16]80).CopyTo($pe,84)
    [BitConverter]::GetBytes([uint16]2).CopyTo($pe,86)
    [BitConverter]::GetBytes([uint16]0x20b).CopyTo($pe,88)
    [BitConverter]::GetBytes($Subsystem).CopyTo($pe,156)
    return ,$pe
}
function New-Fixture([string]$Version,[string]$Channel='stable',[switch]$BadInventory,[switch]$Traversal,$CoreSchema=7,[IO.Stream]$InspectorStream=$null,[scriptblock]$InspectorDescriptorEdit=$null,[switch]$DisguisedPe) {
    $dir=Join-Path $testRoot ('input-'+[guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($dir)
    $commit='0123456789abcdef0123456789abcdef01234567'
    $prefix="agent-bridge-$Version-windows-x64-"+$commit.Substring(0,12)
    $archive=Join-Path $dir ($prefix+'.zip')
    [byte[]]$pe=New-FixturePe 2
    $payload=[ordered]@{'agent-bridge-desktop-app.exe'=$pe;'resources/fixture.txt'=$script:Utf8.GetBytes("fixture $Version")}
    if ($DisguisedPe) { $payload['resources/image.txt']=$pe }
    if ($null -ne $InspectorStream) {
        if (!$InspectorStream.CanRead -or !$InspectorStream.CanSeek -or
            $InspectorStream.Length -lt 1 -or $InspectorStream.Length -gt $script:MaxFile) {
            throw 'Inspector fixture stream outside release bounds'
        }
        $payload['agent-bridge.exe']=$InspectorStream
        $payload['notices/core-inspector/index.json']=$script:Utf8.GetBytes('{"synthetic":true}')
    }
    $files=@(foreach($name in $payload.Keys){
        $data=$payload[$name]
        $digest=if ($data -is [IO.Stream]) { Hash-Stream $data } else { Hash-Bytes $data }
        @{path=$name;bytes=$data.Length;sha256=$digest}
    })
    if($BadInventory){$files[0].sha256='f'*64}
    $m=[ordered]@{schema=1;application='agent-bridge-desktop-app';version=$Version;
        source=@{commit=$commit;tree=('a'*40)};
        build=@{target='x86_64-pc-windows-msvc';profile='release';release_channel=$Channel;locked=$true;offline=$true;isolated_target=$true};
        binary=@{path='agent-bridge-desktop-app.exe';subsystem='windows-gui';sha256=$files[0].sha256};files=$files}
    if ($null -ne $CoreSchema) { $m.core_schema_version=$CoreSchema }
    if ($null -ne $InspectorStream) {
        $cliRecord=$files | Where-Object {$_.path -ceq 'agent-bridge.exe'}
        $noticeRecord=$files | Where-Object {$_.path -ceq 'notices/core-inspector/index.json'}
        $m.core_inspector=[ordered]@{path=$cliRecord.path;bytes=$cliRecord.bytes;sha256=$cliRecord.sha256;
            target='x86_64-pc-windows-msvc';subsystem='windows-cui';architecture='x64';pe_machine='0x8664';
            core_schema_version=$CoreSchema;rust_notices=@{path=$noticeRecord.path;sha256=$noticeRecord.sha256}}
    }
    if ($null -ne $InspectorDescriptorEdit) { [void](& $InspectorDescriptorEdit $m) }
    $payload['release-manifest.json']=$script:Utf8.GetBytes(($m|ConvertTo-Json -Depth 10 -Compress))
    if($Traversal){$payload['../escape.txt']=$script:Utf8.GetBytes('must never extract')}
    $raw=[IO.FileStream]::new($archive,'CreateNew','Write','None')
    try{
        $zip=[IO.Compression.ZipArchive]::new($raw,[IO.Compression.ZipArchiveMode]::Create,$true)
        try{
            foreach($name in $payload.Keys){
                $member=$zip.CreateEntry($prefix+'/'+$name)
                $member.ExternalAttributes=([int]0x81a40000)
                $out=$member.Open()
                try {
                    $data=$payload[$name]
                    if ($data -is [IO.Stream]) {
                        $data.Position=0
                        $data.CopyTo($out)
                        $data.Position=0
                    } else { $out.Write([byte[]]$data) }
                } finally { $out.Dispose() }
            }
        }finally{$zip.Dispose()}
    }finally{$raw.Dispose()}
    # This synthetic input is not an installed payload.
    $f=[IO.File]::OpenRead($archive)
    try{$digest=Hash-Stream $f}finally{$f.Dispose()}
    $sum=Join-Path $dir 'SHA256SUMS';$sig=Join-Path $dir 'SHA256SUMS.sig'
    [byte[]]$sumBytes=$script:Utf8.GetBytes($digest+'  '+[IO.Path]::GetFileName($archive)+[char]10)
    Write-New $sum $sumBytes
    Write-New $sig ($key.SignData($sumBytes,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.DSASignatureFormat]::Rfc3279DerSequence))
    return @{Archive=$archive;Sums=$sum;Signature=$sig}
}
function Apply([string]$Action,[string]$Root,$Fixture,[scriptblock]$Consent=$approved){
    Invoke-ReleaseInstall $Action $Root $spki $Consent $Fixture.Archive $Fixture.Sums $Fixture.Signature
}

# Test-only observations; the production installer does not consume these.
function Read-CoreFixtureWitness([string]$Root) {
    $fs=[AgentBridge.Installation.FileSystem]::new()
    $current=$null;$previous=$null
    try {
        $activation=Read-Activation $fs $Root
        $current=Open-RetainedRelease $fs $Root $activation.State.active $spki
        $previous=Open-RetainedRelease $fs $Root $activation.State.previous $spki
        $hashes=[ordered]@{}
        foreach ($name in $activation.Names) {
            $hashes[$name]=Hash-Stream ($fs.File((Join-Path $Root $name),'read').Stream)
        }
        return [ordered]@{selection=$activation.State;sequence=$activation.Sequence;records=$hashes;
            active_version=$current.Version;active_schema=$current.CoreSchema;
            previous_version=$previous.Version;previous_schema=$previous.CoreSchema}
    } finally { Close-Release $previous;Close-Release $current;$fs.Dispose() }
}

# Authenticate the complete retained package before returning its pinned
# inspector. The test's ephemeral signature does not attest the source build.
function Open-CoreFixtureInspector($Fs,[string]$Root,[string]$Id,[string]$SourceDigest) {
    return Open-RetainedCoreInspector $Fs $Root $Id $spki $SourceDigest
}

# One signed synthetic descriptor regression; no executable is launched.
function Test-SignedCoreInspectorDescriptor {
    $stream=[IO.MemoryStream]::new((New-FixturePe 3),$false)
    $wrongSubsystem=[IO.MemoryStream]::new((New-FixturePe 2),$false)
    try {
        $root=Join-Path $testRoot 'signed-core-inspector'
        $legacy=New-Fixture '2.4.0' -CoreSchema 8
        [void](Apply 'Install' $root $legacy)
        $fixture=New-Fixture '2.4.1' -CoreSchema 8 -InspectorStream $stream
        [void](Apply 'Update' $root $fixture)
        $id=(Read-InstallState $root).active
        $fs=[AgentBridge.Installation.FileSystem]::new()
        $release=$null
        try {
            $release=Open-RetainedRelease $fs $root $id $spki
            $descriptor=$release.CoreInspector
            $app=Join-Path (Join-Path (Join-Path $root 'releases') $id) 'app'
            Check ($null -ne $descriptor -and $descriptor.CoreSchema -eq 8 -and
                $descriptor.Path -ceq 'agent-bridge.exe' -and $descriptor.Bytes -eq $stream.Length -and
                $descriptor.Sha256 -ceq (Hash-Stream $stream) -and
                $descriptor.NoticePath -ceq 'notices/core-inspector/index.json') 'signed Core inspector descriptor binds exact release inventory'
            $inspectorPin=$fs.File((Join-Path $app $descriptor.Path),'read')
            $noticePin=$fs.File((Join-Path $app $descriptor.NoticePath),'read')
            $fs.CheckAll()
            Check ((Hash-Stream $inspectorPin.Stream) -ceq $descriptor.Sha256 -and
                (Hash-Stream $noticePin.Stream) -ceq $descriptor.NoticeSha256) 'verified retained inspector and notice match authenticated descriptor'
        } finally { Close-Release $release;$fs.Dispose() }

        $beforeRollback=Read-CoreFixtureWitness $root
        $unreachableConsent={throw 'unbound rollback unexpectedly reached consent'}
        Refuses { Invoke-ReleaseInstall 'Rollback' $root $spki $unreachableConsent } '^Rollback refused: managed startup Core database compatibility is not bound$' 'verified inspector does not authorize unbound rollback'
        Check (((Read-CoreFixtureWitness $root)|ConvertTo-Json -Depth 8 -Compress) -ceq
            ($beforeRollback|ConvertTo-Json -Depth 8 -Compress)) 'verified inspector refusal preserves exact activation history'

        $unreachableConsent={throw 'invalid descriptor unexpectedly reached consent'}
        $cases=@(
            @{Edit={param($m) $m.core_inspector.core_schema_version=7};Reason='^Invalid signed Core inspector descriptor$';Label='contradictory signed inspector schema'}
            @{Edit={param($m) $m.core_inspector.sha256='f'*64};Reason='^Invalid signed Core inspector inventory binding$';Label='inspector descriptor hash differs from inventory'}
            @{Edit={param($m) $m.core_inspector.rust_notices.sha256='f'*64};Reason='^Invalid signed Core inspector inventory binding$';Label='inspector notice descriptor hash differs from inventory'}
            @{Edit={param($m) $m.core_inspector.sha256='f'*64; ($m.files | Where-Object {$_.path -ceq 'agent-bridge.exe'}).sha256='f'*64};Reason='^Signed Core inspector member digest mismatch$';Label='descriptor and inventory agree but actual member digest differs'}
        )
        $invalidRoot=Join-Path $testRoot 'invalid-signed-core-inspector'
        foreach ($case in $cases) {
            $invalid=New-Fixture '2.4.1' -CoreSchema 8 -InspectorStream $stream -InspectorDescriptorEdit $case.Edit
            Refuses { Apply 'Install' $invalidRoot $invalid $unreachableConsent } $case.Reason $case.Label
        }
        $gui=New-Fixture '2.4.1' -CoreSchema 8 -InspectorStream $wrongSubsystem
        Refuses { Apply 'Install' $invalidRoot $gui $unreachableConsent } '^Expected a Windows x64 console Core inspector$' 'signed GUI image cannot qualify as console inspector'
        Check (!(Test-Path -LiteralPath $invalidRoot)) 'invalid signed inspector descriptors leave no installation root'
    } finally { $wrongSubsystem.Dispose();$stream.Dispose() }
}

function Test-CoreInspection([string]$Inspector,$Legacy,$Current) {
    if (![IO.Path]::IsPathFullyQualified($Inspector)) { throw 'CoreInspector requires an absolute checkout-built CLI path' }
    $exe=[IO.Path]::GetFullPath($Inspector)
    $checkoutTarget=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../target'))
    if (!$exe.StartsWith(($checkoutTarget+'\'),[StringComparison]::OrdinalIgnoreCase) -or
        [IO.Path]::GetFileName($exe) -ine 'agent-bridge.exe') { throw 'CoreInspector must be agent-bridge.exe under this checkout target directory' }
    $guard=[AgentBridge.Installation.FileSystem]::new()
    try {
        $cli=$guard.File($exe,'read')
        $reader=[IO.BinaryReader]::new($cli.Stream,[Text.Encoding]::UTF8,$true)
        try {
            if ($cli.Stream.Length -lt 94 -or $reader.ReadUInt16() -ne 0x5a4d) { throw 'CoreInspector must be a PE console executable' }
            $cli.Stream.Position=60
            $pe=$reader.ReadInt32()
            if ($pe -lt 64 -or [long]$pe+94 -gt $cli.Stream.Length) { throw 'Invalid CoreInspector PE header' }
            $cli.Stream.Position=$pe
            if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne 0x8664) { throw 'Expected x64 CoreInspector' }
            $cli.Stream.Position=$pe+20
            $size=$reader.ReadUInt16();$flags=$reader.ReadUInt16()
            if ($size -lt 70 -or [long]$pe+24+$size -gt $cli.Stream.Length -or
                ($flags -band 2) -eq 0 -or ($flags -band 0x2000) -ne 0 -or
                $reader.ReadUInt16() -ne 0x20b) { throw 'Invalid CoreInspector executable header' }
            $cli.Stream.Position=$pe+92
            if ($reader.ReadUInt16() -ne 3) { throw 'CoreInspector must use the console subsystem, not GUI' }
        } finally { $reader.Dispose() }
        $cliHash=Hash-Stream $cli.Stream
        $dataDir=Join-Path $testRoot ('core-inspection-'+[guid]::NewGuid().ToString('N'))
        $dataPin=$guard.CreateDirectory($dataDir,$false)
        $db=Join-Path $dataDir 'history.sqlite'
        $copyDb=Join-Path $dataDir 'history-copy.sqlite'
        $missing=Join-Path $dataDir 'missing.sqlite'

        function Invoke-CoreProbe([ValidateSet('init','inspect')][string]$Action,[string]$Database) {
            if (($Action -ceq 'init' -and $Database -cne $db) -or
                ($Action -ceq 'inspect' -and $Database -cne $copyDb -and $Database -cne $missing)) {
                throw 'Database path outside Core test fixture'
            }
            $guard.CheckAll()
            $start=[Diagnostics.ProcessStartInfo]::new()
            $start.FileName=$packaged.Pin.Path
            $start.WorkingDirectory=$dataDir
            $start.UseShellExecute=$false
            $start.CreateNoWindow=$true
            $start.RedirectStandardOutput=$true
            $start.RedirectStandardError=$true
            foreach ($arg in @('db',$Action,$Database)) { $start.ArgumentList.Add($arg) }
            $child=[Diagnostics.Process]::new()
            $child.StartInfo=$start
            $started=$false
            $exitConfirmed=$false
            $probeFailed=$false
            try {
                $started=$child.Start()
                if (!$started) { throw 'CoreInspector did not start' }
                $stdout=$child.StandardOutput.ReadToEndAsync()
                $stderr=$child.StandardError.ReadToEndAsync()
                $exitConfirmed=$child.WaitForExit(30000)
                if (!$exitConfirmed) {
                    $script:preserveTestRoot=$true
                    throw 'CoreInspector timed out'
                }
                if (!$stdout.Wait(5000) -or !$stderr.Wait(5000)) {
                    $script:preserveTestRoot=$true
                    throw 'CoreInspector output did not close'
                }
                return @{ExitCode=$child.ExitCode;Stdout=$stdout.GetAwaiter().GetResult();Stderr=$stderr.GetAwaiter().GetResult()}
            } catch {
                $probeFailed=$true
                throw
            } finally {
                # A stream read or wait can fail before exit is confirmed.
                # Use only the Process instance we started, never a PID lookup
                # or a tree kill. Even a failed Kill may race with normal exit.
                if ($started -and !$exitConfirmed) {
                    try { $exitConfirmed=$child.WaitForExit(0) } catch { }
                    if (!$exitConfirmed) {
                        try { $child.Kill() } catch { }
                        try { $exitConfirmed=$child.WaitForExit(5000) } catch { }
                    }
                    if (!$exitConfirmed) { $script:preserveTestRoot=$true }
                }
                try { $child.Dispose() } catch {
                    $script:preserveTestRoot=$true
                    if (!$probeFailed) { throw }
                }
            }
        }

        # Independent expected schemas are fixture declarations, never CLI input.
        $next=New-Fixture '2.4.1' -CoreSchema 8 -InspectorStream $cli.Stream
        $sameRoot=Join-Path $testRoot 'core-same-schema'
        [void](Apply 'Install' $sameRoot $Current)
        [void](Apply 'Update' $sameRoot $next)
        $crossRoot=Join-Path $testRoot 'core-cross-schema'
        [void](Apply 'Install' $crossRoot $Legacy)
        [void](Apply 'Update' $crossRoot $Current)
        $sameBefore=Read-CoreFixtureWitness $sameRoot
        $crossBefore=Read-CoreFixtureWitness $crossRoot
        Check ($sameBefore.active_version -cne $sameBefore.previous_version -and
            $sameBefore.active_schema -eq 8 -and $sameBefore.previous_schema -eq 8) 'distinct authenticated candidate fixtures declare the same Core schema'
        Check ($crossBefore.active_schema -eq 8 -and $crossBefore.previous_schema -eq 7) 'authenticated cross-schema fixture pair declares 8 and 7'

        # All negative cases exercise the same release loader as the launch
        # path. No executable is started until all refusals and the final
        # authenticated member check have succeeded.
        $fixtureId=$sameBefore.selection.active
        $appPath=Join-Path (Join-Path (Join-Path $sameRoot 'releases') $fixtureId) 'app'
        [void]$guard.Directory($appPath,$false)
        $memberPath=Join-Path $appPath 'agent-bridge.exe'
        Refuses {
            $attemptFs=[AgentBridge.Installation.FileSystem]::new()
            try { Open-CoreFixtureInspector $attemptFs $sameRoot $sameBefore.selection.previous $cliHash }
            finally { $attemptFs.Dispose() }
        } '^Inspector absent from authenticated manifest$' 'verified package without inspector cannot supply executable'

        # Change one byte of the test-owned extracted member, not the signed
        # ZIP or the checkout CLI. Restore only that byte before revalidation.
        $editFs=[AgentBridge.Installation.FileSystem]::new()
        try {
            $edit=$editFs.File($memberPath,'lock').Stream
            $originalByte=$edit.ReadByte()
            if ($originalByte -lt 0) { throw 'Empty inspector fixture' }
            $edit.Position=0
            $edit.WriteByte([byte]($originalByte -bxor 1))
            $edit.Flush($true)
        } finally { $editFs.Dispose() }
        try {
            Refuses {
                $attemptFs=[AgentBridge.Installation.FileSystem]::new()
                try { Open-CoreFixtureInspector $attemptFs $sameRoot $fixtureId $cliHash }
                finally { $attemptFs.Dispose() }
            } '^Installed payload changed$' 'modified inspector member refused before execution'
        } finally {
            $editFs=[AgentBridge.Installation.FileSystem]::new()
            try {
                $edit=$editFs.File($memberPath,'lock').Stream
                $edit.Position=0
                $edit.WriteByte([byte]$originalByte)
                $edit.Flush($true)
            } finally { $editFs.Dispose() }
        }

        # A new, unlisted member is refused by the exact inventory check.
        # Delete only the exact new handle, not an enumerated path.
        $foreignFs=[AgentBridge.Installation.FileSystem]::new()
        $foreign=$null
        try {
            $foreign=$foreignFs.File((Join-Path $appPath 'unlisted.exe'),'new')
            $foreign.Stream.Write($script:Utf8.GetBytes('unlisted test member; never execute'))
            $foreign.Stream.Flush($true)
            Refuses {
                $attemptFs=[AgentBridge.Installation.FileSystem]::new()
                try { Open-CoreFixtureInspector $attemptFs $sameRoot $fixtureId $cliHash }
                finally { $attemptFs.Dispose() }
            } '^Unexpected installed file or directory$' 'member outside authenticated inventory refused before execution'
        } finally {
            try { if ($null -ne $foreign) { $foreignFs.Remove($foreign) } }
            finally { $foreignFs.Dispose() }
        }

        $packaged=Open-CoreFixtureInspector $guard $sameRoot $fixtureId $cliHash
        Check ($packaged.MemberSha -ceq $cliHash -and
            $packaged.Pin.Path -ieq $memberPath) 'verified synthetic package supplies the exact pinned inspector'
        Check ($guard.Names($dataPin).Length -eq 0) 'Core fixture directory starts empty'
        $init=Invoke-CoreProbe 'init' $db
        Check ($init.ExitCode -eq 0) 'checkout CLI initializes a real isolated SQLite database'
        # Exercise both directions on the same fresh Core before taking the exclusive test pin.
        $pair=Join-Path $testRoot 'retained-pair'
        $config=Join-Path $testRoot 'managed.json'
        $argsList=@('gemini','workstation',$db,(Join-Path $testRoot 'oauth'),'https://bridge.example','18856',
            '--project',(Join-Path $testRoot 'workspace'),'--profile','read-only',
            '--missions-state',(Join-Path $testRoot 'missions'),'--missions-origin','https://missions.example',
            '--settings-dir',(Join-Path $testRoot 'settings'),'--lifecycle-dir',(Join-Path $testRoot 'lifecycle'))
        Write-New $config ($script:Utf8.GetBytes((@{version=1;arguments=$argsList}|ConvertTo-Json -Compress)))
        $beforeHash=(Get-FileHash -LiteralPath $db).Hash
        foreach ($version in '2.5.0','2.6.0') {
            $release=New-Fixture $version -CoreSchema 8 -InspectorStream $cli.Stream -InspectorDescriptorEdit {
                param($manifest) $manifest.managed_startup_protocol=1
            }
            [void](Apply 'Setup' $pair $release)
        }
        $installed=Read-InstallState $pair
        $back=Invoke-ReleaseInstall 'Rollback' $pair $spki $approved -ManagedConfig $config
        Check ($back.version -ceq '2.5.0' -and $back.high_water -ceq '2.6.0') 'verified rollback keeps the stable floor'
        Refuses { Invoke-ReleaseInstall 'RollForward' $pair $spki $refused -ManagedConfig $config } 'Operator refused' 'roll-forward requires separate consent'
        Check ((Read-InstallState $pair).active -ceq $installed.previous) 'refusal keeps the rollback active'
        $forward=Invoke-ReleaseInstall 'RollForward' $pair $spki $approved -ManagedConfig $config
        $selected=Read-InstallState $pair
        Check ($forward.status -ceq 'rolled-forward' -and $selected.active -ceq $installed.high_water -and
            $selected.previous -ceq $installed.previous -and $selected.high_water -ceq $installed.high_water -and
            (Get-FileHash -LiteralPath $db).Hash -ceq $beforeHash) 'roll-forward restores the exact retained version without changing Core'
        Refuses { Apply 'Update' $pair $release } 'downgrade or replay' 'round trip cannot authorize replay'
        $dbPin=$guard.File($db,'exclusive_read')
        Check ($dbPin.Stream.CanRead -and !$dbPin.Stream.CanWrite) 'exclusive source database pin is read-only'
        $dbHash=Hash-Stream $dbPin.Stream
        foreach ($suffix in @('-wal','-shm','-journal')) {
            $sidecarFs=[AgentBridge.Installation.FileSystem]::new()
            $sidecar=$null
            try {
                $sidecar=$sidecarFs.File(($db+$suffix),'new')
                $sidecar.Stream.Write($script:Utf8.GetBytes('synthetic sidecar'))
                $sidecar.Stream.Flush($true)
                Refuses { Copy-VerifiedCoreSnapshot $guard $db $copyDb } ('^Unexpected SQLite sidecar present: history\.sqlite'+[regex]::Escape($suffix)+'$') "unexpected SQLite sidecar $suffix refused before snapshot copy"
                Check (@($guard.Names($dataPin)) -notcontains 'history-copy.sqlite') "sidecar $suffix refusal creates no private copy"
            } finally {
                try { if ($null -ne $sidecar) { $sidecarFs.Remove($sidecar) } }
                finally { $sidecarFs.Dispose() }
            }
        }
        $snapshot=Copy-VerifiedCoreSnapshot $guard $db $copyDb
        Check ([object]::ReferenceEquals($snapshot.SourcePin,$dbPin)) 'verified snapshot retains exact exclusive source pin'
        $copyPin=$snapshot.CopyPin
        $copyHash=$snapshot.CopySha256
        Check ($copyPin.Stream.Length -eq $dbPin.Stream.Length -and $copyHash -ceq $dbHash) 'private SQLite byte copy matches exclusive source pin'
        $probe=Invoke-CoreProbe 'inspect' $copyDb
        Check ($probe.ExitCode -eq 0) 'checkout CLI inspects the verified private SQLite copy'
        $observed=Read-Json ($script:Utf8.GetBytes($probe.Stdout))
        Check (($observed.schema_version -is [int] -or $observed.schema_version -is [long]) -and
            ($observed.pending_migrations -is [int] -or $observed.pending_migrations -is [long]) -and
            $observed.pending_migrations -eq 0) 'Core inspection returns an integer schema with no pending migrations'
        Check ($observed.schema_version -eq $sameBefore.previous_schema -and
            $observed.schema_version -eq $sameBefore.active_schema) 'real inspected schema matches both authenticated same-schema fixtures'
        Check ($observed.schema_version -eq $crossBefore.active_schema -and
            $observed.schema_version -ne $crossBefore.previous_schema) 'real inspected schema is incompatible with the authenticated older target'

        $absent=Invoke-CoreProbe 'inspect' $missing
        Check ($absent.ExitCode -eq 1 -and !$absent.Stdout.Trim() -and
            $absent.Stderr.StartsWith('agent-bridge:')) 'real Core inspector rejects a missing copy'
        Check (((@($guard.Names($dataPin)) | Sort-Object) -join '|') -ceq 'history-copy.sqlite|history.sqlite') 'no missing copy or SQLite sidecars created by inspection'

        # An isolated inspected copy does not bind the managed startup database.
        $unreachableConsent={throw 'rollback unexpectedly asked for consent'}
        Refuses { Invoke-ReleaseInstall 'Rollback' $sameRoot $spki $unreachableConsent } '^Rollback refused: managed startup Core database compatibility is not bound$' 'same-schema rollback refuses an unbound database before consent'
        Refuses { Invoke-ReleaseInstall 'Rollback' $crossRoot $spki $unreachableConsent } 'Core schema changes from 8 to 7' 'code-only rollback refuses unequal signed metadata before consent'
        $sameAfter=Read-CoreFixtureWitness $sameRoot
        $crossAfter=Read-CoreFixtureWitness $crossRoot
        Check (($sameAfter|ConvertTo-Json -Depth 8 -Compress) -ceq ($sameBefore|ConvertTo-Json -Depth 8 -Compress)) 'same-schema observation and database-binding refusal preserve activation records'
        Check (($crossAfter|ConvertTo-Json -Depth 8 -Compress) -ceq ($crossBefore|ConvertTo-Json -Depth 8 -Compress)) 'cross-schema observations and metadata refusal preserve activation records'
        Confirm-VerifiedCoreSnapshot $guard $snapshot
        Check ((Hash-Stream $dbPin.Stream) -ceq $dbHash) 'real SQLite bytes remain unchanged after inspection and installer observations'
        Check ((Hash-Stream $copyPin.Stream) -ceq $copyHash) 'verified private SQLite copy bytes remain unchanged after inspection'
        Check ((Hash-Stream $cli.Stream) -ceq $cliHash) 'CoreInspector bytes remain unchanged'
        Check ((Hash-Stream $packaged.Pin.Stream) -ceq $packaged.MemberSha) 'executed authenticated inspector member bytes remain unchanged'
        return [ordered]@{inspector_sha256=$cliHash;database_sha256=$dbHash;private_copy_sha256=$copyHash;
            source_exclusive_read=$true;
            inspector_fixture_archive_sha256=$packaged.ArchiveSha;inspector_fixture_manifest_sha256=$packaged.ManifestSha;
            inspector_fixture_member=$packaged.Member;inspector_fixture_member_sha256=$packaged.MemberSha;
            synthetic_inspector_membership_qualified=$true;
            observed_schema=$observed.schema_version;pending_migrations=$observed.pending_migrations;
            same_schema=$sameAfter;cross_schema=$crossAfter;missing_copy_exit_code=$absent.ExitCode;
            database_gate_qualified=$false;package_binary_provenance_qualified=$false;gui_launched=$false}
    } finally { $guard.Dispose() }
}

try {
    Test-SignedCoreInspectorDescriptor
    # Benign contention using ordinary independent .NET handles, never
    # attempting a path redirection exploit or touching a non-fixture object.
    $pinRoot=Join-Path $testRoot 'handle-fixtures'
    [void][IO.Directory]::CreateDirectory($pinRoot)
    $dataPath=Join-Path $pinRoot 'editor.txt'
    [IO.File]::WriteAllText($dataPath,'original editor contents')
    $fs=[AgentBridge.Installation.FileSystem]::new()
    try {
        $directory=$fs.Directory($pinRoot,$false)
        $data=$fs.File($dataPath,'read')
        Refuses { [IO.Directory]::Move($pinRoot,($pinRoot+'-moved')) } '(access|denied|used|sharing)' 'held directory blocks ordinary rename'
        Refuses { [IO.File]::WriteAllText($dataPath,'should not overwrite') } '(access|denied|used|sharing)' 'held file blocks competing editor write'
        Check ((Hash-Stream $data.Stream) -ceq (Hash-Bytes $script:Utf8.GetBytes('original editor contents'))) 'held file bytes unchanged'
        $pending=$fs.File((Join-Path $pinRoot 'new.pending'),'new')
        $pending.Stream.Write($script:Utf8.GetBytes('new activation'))
        $pending.Stream.Flush($true)
        $competitor=Join-Path $pinRoot 'published.json'
        [IO.File]::WriteAllText($competitor,'other editor')
        Refuses { $fs.RenameNew($pending,'published.json') } '(Win32 80|Win32 183|Win32 32|Win32 5)' 'native publication refuses existing name'
        Check ([IO.File]::ReadAllText($competitor) -ceq 'other editor') 'competing publication preserved'
        $fs.Remove($pending)
        $owned=Join-Path $pinRoot 'owned'
        [void]$fs.CreateDirectory($owned,$true)
        Write-New (Join-Path $owned 'our-file.txt') ($script:Utf8.GetBytes('ours')) $fs
        $foreign=Join-Path $owned 'editor-file.txt'
        [IO.File]::WriteAllText($foreign,'unrelated editor data')
        Refuses { $fs.RemoveCreatedUnder($owned) } 'not empty' 'cleanup refuses nonempty owned directory'
        Check ([IO.File]::ReadAllText($foreign) -ceq 'unrelated editor data') 'cleanup never deletes unowned editor data'
        Check (!(Test-Path -LiteralPath (Join-Path $owned 'our-file.txt'))) 'cleanup removes only exact newly created handle'
    } finally { $fs.Dispose() }
    $editor=[IO.FileStream]::new($dataPath,'Open','ReadWrite','ReadWrite, Delete')
    $fs=[AgentBridge.Installation.FileSystem]::new()
    try {
        Refuses { $fs.File($dataPath,'read') } 'Win32 32' 'existing writer prevents verification'
        Refuses { $fs.File($dataPath,'delete') } 'Win32 32' 'existing writer prevents deletion'
        $editor.Position=0
        $editBytes=$script:Utf8.GetBytes('editor retained')
        $editor.Write($editBytes);$editor.SetLength($editBytes.Length);$editor.Flush($true)
    } finally { $fs.Dispose();$editor.Dispose() }
    Check ([IO.File]::ReadAllText($dataPath) -ceq 'editor retained') 'editor can finish its own change after refusal'
    # Identity refusal for two ordinary hard links within this test root.
    $link=Join-Path $pinRoot 'second-link.txt'
    New-Item -ItemType HardLink -Path $link -Target $dataPath | Out-Null
    $fs=[AgentBridge.Installation.FileSystem]::new()
    try { Refuses { $fs.File($dataPath,'delete') } 'hard-link identity refused' 'hard-linked object rejected' }
    finally { $fs.Dispose() }
    Check ([IO.File]::ReadAllText($link) -ceq 'editor retained') 'other link remains intact'

    $root=Join-Path $testRoot 'Programs/AgentBridge'
    $private=Join-Path $testRoot 'AgentBridge'
    [void][IO.Directory]::CreateDirectory($private)
    $sentinel=Join-Path $private 'operator-state.txt'
    Write-New $sentinel ($script:Utf8.GetBytes('preserve me'))
    $a=New-Fixture '2.2.0' -DisguisedPe
    $b=New-Fixture '2.3.0'
    $c=New-Fixture '2.4.0'
    $dev=New-Fixture '9.0.0' 'development'
    $bad=New-Fixture '2.5.0' -BadInventory
    $unsafe=New-Fixture '2.5.1' -Traversal
    $unsigned=New-Fixture '2.2.1'
    [IO.File]::Delete($unsigned.Signature)
    Refuses {Apply 'Install' $root $unsigned} '(Win32 2|Win32 3|Cannot find|does not exist)' 'unsigned refused'
    Check (!(Test-Path -LiteralPath $root)) 'unsigned install creates no root'
    $tampered=New-Fixture '2.2.2'
    $edit=[IO.FileStream]::new($tampered.Archive,'Append','Write','None')
    try{$edit.WriteByte(1)}finally{$edit.Dispose()}
    Refuses {Apply 'Install' $root $tampered} 'digest' 'tampered signed archive refused'
    Refuses {Apply 'Install' $root $dev} 'channel' 'development channel refused even when signed'
    Refuses {Apply 'Install' $root $unsafe} 'Unsafe archive' 'signed traversal refused'
    Refuses {Apply 'Install' $root $a $refused} 'refused installation' 'consent refusal'
    Check (!(Test-Path -LiteralPath $root)) 'no root before consent'
    $r=Apply 'Install' $root $a
    Check ($r.version -ceq '2.2.0' -and (Test-Path -LiteralPath $r.executable -PathType Leaf)) 'signed stable x64 install'
    $state1=Read-InstallState $root
    Refuses { Invoke-ReleaseInstall 'RollForward' $root $spki $approved } '^No retained roll-forward target$' 'roll-forward requires an explicit prior rollback'
    $noConsent={throw 'validation requested consent'}
    $stage=[IO.Path]::ChangeExtension($a.Archive,$null)
    Refuses { Invoke-ReleaseInstall 'Setup' $root $spki $noConsent $b.Archive $b.Sums $b.Signature -SetupSha256 ('0'*64) } 'Setup archive changed' 'setup refuses another signed archive before consent'
    Refuses { Apply 'VerifySetup' $root $a $noConsent } 'Win32 [23]' 'setup verification requires staged bytes'
    [IO.Compression.ZipFile]::ExtractToDirectory($a.Archive,[IO.Path]::GetDirectoryName($stage))
    Refuses { Apply 'VerifySetup' $root $a $noConsent } 'Authenticode required on 2 of 2 images' 'setup rejects unsigned images even with a text extension'
    [IO.File]::AppendAllText((Join-Path $stage 'resources/fixture.txt'),'changed')
    Refuses { Apply 'VerifySetup' $root $a $noConsent } 'Installed payload changed' 'setup refuses a changed resource before checking signatures'
    Check ((Read-InstallState $root).active -ceq $state1.active) 'setup validation cannot activate a release'
    $activeFile=Join-Path (Join-Path (Join-Path $root 'releases') $state1.active) 'app/resources/fixture.txt'
    $editor=[IO.FileStream]::new($activeFile,'Open','ReadWrite','ReadWrite, Delete')
    try {
        Refuses {Apply 'Update' $root $b} 'Win32 32' 'active editor refuses update before activation'
        Check ((Read-InstallState $root).active -ceq $state1.active) 'editor contention preserves old activation'
        Check ($editor.Length -eq 13) 'editor handle remains valid'
    } finally { $editor.Dispose() }
    Refuses {Apply 'Update' $root $a} 'downgrade or replay' 'same-version replay refused'
    Refuses {Apply 'Update' $root $b $refused} 'refused operation' 'update consent refusal'
    Check ((Read-InstallState $root).active -ceq $state1.active) 'refused update preserves activation'
    Refuses {Apply 'Update' $root $bad} 'differs from signed release manifest' 'signed bad file hash refused'
    Check ((Read-InstallState $root).active -ceq $state1.active) 'failed extraction preserves activation'
    $r=Apply 'Update' $root $b
    Check ($r.version -ceq '2.3.0') 'authenticated upgrade'
    $state2=Read-InstallState $root
    Refuses { Invoke-ReleaseInstall 'RollForward' $root $spki $noConsent } '^No retained roll-forward target$' 'roll-forward cannot select an older version'
    $editor=[IO.FileStream]::new($activeFile,'Open','ReadWrite','ReadWrite, Delete')
    try {
        Refuses {Invoke-ReleaseInstall 'Rollback' $root $spki $approved} 'Win32 32' 'previous release editor refuses rollback'
        Check ((Read-InstallState $root).active -ceq $state2.active) 'rollback contention preserves active selection'
    } finally { $editor.Dispose() }
    Check ($state2.previous -ceq $state1.active -and $state2.high_water -ceq $state2.active) 'retained signed rollback target'
    $retained=Join-Path (Join-Path (Join-Path $root 'releases') $state1.active) 'SHA256SUMS.sig'
    $original=Read-Small $retained 1024
    $broken=[byte[]]$original.Clone();$broken[$broken.Length-1]=$broken[$broken.Length-1] -bxor 1
    [IO.File]::WriteAllBytes($retained,$broken)
    Refuses {Invoke-ReleaseInstall 'Rollback' $root $spki $approved} 'signature is invalid' 'tampered rollback signature refused'
    Check ((Read-InstallState $root).active -ceq $state2.active) 'invalid rollback leaves active unchanged'
    [IO.File]::WriteAllBytes($retained,$original)
    $beforeRollback=Read-CoreFixtureWitness $root
    Check ($beforeRollback.active_schema -eq 7 -and $beforeRollback.previous_schema -eq 7) 'rollback fixtures carry equal authenticated Core schema metadata'
    $unreachableConsent={throw 'rollback unexpectedly asked for consent'}
    Refuses { Invoke-ReleaseInstall 'Rollback' $root $spki $unreachableConsent } '^Rollback refused: managed startup Core database compatibility is not bound$' 'same-schema rollback refuses before consent without a bound database'
    $afterRollback=Read-CoreFixtureWitness $root
    Check (($afterRollback|ConvertTo-Json -Depth 8 -Compress) -ceq ($beforeRollback|ConvertTo-Json -Depth 8 -Compress)) 'unbound rollback preserves exact activation records and high-water mark'
    Refuses {Apply 'Update' $root $b} 'downgrade or replay' 'refused rollback does not reset stable floor'
    $migrationRoot=Join-Path $testRoot 'migration-install'
    $legacy=New-Fixture '2.3.3' -CoreSchema 7
    $migrating=New-Fixture '2.4.0' -CoreSchema 8
    $unqualified=New-Fixture '2.3.3' -CoreSchema $null
    $malformed=New-Fixture '2.4.1' -CoreSchema '8'
    Refuses { Apply 'Install' $migrationRoot $malformed } 'Invalid signed Core schema version' 'signed nonnumeric schema refused'
    Check (!(Test-Path -LiteralPath $migrationRoot)) 'bad schema never creates an installation'
    $unreachableConsent={throw 'rollback unexpectedly asked for consent'}
    foreach ($old in @($legacy,$unqualified)) {
        $qualificationRoot=Join-Path $migrationRoot ([guid]::NewGuid().ToString('N'))
        [void](Apply 'Install' $qualificationRoot $old)
        [void](Apply 'Update' $qualificationRoot $migrating)
        $beforeRollback=Read-InstallState $qualificationRoot | ConvertTo-Json -Compress
        $reason=if ($old -eq $legacy) {'Core schema changes from 8 to 7'} else {'authenticated Core schema metadata required'}
        Refuses { Invoke-ReleaseInstall 'Rollback' $qualificationRoot $spki $unreachableConsent } $reason 'incompatible or unspecified Core schema refuses rollback'
        Check ((Read-InstallState $qualificationRoot | ConvertTo-Json -Compress) -ceq $beforeRollback) 'Core refusal preserves the active release and high-water mark'
    }
    # Prepare and close an authenticated release without publishing its
    # activation (interruption before commit). A later update may reuse it.
    $fs=[AgentBridge.Installation.FileSystem]::new()
    $candidate=$null
    try {
        $candidate=Open-VerifiedRelease $fs $c.Archive $c.Sums $c.Signature $spki
        $destination=Join-Path (Join-Path $root 'releases') $candidate.Id
        [void]$fs.CreateDirectory($destination,$true)
        $writer=$fs.File((Join-Path $destination $candidate.Name),'new').Stream
        $candidate.Stream.Position=0;$candidate.Stream.CopyTo($writer);$writer.Flush($true)
        Write-New (Join-Path $destination 'SHA256SUMS') $candidate.Sums $fs
        Write-New (Join-Path $destination 'SHA256SUMS.sig') $candidate.Signature $fs
        Copy-VerifiedPayload $fs $candidate (Join-Path $destination 'app')
    } finally { Close-Release $candidate;$fs.Dispose() }
    $stagedFile=Join-Path $destination 'app/resources/fixture.txt'
    $stagedBytes=[IO.File]::ReadAllBytes($stagedFile)
    $foreignBytes=[IO.File]::ReadAllBytes($activeFile)
    $beforeMixed=Read-InstallState $root | ConvertTo-Json -Compress
    Check ($stagedBytes.Length -eq $foreignBytes.Length -and (Hash-Bytes $stagedBytes) -cne (Hash-Bytes $foreignBytes)) 'mixed fixture has a distinct digest at the same length'
    [IO.File]::WriteAllBytes($stagedFile,$foreignBytes)
    try {
        Refuses {Apply 'Update' $root $c} 'Installed payload changed' 'mixed provenance refused on resume'
        Check ((Read-InstallState $root | ConvertTo-Json -Compress) -ceq $beforeMixed) 'mixed provenance preserves activation'
        Check ((Hash-Bytes ([IO.File]::ReadAllBytes($stagedFile))) -ceq (Hash-Bytes $foreignBytes)) 'mixed provenance preserves staged bytes'
    } finally {
        [IO.File]::WriteAllBytes($stagedFile,$stagedBytes)
    }
    $stranded=Join-Path $root ('.state-'+[guid]::NewGuid().ToString('N')+'.pending')
    [IO.File]::WriteAllText($stranded,'incomplete unpublished state')
    $view=Invoke-ReleaseInstall 'Inspect' $root $spki $approved
    Check ($view.version -ceq '2.3.0') 'interruption before activation preserves old release'
    $r=Apply 'Update' $root $c
    Check ($r.version -ceq '2.4.0') 'verified stranded release reused without overwrite'
    Check ([IO.File]::ReadAllText($stranded) -ceq 'incomplete unpublished state') 'unpublished state not removed or interpreted'
    $view=Invoke-ReleaseInstall 'Inspect' $root $spki $approved
    Check ($view.version -ceq '2.4.0' -and $view.channel -ceq 'stable') 'verified current activation'
    $beforeUninstall=Read-InstallState $root
    $editor=[IO.FileStream]::new($activeFile,'Open','ReadWrite','ReadWrite, Delete')
    try {
        Refuses {Invoke-ReleaseInstall 'Uninstall' $root $spki $approved} 'Win32 32' 'uninstall refuses editor in a retained release'
        Check ((Read-InstallState $root).active -ceq $beforeUninstall.active) 'uninstall preflight preserves activation'
        Check ($editor.Length -eq 13) 'uninstall does not invalidate editor handle'
    } finally { $editor.Dispose() }
    Refuses {Invoke-ReleaseInstall 'Uninstall' $root $spki $refused} 'refused uninstall' 'uninstall consent required'
    $r=Invoke-ReleaseInstall 'Uninstall' $root $spki $approved
    Check ($r.status -ceq 'uninstalled' -and !(Test-Path -LiteralPath (Join-Path $root 'releases'))) 'authenticated payload removed'
    Check ([IO.File]::ReadAllText($sentinel) -ceq 'preserve me') 'operator state preserved'
    Check ($null -eq (Read-InstallState $root)) 'uninstall leaves durable deactivation record'
    # A crash after deactivation but before cleanup leaves the payload
    # untouched and never selects it on restart. No real process is killed.
    $interruptedRoot=Join-Path $testRoot 'interrupted-uninstall'
    [void](Apply 'Install' $interruptedRoot $a)
    $fs=[AgentBridge.Installation.FileSystem]::new()
    try {
        [void]$fs.Lock((Join-Path $interruptedRoot 'install.lock'))
        $before=Read-Activation $fs $interruptedRoot
        Write-InstallState $fs $interruptedRoot $before ([ordered]@{schema=1;channel='stable';active=$null;previous=$null;high_water=$null})
    } finally { $fs.Dispose() }
    Refuses {Invoke-ReleaseInstall 'Inspect' $interruptedRoot $spki $approved} 'Installation is absent' 'interrupted removal remains inactive'
    Refuses {Apply 'Install' $interruptedRoot $b} 'unrelated retained releases' 'no automatic purge of interrupted removal'
    Check (Test-Path -LiteralPath (Join-Path (Join-Path (Join-Path $interruptedRoot 'releases') $state1.active) 'app/resources/fixture.txt')) 'interrupted removal preserves retained bytes'
    $coreEvidence=$null
    if ($qualifyCore) { $coreEvidence=Test-CoreInspection $CoreInspector $legacy $migrating }
    $report=@{status='PASS';checks=$passed.Count;labels=$passed;temporary_only=$true;real_key_used=$false;programs_executed=$qualifyCore}
    if ($qualifyCore) { $report.core_inspection=$coreEvidence }
    Write-Output ($report|ConvertTo-Json -Compress -Depth 8)
} finally {
    $key.Dispose()
    if ($script:preserveTestRoot) { Write-Warning "CoreInspector cleanup uncertain; fixture preserved: $testRoot" }
    else { [IO.Directory]::Delete($testRoot,$true) }
}
