#requires -Version 7.2
# SPDX-License-Identifier: Apache-2.0
# Opt-in historical release qualification; test-installer.ps1 remains synthetic.
# Use official Windows x64 ZIPs with SHA256SUMS and SHA256SUMS.sig together
# beside each archive, or in its local signatures directory if both are absent.
# No installed program or database, application launch, signing or private key.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Archive233,
    [Parameter(Mandatory)][string]$Archive240
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'installer-core.ps1')

# Read only the exact pinned public-key declaration, never execute the entry point.
$entry=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'install-release.ps1'))
$matches=[regex]::Matches($entry,'(?m)^\[byte\[\]\]\$publicKey=\[Convert\]::FromBase64String\(''([A-Za-z0-9+/]+={0,2})''\)\r?$')
if ($matches.Count -ne 1) { throw 'Expected exactly one pinned release public key' }
[byte[]]$spki=[Convert]::FromBase64String($matches[0].Groups[1].Value)

function Open-HistoricalInput([string]$Archive,[string]$Version,$Fs) {
    if (![IO.Path]::IsPathFullyQualified($Archive)) { throw 'Absolute archive path required' }
    $archivePath=[IO.Path]::GetFullPath($Archive)
    $name=[IO.Path]::GetFileName($archivePath)
    if ($name -cnotmatch ('^agent-bridge-'+[regex]::Escape($Version)+'-windows-x64-[0-9a-f]{12}\.zip$')) {
        throw "Expected the historical Windows x64 archive for $Version"
    }
    $dir=[IO.Path]::GetDirectoryName($archivePath)
    $archivePin=$Fs.File($archivePath,'read')
    $dirPin=$Fs.Directory($dir,$false)
    $names=@($Fs.Names($dirPin))
    $hasSums=$names -contains 'SHA256SUMS'
    $hasSignature=$names -contains 'SHA256SUMS.sig'
    if ($hasSums -ne $hasSignature) { throw 'Incomplete adjacent signature pair; refusing fallback' }
    $pairDir=$dir
    if (!$hasSums) { $pairDir=Join-Path $dir 'signatures' }
    $sums=Join-Path $pairDir 'SHA256SUMS'
    $signature=Join-Path $pairDir 'SHA256SUMS.sig'
    $pins=[ordered]@{Archive=$archivePin;Sums=$Fs.File($sums,'read');Signature=$Fs.File($signature,'read')}
    if (!$hasSums) {
        $names=@($Fs.Names($dirPin))
        if ($names -contains 'SHA256SUMS' -or $names -contains 'SHA256SUMS.sig') {
            throw 'Adjacent signature pair changed during selection'
        }
    }
    $digests=[ordered]@{}
    foreach ($kind in $pins.Keys) { $digests[$kind]=Hash-Stream ($pins[$kind].Stream) }
    return [pscustomobject]@{Version=$Version;Archive=$archivePath;Sums=$sums;Signature=$signature;
        Name=$name;Id=([IO.Path]::GetFileNameWithoutExtension($name)+'-'+$digests.Archive);
        Pins=$pins;Digests=$digests}
}

function Get-ActivationSnapshot([string]$Root) {
    $fs=[AgentBridge.Installation.FileSystem]::new()
    try {
        $read=Read-Activation $fs $Root
        $hashes=[ordered]@{}
        foreach ($name in $read.Names) {
            $hashes[$name]=Hash-Stream ($fs.File((Join-Path $Root $name),'read').Stream)
        }
        return [pscustomobject]@{State=$read.State;Sequence=$read.Sequence;Records=$hashes}
    } finally { $fs.Dispose() }
}

$local=[Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
if (!$local -or ![IO.Path]::IsPathFullyQualified($local)) { throw 'Local application directory unavailable' }
$temp=[IO.Path]::GetFullPath((Join-Path $local 'Temp'))
if ([IO.Path]::GetPathRoot($temp) -ine 'C:\') { throw 'An existing current-user temporary directory on C: is required' }

$guard=[AgentBridge.Installation.FileSystem]::new()
$inputs=@()
$testRoot=$null
$owned=$false
$cleaned=$false
try {
    # Keep every input open read-only, with writes/deletes denied, across the test.
    $inputs=@((Open-HistoricalInput $Archive233 '2.3.3' $guard),
              (Open-HistoricalInput $Archive240 '2.4.0' $guard))
    $old=$inputs[0];$new=$inputs[1]
    [void]$guard.Directory($temp)
    $testRoot=Join-Path $temp ('ab-install-signed-'+[guid]::NewGuid().ToString('N'))
    $rootPin=$guard.CreateDirectory($testRoot,$false)
    $owned=$true

    # Test-only consent is bound to this exact newly created root and release digest.
    $expectedConsent=@{'Install|2.3.3'=$old.Digests.Archive;
        'Update|2.4.0'=$new.Digests.Archive;'Uninstall|2.4.0'=$new.Digests.Archive}
    $approved={
        param($operation,$destination,$version,$digest)
        $label="$operation|$version"
        if ($destination -ine $testRoot -or !$expectedConsent.ContainsKey($label) -or
            $digest -cne $expectedConsent[$label]) { throw 'Unexpected fixture consent scope' }
        return $true
    }.GetNewClosure()
    $neverConsent={throw 'Historical rollback unexpectedly asked for consent'}

    $r=Invoke-ReleaseInstall 'Install' $testRoot $spki $approved $old.Archive $old.Sums $old.Signature
    $initial=Get-ActivationSnapshot $testRoot
    if ($r.status -cne 'installed' -or $r.version -cne $old.Version -or
        $initial.Sequence -ne 1 -or $initial.State.active -cne $old.Id -or
        $initial.State.high_water -cne $old.Id -or $null -ne $initial.State.previous) {
        throw 'Historical install did not select the exact 2.3.3 archive'
    }

    $r=Invoke-ReleaseInstall 'Update' $testRoot $spki $approved $new.Archive $new.Sums $new.Signature
    $before=Get-ActivationSnapshot $testRoot
    if ($r.status -cne 'installed' -or $r.version -cne $new.Version -or
        $before.Sequence -ne 2 -or $before.State.active -cne $new.Id -or
        $before.State.high_water -cne $new.Id -or $before.State.previous -cne $old.Id -or
        $before.Records['state-00000001.json'] -cne $initial.Records['state-00000001.json']) {
        throw 'Historical update did not retain the exact release pair'
    }

    $rollbackError=$null
    try { Invoke-ReleaseInstall 'Rollback' $testRoot $spki $neverConsent | Out-Null }
    catch { $rollbackError=$_.Exception.Message }
    if ($rollbackError -cne 'Rollback refused: authenticated Core schema metadata required for both releases') {
        throw "Unexpected historical rollback outcome: $rollbackError"
    }
    $after=Get-ActivationSnapshot $testRoot
    if (($before | ConvertTo-Json -Depth 8 -Compress) -cne ($after | ConvertTo-Json -Depth 8 -Compress)) {
        throw 'Historical rollback changed the activation history or high-water mark'
    }
    $view=Invoke-ReleaseInstall 'Inspect' $testRoot $spki $neverConsent
    if ($view.status -cne 'verified' -or $view.version -cne '2.4.0' -or $view.high_water -cne '2.4.0') {
        throw 'Historical rollback did not preserve a verified active 2.4.0 release'
    }

    # No recursive path deletion. Only clean the exact release pair in the
    # create-new fixture root, using the engine's authenticated removal.
    $fs=[AgentBridge.Installation.FileSystem]::new()
    try {
        $releasePin=$fs.Directory((Join-Path $testRoot 'releases'))
        $actual=@($fs.Names($releasePin)|Sort-Object)
        $expected=@(@($old.Id,$new.Id)|Sort-Object)
        if (($actual -join '|') -cne ($expected -join '|')) { throw 'Unexpected fixture inventory; preserve it' }
    } finally { $fs.Dispose() }
    $rootPin.Check()
    $removed=Invoke-ReleaseInstall 'Uninstall' $testRoot $spki $approved
    if ($removed.status -cne 'uninstalled' -or (Test-Path -LiteralPath (Join-Path $testRoot 'releases')) -or
        $null -ne (Read-InstallState $testRoot)) { throw 'Fixture cleanup did not complete' }
    $cleaned=$true
} finally {
    try {
        $guard.CheckAll()
        foreach ($release in $inputs) {
            foreach ($kind in $release.Pins.Keys) {
                if ((Hash-Stream ($release.Pins[$kind].Stream)) -cne $release.Digests[$kind]) {
                    throw "Historical input changed: $($release.Version) $kind"
                }
            }
        }
    } finally {
        $guard.Dispose()
        if ($owned -and !$cleaned) { Write-Warning "Fixture preserved for explicit recovery: $testRoot" }
    }
}
# Keep the small inert activation receipts and lock; never delete a directory
# by an unpinned path, or automatically purge an interrupted fixture.
Write-Output (@{status='PASS';scenario='signed-historical-rollback';rollback_refusal=$rollbackError;
    active_before_cleanup=$after.State.active;previous_before_cleanup=$after.State.previous;
    high_water_before_cleanup=$after.State.high_water;activation_records=$after.Records;
    inputs=@($inputs|ForEach-Object { @{version=$_.Version;archive=$_.Name;sha256=$_.Digests} });
    inputs_unchanged=$true;verified_payload_removed=$true;receipt_root=$testRoot;
    temporary_only=$true;public_key_only=$true;programs_executed=$false}|ConvertTo-Json -Compress -Depth 8)
