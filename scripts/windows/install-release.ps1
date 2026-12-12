#requires -Version 7.2
# SPDX-License-Identifier: Apache-2.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Install','Update','Setup','VerifySetup','Rollback','RollForward','Uninstall','Inspect','Launch')]
    [string]$Action,
    [string]$Archive,
    [string]$Checksums,
    [string]$Signature,
    [ValidatePattern('\A[0-9a-f]{64}\z')]
    [string]$SetupSha256,
    [switch]$GuiConsent
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne [Runtime.InteropServices.Architecture]::X64) {
    throw 'The installer is Windows x64 only.'
}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal=[Security.Principal.WindowsPrincipal]::new($identity)
    if ($identity.IsSystem -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run as the ordinary current user, never as Administrator or SYSTEM.'
    }
} finally { $identity.Dispose() }
# This is the existing release verifier's public SPKI; no caller-controlled
# key, development-channel switch, force flag, or custom installation path.
[byte[]]$publicKey=[Convert]::FromBase64String('MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEvfb40j/SVBYRKs/WFR+hdO+S4R46q7KUA5bfSpOXeYoT+phJWq2mMqLxDzfJfo988WEyCJ/vrPQM5YElWffbSg==')
. (Join-Path $PSScriptRoot 'installer-core.ps1')
$local=[Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
if (!$local -or ![IO.Path]::IsPathFullyQualified($local)) { throw 'Current-user local application directory unavailable.' }
# Never target the operator's separate AgentBridge application-data folder.
$root=Join-Path $local 'Programs/AgentBridge'
# Public Launch has no caller path. This is the fixed current-user file.
$managedConfig=Join-Path (Join-Path $local 'AgentBridge') 'workstation-app.json'
if ($Action -in 'Install','Update','Setup','VerifySetup') {
    if (!$Archive -or !$Checksums -or !$Signature) { throw 'Explicit archive, SHA256SUMS, and SHA256SUMS.sig paths are required.' }
    $Archive=[IO.Path]::GetFullPath($Archive)
    $Checksums=[IO.Path]::GetFullPath($Checksums)
    $Signature=[IO.Path]::GetFullPath($Signature)
} elseif ($Archive -or $Checksums -or $Signature) {
    throw 'This action uses only the retained authenticated releases.'
}
if ($SetupSha256 -and $Action -notin 'Setup','VerifySetup') { throw 'Unexpected setup pin.' }
if ($Action -eq 'Setup' -and $GuiConsent -and !$SetupSha256) { throw 'Missing setup pin.' }
function Assert-LocalQuiescence {
    # Do not terminate or enumerate other application families. A running
    # Agent Bridge desktop (including a portable instance) requires the
    # operator to close it themselves before installation/activation.
    if (Get-Process -Name 'agent-bridge-desktop-app' -ErrorAction SilentlyContinue) {
        throw 'Close Agent Bridge normally before changing its selected release.'
    }
}
$consent={
    param($operation,$destination,$version,$digest)
    if (![Environment]::UserInteractive -or (!$GuiConsent -and [Console]::IsInputRedirected)) {
        throw 'Interactive local operator consent required.'
    }
    Assert-LocalQuiescence
    if ($GuiConsent) {
        # The native setup may request a GUI instead of a terminal. This is
        # not an approval switch: the default is No and only a real local
        # button decision can return Yes. No Web or silent approval path.
        Add-Type -AssemblyName System.Windows.Forms
        $message = "Action: $operation" + [Environment]::NewLine +
            "Destination: $destination" + [Environment]::NewLine +
            "Authenticated stable version: $version" + [Environment]::NewLine +
            "Archive SHA-256: $digest" + [Environment]::NewLine +
            "Only application code is changed; operator state is retained. Back up private data and preserve the audit history for each version."
        $answer = [Windows.Forms.MessageBox]::Show($message, 'Agent Bridge - local release consent',
            [Windows.Forms.MessageBoxButtons]::YesNo,
            [Windows.Forms.MessageBoxIcon]::Warning,
            [Windows.Forms.MessageBoxDefaultButton]::Button2)
        return $answer -eq [Windows.Forms.DialogResult]::Yes
    }
    Write-Host "Action: $operation"
    Write-Host "Destination: $destination"
    Write-Host "Authenticated stable version: $version"
    Write-Host "Archive SHA-256: $digest"
    Write-Host 'No services, registry, startup entries or operator data are changed.'
    if ($operation -in 'Rollback','RollForward') {
        Write-Host 'Only application code changes. Back up private data and preserve the audit history for each version.'
    }
    if ($operation -eq 'Uninstall') { Write-Host 'Only authenticated installer-owned packages are removed. Private state is retained.' }
    $challenge="$operation $version"
    return ((Read-Host "Type exactly '$challenge' to proceed") -ceq $challenge)
}
if ($Action -in 'Launch','Rollback','RollForward') {
    if (!(Test-ExactAbsolutePath $managedConfig)) { throw 'Managed operation refused: guarded configuration is absent or invalid' }
    $result=Invoke-ReleaseInstall $Action $root $publicKey $consent -ManagedConfig $managedConfig
} else {
    $result=Invoke-ReleaseInstall $Action $root $publicKey $consent $Archive $Checksums $Signature -SetupSha256 $SetupSha256
}
$result | ConvertTo-Json -Depth 5
