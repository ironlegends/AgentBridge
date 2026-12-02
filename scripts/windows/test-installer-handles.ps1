#requires -Version 7.2
# SPDX-License-Identifier: Apache-2.0
# Fixture-only: real SQLite from Windows' inbox library, synthetic data,
# no signed release, private state, or installer action.
[CmdletBinding()]
param(
    [switch]$Child,
    [switch]$TimeoutChild,
    [string]$ExpectedHash,
    [string]$ExpectedIdentity,
    [long]$DecoyHandle,
    [string]$DecoyIdentity,
    [long]$InheritedHandle
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if (!$IsWindows -or [IntPtr]::Size -ne 8) { throw 'Windows x64 fixture required' }

Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class InstallerHandleFixture {
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
    static extern int sqlite3_open_v2([MarshalAs(UnmanagedType.LPUTF8Str)] string path,
        out IntPtr db,int flags,IntPtr vfs);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
    static extern int sqlite3_exec(IntPtr db,[MarshalAs(UnmanagedType.LPUTF8Str)] string sql,
        IntPtr callback,IntPtr argument,out IntPtr error);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
    static extern void sqlite3_free(IntPtr error);
    [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
    static extern int sqlite3_close(IntPtr db);
    [StructLayout(LayoutKind.Sequential)]
    struct Information {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Creation,Access,Write;
        public uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
    }
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool GetFileInformationByHandle(IntPtr handle,out Information info);
    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool DuplicateHandle(IntPtr sourceProcess,SafeFileHandle source,IntPtr targetProcess,
        out SafeFileHandle target,uint access,bool inherit,uint options);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,
        uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll")]
    public static extern IntPtr GetConsoleWindow();

    public static void CreateDatabase(string path) {
        if(File.Exists(path))throw new IOException("Fixture database already exists");
        IntPtr db=IntPtr.Zero;
        try {
            int result=sqlite3_open_v2(path,out db,6,IntPtr.Zero);
            if(result!=0)throw new IOException("Fixture SQLite open: "+result);
            result=sqlite3_exec(db,"PRAGMA journal_mode=DELETE; CREATE TABLE fixture(value TEXT NOT NULL); INSERT INTO fixture VALUES ('isolated-handle-witness');",
                IntPtr.Zero,IntPtr.Zero,out IntPtr error);
            if(error!=IntPtr.Zero)sqlite3_free(error);
            if(result!=0)throw new IOException("Fixture SQLite create: "+result);
        } finally {
            if(db!=IntPtr.Zero&&sqlite3_close(db)!=0)throw new IOException("Fixture SQLite close failed");
        }
    }
    public static string Identity(long handle) {
        if(!GetFileInformationByHandle(new IntPtr(handle),out var info))return "";
        return info.Volume.ToString("x8")+":"+info.IndexHigh.ToString("x8")+info.IndexLow.ToString("x8");
    }
    public static SafeFileHandle InheritableDecoy(SafeFileHandle file) {
        var self=GetCurrentProcess();
        if(!DuplicateHandle(self,file,self,out var copy,0,true,2))
            throw new IOException("Fixture decoy duplication failed");
        return copy;
    }
    public static int CompetingOpen(string path,bool write) {
        using var handle=CreateFileW(path,write?0x40000000u:0x80000000u,7,
            IntPtr.Zero,3,0x80,IntPtr.Zero);
        return handle.IsInvalid?Marshal.GetLastWin32Error():0;
    }
}
'@

function Digest([IO.Stream]$Stream) {
    $Stream.Position=0
    $hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Stream)).ToLowerInvariant()
    $Stream.Position=0
    return $hash
}

if ($Child) {
    # Only a copied script in our disposable C: fixture may exercise the child.
    if ([IO.Path]::GetPathRoot($PSScriptRoot) -ine 'C:\' -or
        [IO.Path]::GetFileName($PSScriptRoot) -cnotmatch '^ab-handle-fixture-[0-9a-f]{32}$' -or
        $InheritedHandle -le 0 -or $DecoyHandle -le 0 -or
        $ExpectedHash -cnotmatch '^[0-9a-f]{64}$' -or !$ExpectedIdentity -or !$DecoyIdentity) { exit 80 }
    try {
        if ([InstallerHandleFixture]::GetConsoleWindow() -ne [IntPtr]::Zero) { exit 81 }
        if ([InstallerHandleFixture]::Identity($InheritedHandle) -cne $ExpectedIdentity) { exit 82 }
        # A numeric value may be reused by the loader. Compare physical object
        # identity rather than assuming that a missing handle number is invalid.
        if ([InstallerHandleFixture]::Identity($DecoyHandle) -ceq $DecoyIdentity) { exit 83 }
        $handle=[Microsoft.Win32.SafeHandles.SafeFileHandle]::new([IntPtr]$InheritedHandle,$true)
        try {
            $stream=[IO.FileStream]::new($handle,[IO.FileAccess]::Read,1,$false)
            try {
                [byte[]]$header=[byte[]]::new(16)
                $stream.ReadExactly($header,0,$header.Length)
                if ([Text.Encoding]::ASCII.GetString($header) -cne ('SQLite format 3'+[char]0)) { exit 84 }
                if ((Digest $stream) -cne $ExpectedHash) { exit 85 }
                $db=Join-Path $PSScriptRoot 'history.sqlite'
                if ([InstallerHandleFixture]::CompetingOpen($db,$false) -ne 32 -or
                    [InstallerHandleFixture]::CompetingOpen($db,$true) -ne 32) { exit 86 }
                if ($TimeoutChild) { [Threading.Thread]::Sleep(60000); exit 87 }
            } finally { $stream.Dispose() }
        } finally { $handle.Dispose() }
        exit 73
    } catch {
        [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'child-error.txt'),$_.Exception.ToString())
        exit 90
    }
}

if ($TimeoutChild -or $InheritedHandle -ne 0 -or $DecoyHandle -ne 0 -or $ExpectedHash -or $ExpectedIdentity -or $DecoyIdentity) {
    throw 'Child inputs are not accepted in fixture parent mode'
}
Add-Type -Path (Join-Path $PSScriptRoot 'installer-fs.cs')
$temp=[IO.Path]::GetTempPath()
if ([IO.Path]::GetPathRoot($temp) -ine 'C:\') { throw 'Fixture requires C: temporary storage' }
$root=Join-Path $temp ('ab-handle-fixture-'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($root)
$passed=[Collections.Generic.List[string]]::new()
function Check([bool]$Condition,[string]$Label) {
    if (!$Condition) { throw "Assertion failed: $Label" }
    $passed.Add($Label)
}
function Refuses([scriptblock]$Action,[string]$Reason,[string]$Label) {
    $failure=$null
    try { & $Action | Out-Null } catch { $failure=$_.Exception }
    Check ($null -ne $failure -and $failure.ToString() -match $Reason) $Label
}
$fs=$null;$decoy=$null;$decoyCopy=$null;$success=$null;$timeout=$null;$cleanupUncertain=$false
try {
    $db=Join-Path $root 'history.sqlite'
    $copy=Join-Path $root 'fixture-child.ps1'
    $decoyPath=Join-Path $root 'decoy.txt'
    [InstallerHandleFixture]::CreateDatabase($db)
    [IO.File]::WriteAllBytes($copy,[IO.File]::ReadAllBytes($PSCommandPath))
    [IO.File]::WriteAllText($decoyPath,'unrelated inheritable synthetic handle')
    $seed=[IO.File]::OpenRead($db)
    try { $expected=Digest $seed;$identity=[InstallerHandleFixture]::Identity($seed.SafeFileHandle.DangerousGetHandle().ToInt64()) }
    finally { $seed.Dispose() }
    Check (![string]::IsNullOrEmpty($identity)) 'real closed SQLite fixture has an exact physical identity'

    $shared=[AgentBridge.Installation.FileSystem]::new()
    $other=[AgentBridge.Installation.FileSystem]::new()
    try {
        [void]$shared.File($db,'read')
        Refuses { $shared.File($db,'exclusive_read') } 'Incompatible file capability' 'ordinary cached pin cannot satisfy exclusive read'
        Refuses { $other.File($db,'exclusive_read') } 'Win32 32' 'existing reader prevents exclusive read acquisition'
    } finally { $other.Dispose();$shared.Dispose() }

    $fs=[AgentBridge.Installation.FileSystem]::new()
    $directory=$fs.Directory($root)
    $inputPin=$fs.File($db,'exclusive_read')
    $image=$fs.File((Join-Path $PSHOME 'pwsh.exe'),'read')
    [void]$fs.File($copy,'read')
    Check ($inputPin.Stream.CanRead -and !$inputPin.Stream.CanWrite) 'exclusive database pin is read-only'
    Check ([object]::ReferenceEquals($inputPin,$fs.File($db,'exclusive_read'))) 'same exact exclusive capability is retained'
    Refuses { $fs.File($db,'read') } 'Incompatible file capability' 'exclusive pin cannot silently become shared mode'
    Check ([InstallerHandleFixture]::CompetingOpen($db,$false) -eq 32 -and
        [InstallerHandleFixture]::CompetingOpen($db,$true) -eq 32) 'parent observes real sharing violations for read and write'
    Check ((Digest $inputPin.Stream) -ceq $expected) 'pinned database bytes match before handoff'

    $decoy=[IO.File]::OpenRead($decoyPath)
    $decoyCopy=[InstallerHandleFixture]::InheritableDecoy($decoy.SafeFileHandle)
    $decoyNumber=$decoyCopy.DangerousGetHandle().ToInt64()
    $decoyIdentity=[InstallerHandleFixture]::Identity($decoyNumber)
    Check (![string]::IsNullOrEmpty($decoyIdentity)) 'unrelated inheritable handle is a distinct real disk object'
    [string[]]$arguments=@('-NoLogo','-NoProfile','-NonInteractive','-File',$copy,'-Child',
        '-ExpectedHash',$expected,'-ExpectedIdentity',$identity,'-DecoyHandle',"$decoyNumber",
        '-DecoyIdentity',$decoyIdentity,'-InheritedHandle')
    $cleanupUncertain=$true
    $success=$fs.RunRestrictedChild($image,$directory,$inputPin,$arguments,20000)
    $cleanupUncertain=$false
    $childErrorPath=Join-Path $root 'child-error.txt'
    $childError=if ([IO.File]::Exists($childErrorPath)) { [IO.File]::ReadAllText($childErrorPath) } else { '' }
    Check (!$success.TimedOut -and $success.ExitCode -eq 73 -and $success.ProcessId -gt 0) "hidden exact child reads inherited SQLite identity and bytes, sees sharing violations, excludes decoy, and exits 73 (exit=$($success.ExitCode), timed_out=$($success.TimedOut), child_error=$childError)"

    [string[]]$timeoutArguments=@('-NoLogo','-NoProfile','-NonInteractive','-File',$copy,'-Child','-TimeoutChild',
        '-ExpectedHash',$expected,'-ExpectedIdentity',$identity,'-DecoyHandle',"$decoyNumber",
        '-DecoyIdentity',$decoyIdentity,'-InheritedHandle')
    $cleanupUncertain=$true
    $timeout=$fs.RunRestrictedChild($image,$directory,$inputPin,$timeoutArguments,4000)
    $cleanupUncertain=$false
    Check ($timeout.TimedOut -and $timeout.ExitCode -eq 0xAB01 -and $timeout.ProcessId -gt 0) 'timeout terminates exact owned Job and confirms child exit'
    Check ([InstallerHandleFixture]::CompetingOpen($db,$false) -eq 32) 'parent retains exclusive read after child cleanup'
    Check ((Digest $inputPin.Stream) -ceq $expected) 'original database bytes remain unchanged'
    $fs.CheckAll()
    $fs.Dispose();$fs=$null
    Check ([InstallerHandleFixture]::CompetingOpen($db,$false) -eq 0) 'disposal releases exclusive file access'
    foreach ($suffix in @('-wal','-shm','-journal')) {
        Check (![IO.File]::Exists($db+$suffix)) "no SQLite sidecar $suffix created"
    }
} finally {
    if ($null -ne $decoyCopy) { $decoyCopy.Dispose() }
    if ($null -ne $decoy) { $decoy.Dispose() }
    if ($null -ne $fs) { $fs.Dispose() }
    if ($cleanupUncertain) { Write-Warning 'Unconfirmed child cleanup; fixture preserved' }
    else { [IO.Directory]::Delete($root,$true) }
}
[ordered]@{status='PASS';checks=$passed.Count;labels=$passed;child_exit=$success.ExitCode;
    timeout_exit=$timeout.ExitCode;fixture_removed=(![IO.Directory]::Exists($root));temporary_only=$true} |
    ConvertTo-Json -Compress -Depth 4
