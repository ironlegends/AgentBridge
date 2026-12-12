# SPDX-License-Identifier: Apache-2.0
# Internal source-only installation engine. The public entry point fixes the
# trusted public key and per-user root; tests inject only ephemeral fixtures.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'Native Windows installer capabilities required' }
if (-not ('AgentBridge.Installation.FileSystem' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'installer-fs.cs') -ErrorAction Stop
}
$script:Utf8 = [Text.UTF8Encoding]::new($false, $true)
$script:AppName = 'agent-bridge-desktop-app'
$script:ImageName = 'agent-bridge-desktop-app.exe'
$script:MaxFile = 768MB
$script:MaxTotal = 2GB
$script:MaxFiles = 20001
$script:VersionPattern = '(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})'
$script:PackagePattern = '^agent-bridge-(' + $script:VersionPattern + ')-windows-x64-([0-9a-f]{12})\.zip$'
$script:IdPattern = '^agent-bridge-' + $script:VersionPattern + '-windows-x64-[0-9a-f]{12}-[0-9a-f]{64}$'

function Hash-Bytes([byte[]]$Bytes) {
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}
function Hash-Stream([IO.Stream]$Stream) {
    $Stream.Position = 0
    $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Stream)).ToLowerInvariant()
    $Stream.Position = 0
    return $hash
}
function Read-Exact([IO.Stream]$Stream, [byte[]]$Bytes) {
    $offset = 0
    while ($offset -lt $Bytes.Length) {
        $read = $Stream.Read($Bytes, $offset, $Bytes.Length - $offset)
        if ($read -le 0) { throw 'Unexpected end of file' }
        $offset += $read
    }
}
function Read-Small([string]$Path, [long]$Limit, $Fs=$null, [string]$Mode='read') {
    $own = $null
    if (!$Fs) { $own = [AgentBridge.Installation.FileSystem]::new(); $Fs = $own }
    try {
        $stream = $Fs.File($Path,$Mode).Stream
        if ($stream.Length -lt 1 -or $stream.Length -gt $Limit) { throw 'File outside allowed size' }
        $stream.Position = 0
        $data = [byte[]]::new([int]$stream.Length)
        Read-Exact $stream $data
        return ,$data
    } finally { if ($own) { $own.Dispose() } }
}
function Assert-Relative([string]$Path) {
    if (!$Path -or $Path.Length -gt 1024 -or $Path.Contains('\') -or $Path.Contains(':')) { throw 'Unsafe archive path' }
    foreach ($part in $Path.Split('/')) {
        if (!$part -or $part -in '.', '..' -or $part.Length -gt 255 -or $part.EndsWith('.') -or $part.EndsWith(' ') -or
            $part -match '[\x00-\x1f<>:"|?*~]' -or $part.Split('.')[0] -match '^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³]|CONIN\$|CONOUT\$)$') {
            throw 'Unsafe archive path component'
        }
    }
}
function Read-Json([byte[]]$Bytes) {
    # Reject duplicate properties, including case collisions, before PowerShell
    # projects JSON onto dictionaries; signatures authenticate these exact bytes.
    $doc = [Text.Json.JsonDocument]::Parse([ReadOnlyMemory[byte]]::new($Bytes))
    try {
        function Assert-UniqueJson($element) {
            if ($element.ValueKind -eq [Text.Json.JsonValueKind]::Object) {
                $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                foreach ($property in $element.EnumerateObject()) {
                    if (!$names.Add($property.Name)) { throw 'Duplicate JSON property' }
                    Assert-UniqueJson $property.Value
                }
            } elseif ($element.ValueKind -eq [Text.Json.JsonValueKind]::Array) {
                foreach ($value in $element.EnumerateArray()) { Assert-UniqueJson $value }
            }
        }
        Assert-UniqueJson $doc.RootElement
    } finally { $doc.Dispose() }
    return ($script:Utf8.GetString($Bytes) | ConvertFrom-Json -AsHashtable -Depth 32)
}
function New-ReleaseVerifier([byte[]]$Spki) {
    $ecdsa = [Security.Cryptography.ECDsa]::Create()
    try {
        [int]$read = 0
        $ecdsa.ImportSubjectPublicKeyInfo($Spki, [ref]$read)
        if ($read -ne $Spki.Length -or $ecdsa.KeySize -ne 256 -or
            $ecdsa.ExportParameters($false).Curve.Oid.Value -cne '1.2.840.10045.3.1.7') {
            throw 'Expected the exact ECDSA P-256 release public key'
        }
        return $ecdsa
    } catch { $ecdsa.Dispose(); throw }
}
function Verify-Checksums([byte[]]$Sums, [byte[]]$Signature, [byte[]]$Spki, [string]$Name) {
    $verifier = New-ReleaseVerifier $Spki
    try {
        if (!$verifier.VerifyData($Sums, $Signature, [Security.Cryptography.HashAlgorithmName]::SHA256,
            [Security.Cryptography.DSASignatureFormat]::Rfc3279DerSequence)) {
            throw 'Release signature is invalid'
        }
    } finally { $verifier.Dispose() }
    $contents = $script:Utf8.GetString($Sums)
    if (!$contents.EndsWith([char]10) -or $contents.Contains([char]13)) { throw 'Invalid signed checksum format' }
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $expected = $null
    foreach ($line in $contents.TrimEnd([char]10).Split([char]10)) {
        if ($line -cnotmatch '^([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]{0,254})$') { throw 'Invalid signed checksum record' }
        $digest = $Matches[1]; $basename = $Matches[2]
        if (!$names.Add($basename)) { throw 'Duplicate checksum basename' }
        if ($basename -ceq $Name) { $expected = $digest }
    }
    if (!$expected) { throw 'Exact archive is not listed in signed checksums' }
    return $expected
}
function Read-ZipEntry($Entry, [long]$Limit) {
    if ($Entry.Length -lt 1 -or $Entry.Length -gt $Limit) { throw 'ZIP member exceeds budget' }
    $stream = $Entry.Open()
    try {
        $data = [byte[]]::new([int]$Entry.Length)
        Read-Exact $stream $data
        if ($stream.ReadByte() -ne -1) { throw 'ZIP member exceeds declared length' }
        return ,$data
    } finally { $stream.Dispose() }
}
function Assert-PeX64([byte[]]$Data,[uint16]$Subsystem) {
    if ($Data.Length -lt 94 -or $Data[0] -ne 77 -or $Data[1] -ne 90) { throw 'Not a PE image' }
    $offset = [BitConverter]::ToInt32($Data, 60)
    if ($offset -lt 64 -or [long]$offset + 94 -gt $Data.Length -or [BitConverter]::ToUInt32($Data, $offset) -ne 0x4550) { throw 'Invalid PE header' }
    $size = [BitConverter]::ToUInt16($Data, $offset + 20)
    $flags = [BitConverter]::ToUInt16($Data, $offset + 22)
    if ([BitConverter]::ToUInt16($Data, $offset + 4) -ne 0x8664 -or $size -lt 70 -or
        [long]$offset + 24 + $size -gt $Data.Length -or ($flags -band 2) -eq 0 -or ($flags -band 0x2000) -ne 0 -or
        [BitConverter]::ToUInt16($Data, $offset + 24) -ne 0x20b -or [BitConverter]::ToUInt16($Data, $offset + 92) -ne $Subsystem) {
        if ($Subsystem -eq 2) { throw 'Expected a Windows x64 GUI executable' }
        throw 'Expected a Windows x64 console Core inspector'
    }
}
function Read-CoreInspectorDescriptor($Manifest,$Records,$Entries,$CoreSchema) {
    # Legacy archives have no descriptor. Inventory membership alone does
    # not qualify an executable as the signed release's Core inspector.
    if (!$Manifest.Contains('core_inspector')) { return $null }
    $descriptor=$Manifest['core_inspector']
    $member='agent-bridge.exe'
    $noticePath='notices/core-inspector/index.json'
    if ($descriptor -isnot [Collections.IDictionary] -or $null -eq $CoreSchema) {
        throw 'Invalid signed Core inspector descriptor'
    }
    $expected=[ordered]@{path=$member;target='x86_64-pc-windows-msvc';subsystem='windows-cui';architecture='x64';pe_machine='0x8664'}
    foreach ($field in $expected.Keys) {
        if ($descriptor[$field] -isnot [string] -or $descriptor[$field] -cne $expected[$field]) {
            throw 'Invalid signed Core inspector descriptor'
        }
    }
    $schema=$descriptor['core_schema_version'];$bytes=$descriptor['bytes'];$sha=$descriptor['sha256']
    $notice=$descriptor['rust_notices']
    if (($schema -isnot [int] -and $schema -isnot [long]) -or $schema -ne $CoreSchema -or
        ($bytes -isnot [int] -and $bytes -isnot [long]) -or $bytes -lt 1 -or $bytes -gt $script:MaxFile -or
        $sha -isnot [string] -or $sha -cnotmatch '^[0-9a-f]{64}$' -or
        $notice -isnot [Collections.IDictionary] -or $notice['path'] -isnot [string] -or
        $notice['path'] -cne $noticePath -or $notice['sha256'] -isnot [string] -or
        $notice['sha256'] -cnotmatch '^[0-9a-f]{64}$') {
        throw 'Invalid signed Core inspector descriptor'
    }
    $noticeSha=$notice['sha256']
    if (!$Records.ContainsKey($member) -or !$Records.ContainsKey($noticePath)) {
        throw 'Invalid signed Core inspector inventory binding'
    }
    $record=$Records[$member];$noticeRecord=$Records[$noticePath]
    if ($record.path -isnot [string] -or $record.path -cne $member -or $record.bytes -ne $bytes -or
        $record.sha256 -isnot [string] -or $record.sha256 -cne $sha -or
        $noticeRecord.path -isnot [string] -or $noticeRecord.path -cne $noticePath -or $noticeRecord.bytes -lt 1 -or
        $noticeRecord.sha256 -isnot [string] -or $noticeRecord.sha256 -cne $noticeSha) {
        throw 'Invalid signed Core inspector inventory binding'
    }
    # Verify the actual bounded ZIP members before accepting the descriptor;
    # retained release verification separately pins and hashes every installed file.
    $image=Read-ZipEntry $Entries[$member] $script:MaxFile
    if ((Hash-Bytes $image) -cne $sha) { throw 'Signed Core inspector member digest mismatch' }
    Assert-PeX64 $image 3
    $image=$null
    if ((Hash-Bytes (Read-ZipEntry $Entries[$noticePath] $script:MaxFile)) -cne $noticeSha) {
        throw 'Signed Core inspector notice digest mismatch'
    }
    return [pscustomobject]@{Path=$member;Bytes=$bytes;Sha256=$sha;CoreSchema=$schema;
        NoticePath=$noticePath;NoticeSha256=$noticeSha}
}
function Open-VerifiedRelease($Fs, [string]$Archive, [string]$SumsPath, [string]$SignaturePath, [byte[]]$Spki, [string]$Mode='read') {
    $name = [IO.Path]::GetFileName($Archive)
    if ($name -cnotmatch $script:PackagePattern) { throw 'Expected a stable Windows x64 desktop archive basename' }
    $version = $Matches[1]
    $prefix = $name.Substring(0, $name.Length - 4)
    $sums = Read-Small $SumsPath 1MB $Fs $Mode
    $sig = Read-Small $SignaturePath 1024 $Fs $Mode
    $expected = Verify-Checksums $sums $sig $Spki $name
    $stream = $Fs.File($Archive,$Mode).Stream
    $zip = $null
    try {
        if ($stream.Length -lt 1 -or $stream.Length -gt $script:MaxTotal -or (Hash-Stream $stream) -cne $expected) {
            throw 'Archive digest or size mismatch'
        }
        $zip = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Read, $true)
        if ($zip.Entries.Count -lt 2 -or $zip.Entries.Count -gt $script:MaxFiles) { throw 'Archive member count exceeds budget' }
        $entries = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
        [long]$total = 0
        foreach ($entry in $zip.Entries) {
            if (!$entry.FullName.StartsWith($prefix + '/', [StringComparison]::Ordinal)) { throw 'Archive root mismatch' }
            $relative = $entry.FullName.Substring($prefix.Length + 1)
            Assert-Relative $relative
            $fileType = ($entry.ExternalAttributes -shr 16) -band 0xf000
            if ($fileType -notin 0, 0x8000 -or ($entry.ExternalAttributes -band 0x410) -ne 0) { throw 'Non-regular archive entry' }
            if ($entry.Length -lt 0 -or $entry.Length -gt $script:MaxFile) { throw 'Archive member exceeds size budget' }
            $total += $entry.Length
            if ($total -gt $script:MaxTotal -or !$entries.TryAdd($relative, $entry)) { throw 'Archive size or case collision' }
        }
        foreach ($key in $entries.Keys) {
            $parts = $key.Split('/')
            for ($i = 1; $i -lt $parts.Length; $i++) {
                if ($entries.ContainsKey(($parts[0..($i - 1)] -join '/'))) { throw 'Archive file-directory collision' }
            }
        }
        if (!$entries.ContainsKey('release-manifest.json')) { throw 'Signed release manifest missing' }
        $manifestBytes = Read-ZipEntry $entries['release-manifest.json'] 4MB
        $manifest = Read-Json $manifestBytes
        if ($manifest.schema -ne 1 -or $manifest.application -cne $script:AppName -or $manifest.version -cne $version -or
            $manifest.build.release_channel -cne 'stable' -or $manifest.build.target -cne 'x86_64-pc-windows-msvc' -or
            $manifest.build.profile -cne 'release' -or $manifest.build.locked -isnot [bool] -or !$manifest.build.locked -or
            $manifest.build.offline -isnot [bool] -or !$manifest.build.offline -or
            $manifest.source.commit -cnotmatch '^[0-9a-f]{40}$' -or $manifest.source.tree -cnotmatch '^[0-9a-f]{40}$' -or
            $prefix -cne ('agent-bridge-' + $version + '-windows-x64-' + $manifest.source.commit.Substring(0, 12))) {
            throw 'Release channel, platform, version, or source identity refused'
        }
        $coreSchema=$null
        if ($manifest.Contains('core_schema_version')) {
            $coreSchema=$manifest['core_schema_version']
            if (($coreSchema -isnot [int] -and $coreSchema -isnot [long]) -or
                $coreSchema -lt 1 -or $coreSchema -gt [uint32]::MaxValue) {
                throw 'Invalid signed Core schema version'
            }
        }
        if ($manifest.binary.path -cne $script:ImageName -or $manifest.binary.subsystem -cne 'windows-gui') { throw 'Unexpected application image' }
        $records = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($record in $manifest.files) {
            Assert-Relative $record.path
            if ($record.path -ieq 'release-manifest.json' -or $record.sha256 -cnotmatch '^[0-9a-f]{64}$' -or
                ($record.bytes -isnot [int] -and $record.bytes -isnot [long]) -or $record.bytes -lt 0 -or
                !$entries.ContainsKey($record.path) -or $entries[$record.path].FullName -cne ($prefix + '/' + $record.path) -or
                $entries[$record.path].Length -ne $record.bytes -or !$records.TryAdd($record.path, $record)) {
                throw 'Invalid manifest file record or archive inventory'
            }
        }
        if ($entries.Count -ne $records.Count + 1 -or !$records.ContainsKey($script:ImageName) -or
            $manifest.binary.sha256 -cne $records[$script:ImageName].sha256) { throw 'Manifest does not enumerate the exact archive' }
        Assert-PeX64 (Read-ZipEntry $entries[$script:ImageName] $script:MaxFile) 2
        $coreInspector=Read-CoreInspectorDescriptor $manifest $records $entries $coreSchema
        return [pscustomobject]@{ Stream=$stream; Zip=$zip; Sums=$sums; Signature=$sig; Sha=$expected;
            Name=$name; Version=$version; Id=($prefix + '-' + $expected); Manifest=$manifest;
            ManifestBytes=$manifestBytes; Records=$records; Entries=$entries; CoreSchema=$coreSchema; CoreInspector=$coreInspector }
    } catch {
        if ($zip) { $zip.Dispose() }
        throw
    }
}
function Close-Release($Release) {
    # ZipArchive leaves the underlying pinned file open until the transaction ends.
    if ($Release) { $Release.Zip.Dispose() }
}
function Write-New([string]$Path, [byte[]]$Bytes, $Fs=$null) {
    $own = $null
    if (!$Fs) { $own = [AgentBridge.Installation.FileSystem]::new(); $Fs=$own }
    try {
        $pin=$Fs.File($Path,'new')
        $pin.Stream.Write($Bytes)
        $pin.Stream.Flush($true)
    } finally { if ($own) { $own.Dispose() } }
}
function Copy-VerifiedMember($Release,[string]$Name,[IO.Stream]$Writer,[byte[]]$Buffer) {
    $record=$Release.Records[$Name]
    $reader=$Release.Entries[$Name].Open()
    try {
        $hash=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
        try {
            [long]$count=0
            while (($n=$reader.Read($Buffer,0,$Buffer.Length)) -gt 0) {
                $count+=$n
                if ($count -gt $record.bytes) { throw 'ZIP member exceeds signed length' }
                $hash.AppendData($Buffer,0,$n);$Writer.Write($Buffer,0,$n)
            }
            if ($count -ne $record.bytes -or [Convert]::ToHexString($hash.GetHashAndReset()).ToLowerInvariant() -cne $record.sha256) {
                throw 'Extracted file differs from signed release manifest'
            }
        } finally { $hash.Dispose() }
    } finally { $reader.Dispose() }
}
function Copy-VerifiedPayload($Fs,$Release,[string]$Destination) {
    [void]$Fs.CreateDirectory($Destination,$true)
    $owned=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    [void]$owned.Add('')
    $buffer=[byte[]]::new(65536)
    foreach ($name in $Release.Records.Keys) {
        $target=Join-Path $Destination $name
        # Each directory and file is created/opened relative to a retained
        # physical parent; a pre-existing destination is never overwritten.
        $parts=$name.Split('/')
        for ($i=1;$i -lt $parts.Length;$i++) {
            $relative=$parts[0..($i-1)] -join '/'
            if ($owned.Add($relative)) {
                [void]$Fs.CreateDirectory((Join-Path $Destination $relative),$true)
            }
        }
        $writer=$Fs.File($target,'new').Stream
        Copy-VerifiedMember $Release $name $writer $buffer
        $writer.Flush($true)
    }
    Write-New (Join-Path $Destination 'release-manifest.json') $Release.ManifestBytes $Fs
}
function Assert-Payload($Fs,$Release,[string]$Directory,[bool]$Delete=$false) {
    $files=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $directories=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($name in $Release.Records.Keys) {
        [void]$files.Add($name)
        $parts=$name.Split('/')
        for ($i=1;$i -lt $parts.Length;$i++) { [void]$directories.Add(($parts[0..($i-1)] -join '/')) }
    }
    [void]$files.Add('release-manifest.json')
    $pending=[Collections.Generic.Stack[object]]::new()
    $pending.Push(@{Relative='';Pin=$Fs.Directory($Directory,$Delete)})
    $mode=if($Delete){'delete'}else{'read'}
    while ($pending.Count) {
        $parent=$pending.Pop()
        foreach ($name in $Fs.Names($parent.Pin)) {
            $relative=if($parent.Relative){$parent.Relative+'/'+$name}else{$name}
            $path=Join-Path $parent.Pin.Path $name
            if ($directories.Remove($relative)) {
                $pending.Push(@{Relative=$relative;Pin=$Fs.Directory($path,$Delete)})
            } elseif ($files.Remove($relative)) {
                $pin=$Fs.File($path,$mode)
                $stream=$pin.Stream
                if ($relative -ceq 'release-manifest.json') {
                    if ((Hash-Stream $stream) -cne (Hash-Bytes $Release.ManifestBytes)) { throw 'Installed manifest changed' }
                } else {
                    $record=$Release.Records[$relative]
                    if ($stream.Length -ne $record.bytes -or (Hash-Stream $stream) -cne $record.sha256) { throw 'Installed payload changed' }
                }
            } else { throw 'Unexpected installed file or directory' }
        }
    }
    if ($files.Count -or $directories.Count) { throw 'Installed payload is incomplete' }
}
function Test-SetupPayload($Fs,$Release,[string]$Directory) {
    # Use the packager's staging tree. Hold each physical file read-only while
    # Windows verifies its signature, including PE files with unusual names.
    Assert-Payload $Fs $Release $Directory
    $count=0
    $buffer=[byte[]]::new(65536)
    $invalid=[Collections.Generic.List[string]]::new()
    foreach ($name in $Release.Records.Keys) {
        Copy-VerifiedMember $Release $name ([IO.Stream]::Null) $buffer
        $pin=$Fs.File((Join-Path $Directory $name),'read')
        $stream=$pin.Stream
        try { $image=$stream.ReadByte() -eq 77 -and $stream.ReadByte() -eq 90 }
        finally { $stream.Position=0 }
        if (!$image -and $name -notmatch '\.(exe|dll|sys|ocx|scr|cpl|drv|efi|node|pyd)$') { continue }
        $count++
        $signature=Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $pin.Path -ErrorAction Stop
        if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or
            !$signature.SignerCertificate -or !$signature.TimeStamperCertificate) {
            $invalid.Add($name)
        }
    }
    $Fs.CheckAll()
    if ($invalid.Count) {
        throw "Timestamped Authenticode required on $($invalid.Count) of $count images. First failure at $($invalid[0])"
    }
    return [pscustomobject]@{status='verified-setup-input';version=$Release.Version;sha256=$Release.Sha;
        files=$Release.Records.Count;images=$count;manifest_sha256=(Hash-Bytes $Release.ManifestBytes)}
}

function Open-RetainedRelease($Fs,[string]$Root,[string]$Id,[byte[]]$Spki,[bool]$Delete=$false) {
    if ($Id -cnotmatch $script:IdPattern) { throw 'Invalid retained release identity' }
    $dir=Join-Path (Join-Path $Root 'releases') $Id
    $pin=$Fs.Directory($dir,$Delete)
    $basename=$Id.Substring(0,$Id.Length-65)+'.zip'
    $members=@($Fs.Names($pin))
    if ($members.Count -ne 4 -or (($members|Sort-Object) -join ',') -cne ((@($basename,'app','SHA256SUMS','SHA256SUMS.sig')|Sort-Object) -join ',')) {
        throw 'Unexpected retained release inventory'
    }
    $mode=if($Delete){'delete'}else{'read'}
    $r=Open-VerifiedRelease $Fs (Join-Path $dir $basename) (Join-Path $dir 'SHA256SUMS') (Join-Path $dir 'SHA256SUMS.sig') $Spki $mode
    try {
        if ($r.Id -cne $Id) { throw 'Retained release identity mismatch' }
        Assert-Payload $Fs $r (Join-Path $dir 'app') $Delete
        return $r
    } catch { Close-Release $r; throw }
}
function Open-RetainedCoreInspector($Fs,[string]$Root,[string]$Id,[byte[]]$Spki,[string]$ExpectedSha256='') {
    $release=$null
    try {
        $release=Open-RetainedRelease $Fs $Root $Id $Spki
        $descriptor=$release.CoreInspector
        if ($null -eq $descriptor) { throw 'Inspector absent from authenticated manifest' }
        if ($ExpectedSha256 -and $descriptor.Sha256 -cne $ExpectedSha256) {
            throw 'Authenticated inspector differs from the pinned source'
        }
        $member=$descriptor.Path
        $path=Join-Path (Join-Path (Join-Path $Root 'releases') $release.Id) ('app/'+$member)
        $pin=$Fs.File($path,'read')
        if ($pin.Stream.Length -ne $descriptor.Bytes -or (Hash-Stream $pin.Stream) -cne $descriptor.Sha256) {
            throw 'Authenticated inspector differs from the pinned source'
        }
        return [pscustomobject]@{Pin=$pin;ArchiveSha=$release.Sha;
            ManifestSha=(Hash-Bytes $release.ManifestBytes);Member=$member;MemberSha=$descriptor.Sha256;
            CoreSchema=$descriptor.CoreSchema;NoticePath=$descriptor.NoticePath;NoticeSha256=$descriptor.NoticeSha256}
    } finally { Close-Release $release }
}
function Assert-QuiescentSqliteDirectory($Fs,$DirectoryPin,[string]$DatabaseName) {
    if ($null -eq $Fs -or !$DatabaseName) { throw 'SQLite database name required' }
    $Fs.RequireOwnedPin($DirectoryPin)
    foreach ($entry in @($Fs.Names($DirectoryPin))) {
        if ($entry -ieq ($DatabaseName+'-wal') -or $entry -ieq ($DatabaseName+'-shm') -or $entry -ieq ($DatabaseName+'-journal')) {
            throw "Unexpected SQLite sidecar present: $entry"
        }
    }
}
function Copy-VerifiedCoreSnapshot($Fs,[string]$SourcePath,[string]$DestinationPath) {
    if (!$SourcePath -or !$DestinationPath -or
        [IO.Path]::GetFullPath($SourcePath) -ieq [IO.Path]::GetFullPath($DestinationPath)) {
        throw 'Private SQLite copy path must differ from source'
    }
    $sourcePin=$Fs.File($SourcePath,'exclusive_read')
    if (!$sourcePin.Stream.CanRead -or $sourcePin.Stream.CanWrite -or $sourcePin.Stream.Length -lt 1) {
        throw 'Exclusive read-only source database pin required'
    }
    $dirPin=$Fs.Directory([IO.Path]::GetDirectoryName($sourcePin.Path),$false)
    $dbName=[IO.Path]::GetFileName($sourcePin.Path)
    Assert-QuiescentSqliteDirectory $Fs $dirPin $dbName
    [long]$sourceBytes=$sourcePin.Stream.Length
    $sourceHash=Hash-Stream $sourcePin.Stream
    $copyFs=[AgentBridge.Installation.FileSystem]::new()
    $writer=$null
    try {
        $writer=$copyFs.File($DestinationPath,'new')
        $sourcePin.Stream.Position=0
        $hash=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
        try {
            $buffer=[byte[]]::new(65536)
            [long]$copied=0
            while (($n=$sourcePin.Stream.Read($buffer,0,$buffer.Length)) -gt 0) {
                $copied+=$n
                if ($copied -gt $sourceBytes) { throw 'Source database grew during exclusive copy' }
                $hash.AppendData($buffer,0,$n)
                $writer.Stream.Write($buffer,0,$n)
            }
            if ($copied -ne $sourceBytes -or [Convert]::ToHexString($hash.GetHashAndReset()).ToLowerInvariant() -cne $sourceHash) {
                throw 'Private SQLite copy digest mismatch'
            }
            $writer.Stream.Flush($true)
        } finally {
            $hash.Dispose()
            $sourcePin.Stream.Position=0
        }
    } catch {
        if ($null -ne $writer) { try { $copyFs.Remove($writer) } catch { } }
        throw
    } finally { $copyFs.Dispose() }
    $Fs.CheckAll()
    Assert-QuiescentSqliteDirectory $Fs $dirPin $dbName
    $copyPin=$Fs.File($DestinationPath,'read')
    if ($copyPin.Stream.Length -ne $sourceBytes -or (Hash-Stream $copyPin.Stream) -cne $sourceHash) {
        throw 'Private SQLite copy verification failed'
    }
    return [pscustomobject]@{SourcePin=$sourcePin;SourceDirPin=$dirPin;DatabaseName=$dbName;
        SourceBytes=$sourceBytes;SourceSha256=$sourceHash;
        CopyPin=$copyPin;CopyBytes=$copyPin.Stream.Length;CopySha256=$sourceHash}
}
function Confirm-VerifiedCoreSnapshot($Fs,$Snapshot) {
    if ($null -eq $Fs -or $null -eq $Snapshot) {
        throw 'Verified Core snapshot required'
    }
    $Fs.RequireOwnedPin($Snapshot.SourcePin)
    $Fs.RequireOwnedPin($Snapshot.CopyPin)
    $Fs.CheckAll()
    Assert-QuiescentSqliteDirectory $Fs $Snapshot.SourceDirPin $Snapshot.DatabaseName
    if (!([object]::ReferenceEquals($Snapshot.SourcePin,$Fs.File($Snapshot.SourcePin.Path,'exclusive_read'))) -or $Snapshot.SourcePin.Stream.Length -ne $Snapshot.SourceBytes -or
        (Hash-Stream $Snapshot.SourcePin.Stream) -cne $Snapshot.SourceSha256) {
        throw 'Exclusive source SQLite database changed'
    }
    if ($Snapshot.CopyPin.Stream.Length -ne $Snapshot.CopyBytes -or
        (Hash-Stream $Snapshot.CopyPin.Stream) -cne $Snapshot.CopySha256) {
        throw 'Verified private SQLite copy changed'
    }
}
function Remove-VerifiedPackage($Fs,$Release,[string]$Directory) {
    # All exact delete handles were acquired and hashed BEFORE deactivation.
    # The archive is no longer being read, but the pin still prevents edits.
    $payload=Join-Path $Directory 'app'
    Assert-Payload $Fs $Release $payload $true
    $paths=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($name in $Release.Records.Keys) {
        $path=Join-Path $payload $name
        $parent=[IO.Path]::GetDirectoryName($path)
        while ($parent -cne $payload) {
            [void]$paths.Add($parent);$parent=[IO.Path]::GetDirectoryName($parent)
        }
        $Fs.Remove($Fs.File($path,'delete'))
    }
    $Fs.Remove($Fs.File((Join-Path $payload 'release-manifest.json'),'delete'))
    foreach ($path in ($paths|Sort-Object Length -Descending)) { $Fs.Remove($Fs.Directory($path,$true)) }
    $Fs.Remove($Fs.Directory($payload,$true))
    foreach ($name in @($Release.Name,'SHA256SUMS','SHA256SUMS.sig')) {
        $Fs.Remove($Fs.File((Join-Path $Directory $name),'delete'))
    }
    $Fs.Remove($Fs.Directory($Directory,$true))
}

# State is an append-only sequence. A verified old record stays locked against
# edits until the next flushed record is published with a native no-replace
# rename. No destructive replacement of an editor's state.json is possible.
# state.json is supported as a read-only legacy baseline (sequence zero).
function Assert-State($State) {
    if ($State.schema -ne 1 -or $State.channel -cne 'stable') { throw 'Invalid installer state or channel lock' }
    if ($null -eq $State.active) {
        if ($null -ne $State.previous -or $null -ne $State.high_water) { throw 'Invalid deactivation record' }
    } elseif ($State.active -cnotmatch $script:IdPattern -or $State.high_water -cnotmatch $script:IdPattern -or
        ($null -ne $State.previous -and $State.previous -cnotmatch $script:IdPattern)) {
        throw 'Invalid installer state or channel lock'
    }
}
function Read-Activation($Fs,[string]$Root) {
    $rootPin=$Fs.Directory($Root)
    $names=@($Fs.Names($rootPin))
    $committed=[Collections.Generic.List[string]]::new()
    $state=$null
    $seq=0
    foreach ($name in $names) {
        if ($name -ceq 'state.json') {
            $state=Read-Json (Read-Small (Join-Path $Root $name) 8192 $Fs)
            Assert-State $state
            if ($null -eq $state.active) { throw 'Invalid legacy activation' }
        } elseif ($name -cmatch '^state-[0-9]{8}\.json$') { $committed.Add($name) }
        elseif ($name -ceq 'install.lock' -or $name -ceq 'releases') { }
        elseif ($name -cmatch '^\.state-[0-9a-f]{32}\.pending$') {
            # An interrupted unpublished record is never read, selected,
            # reused or deleted by a later operation.
        } else { throw 'Unexpected installer root entry; refuse to merge or delete' }
    }
    if ($committed.Count -gt 4096) { throw 'Activation history budget exhausted; explicit recovery required' }
    foreach ($name in ($committed|Sort-Object)) {
        $seq++
        if ($name -cne ('state-{0:D8}.json' -f $seq)) { throw 'Activation sequence gap' }
        $next=Read-Json (Read-Small (Join-Path $Root $name) 8192 $Fs)
        Assert-State $next
        $state=$next
    }
    return [pscustomobject]@{State=$state;Sequence=$seq;Names=@($names|Where-Object {$_ -ceq 'state.json' -or $_ -cmatch '^state-[0-9]{8}\.json$'}|Sort-Object)}
}
function Read-InstallState([string]$Root) {
    $fs=[AgentBridge.Installation.FileSystem]::new()
    try {
        if (!$fs.TryDirectory($Root,$false)) { return $null }
        $read=Read-Activation $fs $Root
        if ($read.State -and $null -ne $read.State.active) { return $read.State }
        return $null
    } finally { $fs.Dispose() }
}
function Write-InstallState($Fs,[string]$Root,$Before,$State) {
    if ($Before.Sequence -ge 4096) { throw 'Activation history budget exhausted; explicit recovery required' }
    Assert-State $State
    $fresh=Read-Activation $Fs $Root
    if ($fresh.Sequence -ne $Before.Sequence -or (($fresh.Names -join '|') -cne ($Before.Names -join '|'))) {
        throw 'Concurrent activation change; previous state preserved'
    }
    $name='state-{0:D8}.json' -f ($Before.Sequence+1)
    $temp=Join-Path $Root ('.state-'+[guid]::NewGuid().ToString('N')+'.pending')
    $pin=$Fs.File($temp,'new')
    try {
        $pin.Stream.Write($script:Utf8.GetBytes(($State|ConvertTo-Json -Compress -Depth 8)+[char]10))
        $pin.Stream.Flush($true)
        $Fs.CheckAll()
        $Fs.RenameNew($pin,$name)
    } catch {
        # Only this invocation's exact new handle may be removed; failure
        # leaves an unpublished pending file and the old activation intact.
        if ($pin.Path -ceq $temp) { try { $Fs.Remove($pin) } catch { Write-Warning 'Pending activation preserved; manual recovery may be needed' } }
        throw
    }
}
function Test-ExactAbsolutePath([string]$Path) {
    if ([string]::IsNullOrEmpty($Path) -or $Path.Length -gt 32767 -or $Path.IndexOf([char]0) -ge 0) { return $false }
    if ($Path.StartsWith('\\') -or $Path.StartsWith('//') -or $Path.EndsWith('\') -or $Path.EndsWith('/')) { return $false }
    if ($Path.IndexOf(':') -ne 1 -or ![IO.Path]::IsPathFullyQualified($Path)) { return $false }
    foreach ($part in ($Path.Replace('/','\').Split('\',[StringSplitOptions]::None))) {
        if ($part -eq '.' -or $part -eq '..') { return $false }
    }
    try { $full=[IO.Path]::GetFullPath($Path) } catch { return $false }
    return ($Path.Replace('/','\') -ceq $full)
}
function Test-SignedStartupProtocol($Manifest) {
    # Only the authenticated active manifest may authorize a config read.
    if ($Manifest -isnot [Collections.IDictionary] -or !$Manifest.Contains('managed_startup_protocol')) { return $false }
    $value=$Manifest['managed_startup_protocol']
    if ($value -isnot [int] -and $value -isnot [long] -and $value -isnot [uint32]) { return $false }
    return ($value -eq 1)
}
function Read-GuardedConfigBytes($Pin) {
    $stream=$Pin.Stream
    if (!$stream -or !$stream.CanRead -or $stream.CanWrite -or $stream.Length -lt 1 -or $stream.Length -gt 65536) {
        throw 'Managed startup refused: guarded configuration is absent or invalid'
    }
    try {
        $stream.Position=0
        $data=[byte[]]::new([int]$stream.Length)
        Read-Exact $stream $data
        return ,$data
    } finally { $stream.Position=0 }
}
function Read-ManagedDatabasePath($Pin) {
    try {
        $config=Read-Json (Read-GuardedConfigBytes $Pin)
        if ($config -isnot [Collections.IDictionary] -or $config.Keys -cnotcontains 'arguments') {
            throw 'Invalid configuration'
        }
        $arguments=$config['arguments']
        if ($arguments -isnot [array] -or $arguments.Count -lt 3 -or
            $arguments[0] -isnot [string] -or $arguments[0] -cne 'gemini' -or
            $arguments[1] -isnot [string] -or $arguments[1] -cne 'workstation' -or
            $arguments[2] -isnot [string] -or !(Test-ExactAbsolutePath $arguments[2])) {
            throw 'Invalid database descriptor'
        }
        return $arguments[2]
    } catch { throw 'Managed startup refused: guarded configuration is absent or invalid' }
}
function Remove-ExactRollbackInspection($Inspection, $CopyWitness, $DirectoryWitness) {
    # Witnesses are attributes-only handles of the owned copy and directory.
    # They stay open across disposal of the main filesystem. SHA is a second check.
    try {
        if ($null -eq $Inspection) { return }
        if ($null -eq $DirectoryWitness -or ($null -ne $Inspection.CopySha -and $null -eq $CopyWitness)) {
            Write-Warning 'Rollback inspection copy preserved; explicit recovery required'
            return
        }
        $copy=[string]$Inspection.Copy
        $directory=[string]$Inspection.Directory
        $source=[string]$Inspection.Source
        if (!(Test-ExactAbsolutePath $copy) -or !(Test-ExactAbsolutePath $directory) -or !(Test-ExactAbsolutePath $source)) {
            Write-Warning 'Rollback inspection copy preserved; explicit recovery required'
            return
        }
        $sourceDirectory=[IO.Path]::GetDirectoryName($source)
        if ($copy -ieq $source -or $directory -ieq $sourceDirectory -or
            [IO.Path]::GetDirectoryName($copy) -ine $directory) {
            Write-Warning 'Rollback inspection copy preserved; explicit recovery required'
            return
        }
        $cleanup=[AgentBridge.Installation.FileSystem]::new()
        try {
            $dir=$cleanup.Directory($directory,$true)
            $DirectoryWitness.Check($dir,$dir)
            if ($null -eq $CopyWitness) {
                if (@($cleanup.Names($dir)).Count -ne 0) { throw 'Rollback inspection directory is not empty' }
                $cleanup.Remove($dir)
                return
            }
            $file=$cleanup.File($copy,'delete')
            try {
                if ($file.Path -ine $copy -or $dir.Path -ine $directory -or
                    [IO.Path]::GetDirectoryName($file.Path) -ine $dir.Path) {
                    throw 'Rollback inspection copy changed'
                }
                $CopyWitness.Check($file,$dir)
                $DirectoryWitness.Check($dir,$dir)
                if ((Hash-Stream $file.Stream) -cne $Inspection.CopySha) { throw 'Rollback inspection copy changed' }
                $CopyWitness.Check($file,$dir)
                $DirectoryWitness.Check($dir,$dir)
                $cleanup.Remove($file)
            } finally {
                # Classic disposition unlinks on the last close, and Remove
                # refuses POSIX unlink. Close this file witness after the
                # identity decision so the directory can observe the file gone.
                # The directory witness stays open through directory removal.
                if ($null -ne $CopyWitness) { $CopyWitness.Dispose(); $CopyWitness=$null }
            }
            if (@($cleanup.Names($dir)).Count -ne 0) { throw 'Rollback inspection directory is not empty' }
            $DirectoryWitness.Check($dir,$dir)
            $cleanup.Remove($dir)
        } catch {
            Write-Warning 'Rollback inspection copy preserved; explicit recovery required'
        } finally { $cleanup.Dispose() }
    } finally {
        try { if ($null -ne $CopyWitness) { $CopyWitness.Dispose() } }
        finally { if ($null -ne $DirectoryWitness) { $DirectoryWitness.Dispose() } }
    }
}

function Invoke-ReleaseInstall([string]$Action,[string]$Root,[byte[]]$Spki,[scriptblock]$Consent,
                               [string]$Archive='', [string]$Sums='', [string]$Signature='',
                               [string]$ManagedConfig='', [string]$SetupSha256='') {
    # Launch and changes between retained releases use the same local configuration.
    if ($Action -cnotin @('Install','Update','Setup','VerifySetup','Rollback','RollForward','Uninstall','Inspect','Launch')) { throw 'Unsupported installer action' }
    $Root=[IO.Path]::GetFullPath($Root)
    $fs=[AgentBridge.Installation.FileSystem]::new()
    $candidate=$null;$active=$null;$high=$null;$previous=$null
    $opened=[Collections.Generic.List[object]]::new()
    $newDirectory=$null
    $rollbackInspection=$null
    try {
        if ($Action -cin @('Install','Update','Setup','VerifySetup')) { $candidate=Open-VerifiedRelease $fs $Archive $Sums $Signature $Spki }
        if ($SetupSha256 -and $candidate.Sha -cne $SetupSha256) { throw 'Setup archive changed since verification' }
        if ($Action -ceq 'VerifySetup') {
            return Test-SetupPayload $fs $candidate ([IO.Path]::ChangeExtension($Archive,$null))
        }
        $exists=$null -ne $fs.TryDirectory($Root,$false)
        if (!$exists) {
            if ($Action -ceq 'Setup') { $Action='Install' }
            if ($Action -cne 'Install') { throw 'Installation is absent' }
            if (!(& $Consent $Action $Root $candidate.Version $candidate.Sha)) { throw 'Operator refused installation' }
            [void]$fs.EnsureDirectory([IO.Path]::GetDirectoryName($Root),$false)
            [void]$fs.CreateDirectory($Root,$false)
        }
        [void]$fs.Lock((Join-Path $Root 'install.lock'))
        $before=Read-Activation $fs $Root
        $state=$before.State
        $installed=$state -and $null -ne $state.active
        if ($Action -ceq 'Setup') { $Action=if($installed){'Update'}else{'Install'} }
        $releases=Join-Path $Root 'releases'
        $deleting=$Action -ceq 'Uninstall'
        $releasePin=$fs.TryDirectory($releases,$deleting)
        $cache=@{}
        function Retained([string]$Id) {
            if (!$cache.ContainsKey($Id)) {
                $verified=Open-RetainedRelease $fs $Root $Id $Spki $deleting
                $cache[$Id]=$verified;$opened.Add($verified)
            }
            return $cache[$Id]
        }
        if ($installed) {
            $active=Retained $state.active;$high=Retained $state.high_water
            if ([version]$active.Version -gt [version]$high.Version) { throw 'Invalid stable high-water mark' }
        }
        if ($Action -ceq 'Launch') {
            if (!$installed) { throw 'Installation is absent' }
            # Absent or invalid protocol must fail before the guarded file or any child.
            if (!(Test-SignedStartupProtocol $active.Manifest)) {
                throw 'Managed Launch refused: signed startup protocol descriptor is absent or invalid'
            }
            if (!(Test-ExactAbsolutePath $ManagedConfig)) {
                throw 'Managed Launch refused: guarded configuration is absent or invalid'
            }
            $configPin=$fs.File($ManagedConfig,'read')
            if ($configPin.Path -cne ([IO.Path]::GetFullPath($ManagedConfig))) {
                throw 'Managed Launch refused: guarded configuration is absent or invalid'
            }
            $database=Read-ManagedDatabasePath $configPin
            $corePin=$fs.File($database,'identity')
            $appDir=Join-Path (Join-Path $releases $active.Id) 'app'
            $imagePin=$fs.File((Join-Path $appDir $script:ImageName),'read')
            $dirPin=$fs.Directory($appDir,$false)
            if ($null -eq $imagePin.Stream -or $imagePin.Stream.CanWrite -or
                !$imagePin.Path.EndsWith('\'+$script:ImageName,[StringComparison]::OrdinalIgnoreCase) -or
                $null -ne $dirPin.Stream -or
                !$imagePin.Path.StartsWith($dirPin.Path+'\',[StringComparison]::OrdinalIgnoreCase)) {
                throw 'Managed Launch refused: authenticated application inventory is absent'
            }
            $lease=$fs.Lock((Join-Path $Root 'install.lock'))
            # Transport appends the lease, Core handle, and ready event. The
            # installer lock stays open through this return.
            [string[]]$argv=@('--config',$configPin.Path)
            $processId=[uint32]$fs.RunManagedLaunch($imagePin,$dirPin,$lease,$corePin,$argv,30000)
            return [pscustomobject]@{status='launched';version=$active.Version;process_id=$processId;channel='stable';high_water=$high.Version}
        }
        if ($Action -ceq 'Inspect') {
            if (!$installed) { throw 'Installation is absent' }
            return [pscustomobject]@{status='verified';version=$active.Version;channel='stable';executable=(Join-Path (Join-Path $releases $active.Id) ('app/'+$script:ImageName));high_water=$high.Version}
        }
        if ($Action -ceq 'Install' -and $installed) { throw 'Use Update for an existing installation' }
        if ($Action -cne 'Install' -and !$installed) { throw 'Installation state is absent; explicit recovery required for retained packages' }
        if ($Action -ceq 'Update' -and [version]$candidate.Version -le [version]$high.Version) { throw 'Stable release downgrade or replay refused' }
        if ($Action -cin 'Rollback','RollForward') {
            $forward=$Action -ceq 'RollForward'
            if ($forward -and ($state.previous -cne $state.high_water -or [version]$active.Version -ge [version]$high.Version)) {
                throw 'No retained roll-forward target'
            }
            if (!$state.previous -or $state.previous -ceq $state.active) { throw 'No retained rollback target' }
            $previous=Retained $state.previous
            if (!$forward -and [version]$previous.Version -ge [version]$active.Version) { throw 'Invalid rollback direction' }
            if ($null -eq $active.CoreSchema -or $null -eq $previous.CoreSchema) {
                throw "$Action refused: authenticated Core schema metadata required for both releases"
            }
            if ($active.CoreSchema -ne $previous.CoreSchema) {
                throw "$Action refused: Core schema changes from $($active.CoreSchema) to $($previous.CoreSchema). Qualify a compatible backup with the retained portable release."
            }
            if (!(Test-SignedStartupProtocol $active.Manifest) -or !(Test-SignedStartupProtocol $previous.Manifest)) {
                throw "$Action refused: managed startup Core database compatibility is not bound"
            }
            if ($null -eq $previous.CoreInspector) {
                throw "$Action refused: signed Core inspector unavailable"
            }
            # Close the cached ZIP reader before the inspector opens that same archive stream.
            Close-Release $previous
            $inspector=Open-RetainedCoreInspector $fs $Root $previous.Id $Spki $previous.CoreInspector.Sha256
            $priorCli=$inspector.Pin
            $priorLeaf=[IO.Path]::GetFileName($priorCli.Path)
            if ($inspector.Member -cne 'agent-bridge.exe' -or $priorLeaf -cne 'agent-bridge.exe' -or
                $inspector.MemberSha -cne $previous.CoreInspector.Sha256 -or
                $inspector.CoreSchema -ne $previous.CoreSchema -or
                $null -eq $priorCli.Stream -or -not $priorCli.Stream.CanRead -or $priorCli.Stream.CanWrite) {
                throw "$Action refused: signed Core inspector capability is not supported"
            }
            if (!(Test-ExactAbsolutePath $ManagedConfig)) {
                throw "$Action refused: managed startup Core database compatibility is not bound"
            }
            $configExclusive=$fs.File($ManagedConfig,'exclusive_read')
            if ($null -eq $configExclusive.Stream -or -not $configExclusive.Stream.CanRead -or
                $configExclusive.Stream.CanWrite -or
                $configExclusive.Path -cne ([IO.Path]::GetFullPath($ManagedConfig))) {
                throw "$Action refused: exclusive read-only managed configuration required"
            }
            try { $sourcePath=Read-ManagedDatabasePath $configExclusive }
            catch { throw "$Action refused: managed startup Core database compatibility is not bound" }
            $tempPath=Join-Path ([IO.Path]::GetTempPath()) ('ab-rollback-'+[guid]::NewGuid().ToString('N'))
            $pinnedTempDir=$fs.CreateDirectory($tempPath,$false)
            $rollbackInspection=[pscustomobject]@{
                Directory=$pinnedTempDir.Path
                Copy=(Join-Path $pinnedTempDir.Path 'core.sqlite')
                Source=$sourcePath
                CopySha=$null
            }
            $snapshot=Copy-VerifiedCoreSnapshot $fs $sourcePath $rollbackInspection.Copy
            $rollbackInspection.CopySha=$snapshot.CopySha256
            $receipt=$fs.RunRestrictedChild($priorCli,$pinnedTempDir,$configExclusive,@(
                '__managed-rollback-inspect-v1',$sourcePath,$snapshot.CopyPin.Path,
                $previous.CoreSchema.ToString([Globalization.CultureInfo]::InvariantCulture)),10000)
            if ($receipt.TimedOut) { throw "$Action refused: private Core inspection timed out" }
            if ($receipt.ExitCode -ne 0) {
                throw ("$Action refused: private Core inspection returned "+$receipt.ExitCode.ToString([Globalization.CultureInfo]::InvariantCulture))
            }
            Confirm-VerifiedCoreSnapshot $fs $snapshot
            if (!(& $Consent $Action $Root $previous.Version $previous.Sha)) { throw 'Operator refused operation' }
            Confirm-VerifiedCoreSnapshot $fs $snapshot
            Write-InstallState $fs $Root $before ([ordered]@{schema=1;channel='stable';active=$state.previous;previous=$state.active;high_water=$state.high_water})
            $status=if($forward){'rolled-forward'}else{'rolled-back'}
            return [pscustomobject]@{status=$status;version=$previous.Version;channel='stable';high_water=$high.Version}
        }
        if ($Action -ceq 'Uninstall') {
            # Obtain every delete capability and authenticate every file before
            # consent or deactivation. Any open editor blocks the operation.
            $ids=@($fs.Names($releasePin))
            foreach ($id in $ids) { [void](Retained $id) }
            if (!(& $Consent $Action $Root $active.Version $active.Sha)) { throw 'Operator refused uninstall' }
            if ((($fs.Names($releasePin)|Sort-Object) -join '|') -cne (($ids|Sort-Object) -join '|')) { throw 'Concurrent release inventory change' }
            foreach ($id in $ids) {
                Assert-Payload $fs $cache[$id] (Join-Path (Join-Path $releases $id) 'app') $true
            }
            Write-InstallState $fs $Root $before ([ordered]@{schema=1;channel='stable';active=$null;previous=$null;high_water=$null})
            # Interruption after the durable tombstone is safe: no active
            # pointer names a partly deleted release. Never purge leftovers.
            foreach ($id in $ids) {
                Close-Release $cache[$id]
                Remove-VerifiedPackage $fs $cache[$id] (Join-Path $releases $id)
            }
            $fs.Remove($releasePin)
            return [pscustomobject]@{status='uninstalled';private_state_preserved=$true}
        }
        if ($exists -and !(& $Consent $Action $Root $candidate.Version $candidate.Sha)) { throw 'Operator refused operation' }
        if (!$releasePin) { $releasePin=$fs.CreateDirectory($releases,$false) }
        $destination=Join-Path $releases $candidate.Id
        if (!$installed) {
            $others=@($fs.Names($releasePin)|Where-Object {$_ -cne $candidate.Id})
            if ($others.Count) { throw 'Installer state missing with unrelated retained releases; explicit recovery required' }
        }
        if ($fs.TryDirectory($destination,$false)) {
            # Recovery after publication was interrupted: reuse only the
            # exact complete authenticated release, never overwrite it.
            [void](Retained $candidate.Id)
        } else {
            [void]$fs.CreateDirectory($destination,$true)
            $newDirectory=$destination
            $copy=$fs.File((Join-Path $destination $candidate.Name),'new').Stream
            $candidate.Stream.Position=0;$candidate.Stream.CopyTo($copy);$copy.Flush($true)
            Write-New (Join-Path $destination 'SHA256SUMS') $candidate.Sums $fs
            Write-New (Join-Path $destination 'SHA256SUMS.sig') $candidate.Signature $fs
            Copy-VerifiedPayload $fs $candidate (Join-Path $destination 'app')
            [void](Retained $candidate.Id)
        }
        $old=if($installed){$state.active}else{$null}
        Assert-Payload $fs $cache[$candidate.Id] (Join-Path $destination 'app')
        # Once activation is attempted, do not remove the complete release
        # even if the outcome is uncertain. A durable pointer might name it.
        # A subsequent invocation can reauthenticate and reuse it.
        $newDirectory=$null
        Write-InstallState $fs $Root $before ([ordered]@{schema=1;channel='stable';active=$candidate.Id;previous=$old;high_water=$candidate.Id})
        return [pscustomobject]@{status='installed';version=$candidate.Version;channel='stable';executable=(Join-Path $destination ('app/'+$script:ImageName))}
    } finally {
        # Dispose ZIP readers, not the underlying retained native file handles.
        Close-Release $candidate
        foreach ($release in $opened) { Close-Release $release }
        try {
            if ($newDirectory) {
                # Do not touch unknown/new editor entries. Only created
                # handles can be deleted; a nonempty directory is preserved.
                try { $fs.RemoveCreatedUnder($newDirectory) }
                catch { Write-Warning 'Partial release preserved; explicit recovery required' }
            }
        } finally {
            $copyWitness=$null
            $directoryWitness=$null
            try {
                if ($null -ne $rollbackInspection) {
                    $directoryWitness=$fs.OpenIdentityWitness($pinnedTempDir)
                    if ($null -ne $rollbackInspection.CopySha) {
                        $copyWitness=$fs.OpenIdentityWitness($snapshot.CopyPin)
                    }
                }
            } catch {
                # Preserve the copy when either identity witness cannot be opened.
            } finally {
                try { $fs.Dispose() } finally {
                    Remove-ExactRollbackInspection $rollbackInspection $copyWitness $directoryWitness
                }
            }
        }
    }
}
