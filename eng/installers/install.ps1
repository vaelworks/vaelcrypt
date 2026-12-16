#!/usr/bin/env pwsh
#Requires -Version 5.1
param(
    [Alias('BinDir')][string]$InstallDir,
    [string]$BinName,
    [string]$Version,
    [string]$Arch,
    [string]$Os,
    [AllowEmptyString()][string]$Libc,
    [string]$BaseUrl,
    [switch]$Force,
    [Alias('DryRun')][switch]$Check,
    [switch]$SelfTest,
    [Alias('h')][switch]$Help
)

$ErrorActionPreference = 'Stop'

$ReleaseBase = 'https://github.com/vaelworks/vaelcrypt/releases/download'
$ReleaseVersion = 'latest'
$LatestFile = 'latest.txt'
$ChecksumsFile = 'SHA256SUMS.txt'
$ReleaseName = 'vcrypt'
$ArchiveBin = 'vcrypt'
$DefaultLinuxLibc = 'glibc'
$ReleaseTargets = 'linux-amd64-glibc linux-arm64-glibc macos-arm64 macos-amd64 windows-amd64'

# Embedded deterministic gzipped tar fixtures for offline self-tests.
$TestTarGood = '1f8b08000000000000ffedce310e82401404d03d0a47189255cf434142b146237a7fa234c4ce02b578af999f69feccc3f9dac6b2ab2439d6faca24ef99e4b0b99ffda9afb574d977d6ea31df875bc9577efda1696cedf2eb110000000000000000007c6c0187229c2f00280000'
$TestTarTraversal = '1f8b08000000000000ffedd4310e40401085e13d8a13f0c4e23c1bd944b1422cf71734a2512d8aff6bde649a996626ba610ade2425498db5474abaa7a4fa52effdb6b4d6644abbd6698d8b9b8d5e99f543bd0f61fc7a097c26cf0b1f3b37a57c01cff77fafdbaa2ab97f000000000000000000000000e0c906296e26d300280000'
$TestTarAbsolute = '1f8b08000000000000ffedd3310e40401085e13d8a1b7864719e956ca2582196fb0b1ad1a8d62afeaf999769e63513dd38076f9292a4d6da734a7a4e49cd2d1ffbaeb2d6144a5bebb2c5d52d469fdcfaa1c18730e52e816c4ad7c7d437deffff99db4635ff0f000000000000000000000000bcd9014324a0cd00280000'
$TestTarLink = '1f8b08000000000000ffedd4310ec2300c85e11c25477841a13d4f86482002ad9a727f045d5016a62445fdbfe5595eecc5cee13ea768aa92a4c1fb4f4a2a53d2f9ab7ef747e7bdb1aabbd6e699d7b0183599b5439798d2d47b097493ae8f5bed19bfefbfa89de446634fb9c1733af8fd030000000000000000000000e0bfbd00fe74501300280000'
$TestTarHardlink = '1f8b08000000000000ffedd4310a84400c85e1398a4778c2ac39cf8082c58832a3f717b5596cb61a75f1ff9a17d2244d92c330c5ce1525498df77b4a3aa7a4cf57bdf5adf6de552abbd661c973484e97cc7aa0be8b71bc7b09dca60fa92d3de3f7fd9f6b333357d5f982e7f4f2fb070000000000000000000000c07f5b01c7716a9800280000'
$TestTarDash = '1f8b08000000000000ffedd43d0a80300c86e11ec50b085fa5ea793a141c2a8ad5fb8bba88a3507fe07d96842cc9f225f97e8cc16425498d737b9574ad92ea53bfcd5beb9c2994f7acc392663f193db2eb83ba10e3f0f611784d99f23f801bf9af2a4bfe9f40fe010000000000000000000000fe6d0577f2383c00280000'

$OnWindows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
$RunningMacOS = if ($PSVersionTable.PSEdition -eq 'Core') { $IsMacOS } else { $false }
$RunningLinux = if ($PSVersionTable.PSEdition -eq 'Core') { $IsLinux } else { $false }

function Get-AppEnv([string]$Key) {
    [Environment]::GetEnvironmentVariable("VCRYPT_$Key")
}

function Test-BinName([string]$Name) {
    if ($Name -cnotmatch '\A[a-zA-Z0-9._-]+\z' -or $Name -in @('.', '..')) { return $false }
    !$OnWindows -or (!$Name.EndsWith('.') -and
        $Name -notmatch '\A(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(\.|\z)')
}

function Get-Destination([string]$DefaultName) {
    $Dir = $InstallDir
    if (!$Dir) { $Dir = Get-AppEnv 'INSTALL_DIR' }
    if (!$Dir) { $Dir = $env:XDG_BIN_HOME }
    if (!$Dir) {
        if ($OnWindows -and $env:LOCALAPPDATA) {
            $Dir = [IO.Path]::Combine($env:LOCALAPPDATA, 'Programs\bin')
        } elseif (!$HOME) {
            throw 'HOME is not set'
        } elseif ($OnWindows) {
            $Dir = [IO.Path]::Combine($HOME, 'AppData\Local\Programs\bin')
        } else {
            $Dir = [IO.Path]::Combine($HOME, '.local/bin')
        }
    }
    $Name = $BinName
    if (!$Name) { $Name = Get-AppEnv 'BIN_NAME' }
    if (!$Name) { $Name = $DefaultName }
    if (!(Test-BinName $Name)) { throw 'Invalid executable name' }
    if (![IO.Path]::IsPathRooted($Dir)) {
        if ($PWD.Provider.Name -ne 'FileSystem') { throw 'Relative install directories require a filesystem location' }
        $Dir = [IO.Path]::Combine($PWD.ProviderPath, $Dir)
    }
    [IO.Path]::GetFullPath([IO.Path]::Combine($Dir, $Name))
}

function Get-InstallItem([string]$Path) {
    try { Get-Item -LiteralPath $Path -Force -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] { return }
}

function Assert-Destination([string]$Path, [bool]$Replace) {
    $Item = Get-InstallItem $Path
    if ($Item -and ($Item.PSIsContainer -or ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint))) {
        throw 'Destination is a directory or reparse point'
    }
    if ($Item -and !$Replace) { throw 'Destination exists (use -Force to replace)' }
    $Bin = [IO.Path]::GetDirectoryName($Path)
    $Dir = $Bin
    while ($Dir) {
        $Item = Get-InstallItem $Dir
        if ($Item) {
            if ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                $MacAlias = $RunningMacOS -and $Dir -cne $Bin -and $Dir -cin @('/tmp', '/var', '/etc')
                if (!$MacAlias -or $Item.LinkTarget -cnotin @("private$Dir", "/private$Dir")) {
                    throw 'Bin path is a reparse point'
                }
            }
            if (!$Item.PSIsContainer) { throw 'Bin path is not a directory' }
        }
        $Dir = [IO.Path]::GetDirectoryName($Dir)
    }
}

function New-InstallerStage {
    $Temp = [IO.Path]::GetTempPath()
    if (!$OnWindows) {
        $Dir = & mktemp -d -- ([IO.Path]::Combine($Temp, 'vcrypt.XXXXXXXXXX'))
        if ($LASTEXITCODE -ne 0) { throw 'Cannot create staging directory' }
        return $Dir
    }
    $Dir = [IO.Path]::Combine($Temp, ('vcrypt-' + [Guid]::NewGuid().ToString('N')))
    $Acl = [Security.AccessControl.DirectorySecurity]::new()
    $Acl.SetAccessRuleProtection($true, $false)
    $Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $Acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $Identity.User, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    } finally { $Identity.Dispose() }
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        [void][IO.Directory]::CreateDirectory($Dir, $Acl)
    } else {
        [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($Dir), $Acl)
    }
    $Dir
}

function Assert-HttpsUri([Uri]$Uri) {
    if (!$Uri.IsAbsoluteUri -or $Uri.Scheme -ne 'https' -or !$Uri.Host -or $Uri.UserInfo -or $Uri.Fragment) {
        throw 'Download and redirect URLs must use HTTPS without credentials or fragments'
    }
}

function Save-Https([Uri]$Uri, [string]$Path, [long]$Limit) {
    Assert-HttpsUri $Uri
    Add-Type -AssemblyName System.Net.Http
    $Handler = [Net.Http.HttpClientHandler]::new()
    $Handler.AllowAutoRedirect = $false
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    } else {
        $Handler.SslProtocols = [Security.Authentication.SslProtocols]::Tls12 -bor
            [Security.Authentication.SslProtocols]::Tls13
    }
    $Client = [Net.Http.HttpClient]::new($Handler)
    $Client.Timeout = [TimeSpan]::FromMinutes(3)
    $Client.MaxResponseContentBufferSize = $Limit
    try {
        for ($Hop = 0; $Hop -le 5; $Hop++) {
            $Response = $Client.GetAsync($Uri).GetAwaiter().GetResult()
            try {
                $Status = [int]$Response.StatusCode
                if ($Status -in @(301, 302, 303, 307, 308) -and $Response.Headers.Location) {
                    $Uri = [Uri]::new($Uri, $Response.Headers.Location)
                    Assert-HttpsUri $Uri
                    continue
                }
                if ($Status -ne 200) { throw "Download failed (HTTP $Status)" }
                $File = [IO.File]::Open($Path, [IO.FileMode]::CreateNew)
                try { $Response.Content.CopyToAsync($File).GetAwaiter().GetResult() | Out-Null }
                finally { $File.Dispose() }
                return
            } finally { $Response.Dispose() }
        }
        throw 'Too many HTTPS redirects'
    } finally { $Client.Dispose() }
}

function Assert-Digest([string]$Path, [string]$Expected) {
    $Actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    if ($Actual -ine $Expected) { throw 'SHA-256 mismatch' }
}

function Test-AssetName([string]$Name) {
    $Name -cmatch '\A[a-zA-Z0-9][a-zA-Z0-9._+-]{0,239}\z' -and !$Name.EndsWith('.')
}

function Get-ReleaseVersion([string]$Value) {
    if ($Value.StartsWith('v', [StringComparison]::Ordinal)) { $Value = $Value.Substring(1) }
    if (!(Test-AssetName $Value)) { throw 'Invalid release version' }
    $Value
}

function Get-LatestUrl {
    if ($BaseUrl.EndsWith('/releases/download', [StringComparison]::Ordinal)) {
        $BaseUrl.Substring(0, $BaseUrl.Length - 9) + "/latest/download/$LatestFile"
    } else {
        "$BaseUrl/$LatestFile"
    }
}

function Get-ArchiveName([string]$ResolvedVersion) {
    $Name = "$ReleaseName-$ResolvedVersion-$Target.$Ext"
    if (!(Test-AssetName $Name)) { throw 'Invalid archive filename' }
    $Name
}

function Get-ManifestDigest([string]$Manifest, [string]$ArchiveName) {
    $Digest = $null
    foreach ($Line in [IO.File]::ReadLines($Manifest)) {
        if ($Line -cmatch '\A([a-fA-F0-9]{64}) [ *](.+)\z' -and $Matches[2] -ceq $ArchiveName) {
            if ($Digest) { throw 'Duplicate archive digest' }
            $Digest = $Matches[1]
        }
    }
    if (!$Digest) { throw 'Archive digest not found' }
    $Digest
}

function Assert-EntryPath([string]$EntryPath) {
    $Relative = $EntryPath -creplace '\A(\./)+', ''
    if ($EntryPath -cne './' -and ($EntryPath.StartsWith('-') -or $Relative.StartsWith('-') -or
        $Relative -cnotmatch '\A[a-zA-Z0-9._+-]+(/[a-zA-Z0-9._+-]+)*/?\z' -or
        $Relative -cmatch '(^|/)\.\.?(/|\z)' -or $Relative -cmatch '(^|/)-')) {
        throw 'Unsafe archive path (possible traversal)'
    }
}

function Assert-ZipEntry([IO.Compression.ZipArchiveEntry]$Entry, [string]$Root) {
    $Kind = ($Entry.ExternalAttributes -shr 16) -band 0xf000
    if (($Entry.ExternalAttributes -band 0x400) -or $Kind -notin @(0, 0x4000, 0x8000)) {
        throw 'ZIP contains a link or special entry'
    }
    Assert-EntryPath $Entry.FullName
    $FullPath = [IO.Path]::GetFullPath([IO.Path]::Combine($Root, $Entry.FullName))
    $Comparison = [StringComparison]::Ordinal
    if ($OnWindows) { $Comparison = [StringComparison]::OrdinalIgnoreCase }
    if (!$FullPath.StartsWith($Root, $Comparison) -or $FullPath.Length -le $Root.Length) {
        throw 'ZIP entry is not strictly inside staging directory'
    }
}

function Save-PayloadStream([IO.Stream]$Stream, [string]$Stage) {
    $File = [IO.File]::Open([IO.Path]::Combine($Stage, 'payload'), [IO.FileMode]::CreateNew)
    try {
        $Buffer = [byte[]]::new(65536)
        while (($Bytes = $Stream.Read($Buffer, 0, $Buffer.Length)) -gt 0) {
            if ($File.Length + $Bytes -gt 268435456) { throw 'Executable exceeds size limit' }
            $File.Write($Buffer, 0, $Bytes)
        }
        if (!$File.Length) { throw 'Empty archive executable' }
    } finally { $File.Dispose() }
}

function Read-ZipPayload([string]$Archive, [string]$Stage, [string]$ExpectedBin) {
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $Root = $Stage + [IO.Path]::DirectorySeparatorChar
    $Zip = [IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        $Member = $null
        if ($Zip.Entries.Count -gt 10000) { throw 'Too many ZIP entries' }
        foreach ($Entry in $Zip.Entries) {
            Assert-ZipEntry $Entry $Root
            if (($Entry.FullName -csplit '/')[-1] -ceq $ExpectedBin -and !$Entry.FullName.EndsWith('/')) {
                if ($Member) { throw 'Ambiguous archive executable' }
                $Member = $Entry
            }
        }
        if (!$Member -or $Member.Length -le 0 -or $Member.Length -gt 268435456) {
            throw 'Missing or invalid ZIP executable'
        }
        $Stream = $Member.Open()
        try { Save-PayloadStream $Stream $Stage }
        finally { $Stream.Dispose() }
    } finally { $Zip.Dispose() }
}

function Get-TarPath {
    if ($OnWindows -and $env:SystemRoot) {
        $SystemTar = [IO.Path]::Combine($env:SystemRoot, 'System32\tar.exe')
        if ([IO.File]::Exists($SystemTar)) { return $SystemTar }
    }
    $Cmd = Get-Command tar -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($Cmd) { return $Cmd.Source }
    return $null
}

function New-ProcessStartInfo([string]$FilePath, [string]$WorkingDirectory, [string[]]$ArgumentList) {
    $Info = [Diagnostics.ProcessStartInfo]::new($FilePath)
    $Info.WorkingDirectory = $WorkingDirectory
    $Info.UseShellExecute = $false
    $Info.RedirectStandardOutput = $true
    if ($null -ne $Info.PSObject.Properties['ArgumentList']) {
        foreach ($Arg in $ArgumentList) {
            $Info.ArgumentList.Add($Arg)
        }
    } else {
        $Quoted = foreach ($Arg in $ArgumentList) {
            if ($Arg -cmatch '[\s"]') { '"' + ($Arg -replace '"', '\"') + '"' } else { $Arg }
        }
        $Info.Arguments = $Quoted -join ' '
    }
    $Info
}

function Read-TarLines([string]$TarPath, [string]$Stage, [string[]]$ArgumentList) {
    $Info = New-ProcessStartInfo $TarPath $Stage $ArgumentList
    $Process = [Diagnostics.Process]::new()
    $Process.StartInfo = $Info
    $Mem = [IO.MemoryStream]::new()
    $Lines = [Collections.Generic.List[string]]::new()
    try {
        [void]$Process.Start()
        $Buffer = [byte[]]::new(8192)
        $TotalBytes = 0L
        $LineCount = 0
        $InLine = $false
        while (($Read = $Process.StandardOutput.BaseStream.Read($Buffer, 0, $Buffer.Length)) -gt 0) {
            $TotalBytes += $Read
            if ($TotalBytes -gt 4194304) {
                try { $Process.Kill() } catch {}
                $Process.WaitForExit()
                throw 'Archive listing exceeds size limit'
            }
            $Pos = 0
            while ($Pos -lt $Read) {
                $Next = [Array]::IndexOf($Buffer, [byte]10, $Pos, $Read - $Pos)
                if ($Next -lt 0) {
                    $InLine = $true
                    break
                }
                if ($Next -gt $Pos) { $InLine = $true }
                $LineCount++
                if ($LineCount -gt 10000) {
                    try { $Process.Kill() } catch {}
                    $Process.WaitForExit()
                    throw 'Too many archive entries'
                }
                $InLine = $false
                $Pos = $Next + 1
            }
            $Mem.Write($Buffer, 0, $Read)
        }
        if ($InLine) {
            $LineCount++
            if ($LineCount -gt 10000) {
                try { $Process.Kill() } catch {}
                $Process.WaitForExit()
                throw 'Too many archive entries'
            }
        }
        $Process.WaitForExit()
        if ($Process.ExitCode -ne 0) { throw 'Cannot list archive' }
        $Mem.Position = 0
        $Reader = [IO.StreamReader]::new($Mem, [Text.Encoding]::UTF8, $true)
        try {
            while ($null -ne ($Line = $Reader.ReadLine())) { $Lines.Add($Line) }
        } finally { $Reader.Dispose() }
    } finally {
        try {
            if (!$Process.HasExited) {
                $Process.Kill()
                $Process.WaitForExit()
            }
        } catch {}
        $Process.Dispose()
        $Mem.Dispose()
    }
    return ,$Lines.ToArray()
}

function Read-TarPayload([string]$Stage, [string]$ExpectedBin) {
    $TarPath = Get-TarPath
    if (!$TarPath) { throw 'tar is required to extract tar.gz archives' }
    $Names = Read-TarLines $TarPath $Stage @('-tzPf', 'archive')
    $Types = Read-TarLines $TarPath $Stage @('-tvzPf', 'archive')
    if ($Names.Count -ne $Types.Count -or $Names.Count -gt 10000) {
        throw 'Invalid archive listings'
    }
    $Member = $null
    for ($I = 0; $I -lt $Names.Count; $I++) {
        $Name = $Names[$I]
        Assert-EntryPath $Name
        if ($Types[$I] -cnotmatch '^[d-]' -or $Types[$I] -cmatch ' (link to|->) ') {
            throw 'Archive contains a link or special entry'
        }
        if ($Types[$I].StartsWith('-') -and ($Name -csplit '/')[-1] -ceq $ExpectedBin) {
            if ($Member) { throw 'Ambiguous archive executable' }
            $Member = $Name
        }
    }
    if (!$Member) { throw 'Executable not found in archive' }
    $Info = New-ProcessStartInfo $TarPath $Stage @('-xOPzf', 'archive', '--', $Member)
    $Process = [Diagnostics.Process]::Start($Info)
    try {
        Save-PayloadStream $Process.StandardOutput.BaseStream $Stage
        $Process.WaitForExit()
        if ($Process.ExitCode -ne 0) { throw 'Cannot extract executable' }
    } finally {
        if (!$Process.HasExited) { $Process.Kill(); $Process.WaitForExit() }
        $Process.Dispose()
    }
}

function Expand-VerifiedPayload([string]$Stage, [string]$Digest, [string]$Format, [string]$ExpectedBin) {
    $Archive = [IO.Path]::Combine($Stage, 'archive')
    Assert-Digest $Archive $Digest
    if ($Format -eq 'zip') { Read-ZipPayload $Archive $Stage $ExpectedBin }
    else { Read-TarPayload $Stage $ExpectedBin }
}

function Install-Payload([string]$Source, [string]$Destination, [bool]$Replace) {
    Assert-Destination $Destination $Replace
    $Dir = [IO.Path]::GetDirectoryName($Destination)
    [void][IO.Directory]::CreateDirectory($Dir)
    $Staged = [IO.Path]::Combine($Dir, ('.vcrypt-' + [Guid]::NewGuid().ToString('N')))
    try {
        [IO.File]::Copy($Source, $Staged)
        if (!$OnWindows) {
            & chmod 755 -- $Staged
            if ($LASTEXITCODE -ne 0) { throw 'Cannot set executable permissions' }
        }
        Assert-Destination $Destination $Replace
        if ($Replace -and [IO.File]::Exists($Destination)) {
            [IO.File]::Replace($Staged, $Destination, [NullString]::Value)
        } else {
            [IO.File]::Move($Staged, $Destination)
        }
        Write-Output "Installed $Destination"
    } finally {
        [IO.File]::Delete($Staged)
    }
}

function Install-VerifiedPayload([string]$Path, [string]$Destination, [bool]$Replace) {
    # Unblock-File runs ONLY after SHA-256 verification and safe extraction succeed.
    if ($OnWindows) { Unblock-File -LiteralPath $Path }
    Install-Payload $Path $Destination $Replace
}

function Assert-SelfTestRejection([scriptblock]$Action, [string]$ExpectedError) {
    try { & $Action }
    catch {
        if ($_.Exception.Message -ceq $ExpectedError) { return }
        throw
    }
    throw "Self-test expected rejection: $ExpectedError"
}

function Test-LinkedBinDirectory([string]$Stage) {
    $Real = [IO.Path]::Combine($Stage, 'real')
    $Link = [IO.Path]::Combine($Stage, 'bin')
    [void][IO.Directory]::CreateDirectory($Real)
    if ($OnWindows) {
        New-Item -ItemType Junction -Path $Link -Value $Real | Out-Null
    } else {
        & ln -s -- real $Link
        if ($LASTEXITCODE -ne 0) { throw 'Cannot create self-test symlink' }
    }
    try {
        Assert-SelfTestRejection { Assert-Destination ([IO.Path]::Combine($Link, 'sample')) $true } 'Bin path is a reparse point'
    } finally { [IO.Directory]::Delete($Link) }
}

function Test-StagedArchive([string]$Stage, [string]$Format, [string]$Rejection) {
    $Archive = [IO.Path]::Combine($Stage, 'archive')
    $PayloadPath = [IO.Path]::Combine($Stage, 'payload')
    $Digest = (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash
    if ($Rejection) {
        Assert-SelfTestRejection { Expand-VerifiedPayload $Stage $Digest $Format 'sample' } $Rejection
        if ([IO.File]::Exists($PayloadPath)) { throw 'Rejected archive produced a payload' }
    } else {
        Assert-SelfTestRejection { Expand-VerifiedPayload $Stage ('0' * 64) $Format 'sample' } 'SHA-256 mismatch'
        if ([IO.File]::Exists($PayloadPath)) { throw 'Checksum failure produced a payload' }
        Expand-VerifiedPayload $Stage $Digest $Format 'sample'
        Assert-Digest $PayloadPath '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824'
        [IO.File]::Delete($PayloadPath)
    }
    [IO.File]::Delete($Archive)
}

function Test-ZipArchives([string]$Stage) {
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $Sample = [IO.Path]::Combine($Stage, 'sample')
    [IO.File]::WriteAllText($Sample, 'hello')
    foreach ($Name in @('', '../escape', '/abs', 'C:/drive', 'dir\evil', '-sample', 'link')) {
        $Archive = [IO.Path]::Combine($Stage, 'archive')
        $Zip = [IO.Compression.ZipFile]::Open($Archive, [IO.Compression.ZipArchiveMode]::Create)
        $Rejection = ''
        try {
            [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($Zip, $Sample, 'wrapped/sample')
            if ($Name) {
                $Entry = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($Zip, $Sample, $Name)
                $Rejection = 'Unsafe archive path (possible traversal)'
                if ($Name -eq 'link') {
                    $Entry.ExternalAttributes = -1610612736
                    $Rejection = 'ZIP contains a link or special entry'
                }
            }
        } finally { $Zip.Dispose() }
        Test-StagedArchive $Stage 'zip' $Rejection
    }
}

function Test-TarArchive([string]$Stage, [string]$Hex, [string]$Rejection) {
    $Bytes = [byte[]]::new($Hex.Length / 2)
    for ($I = 0; $I -lt $Bytes.Length; $I++) {
        $Bytes[$I] = [Convert]::ToByte($Hex.Substring(2 * $I, 2), 16)
    }
    [IO.File]::WriteAllBytes([IO.Path]::Combine($Stage, 'archive'), $Bytes)
    Test-StagedArchive $Stage 'tar.gz' $Rejection
}

function Test-Installer {
    $Stage = New-InstallerStage
    try {
        Test-ZipArchives $Stage
        Test-LinkedBinDirectory $Stage
        $Tar = Get-TarPath
        if (!$Tar) { throw 'tar is required for tar.gz archive self-test' }
        Test-TarArchive $Stage $TestTarGood ''
        Test-TarArchive $Stage $TestTarTraversal 'Unsafe archive path (possible traversal)'
        Test-TarArchive $Stage $TestTarAbsolute 'Unsafe archive path (possible traversal)'
        Test-TarArchive $Stage $TestTarLink 'Archive contains a link or special entry'
        Test-TarArchive $Stage $TestTarHardlink 'Archive contains a link or special entry'
        Test-TarArchive $Stage $TestTarDash 'Unsafe archive path (possible traversal)'
        Write-Output 'Self-test passed (SHA-256, ZIP, tar.gz, and destination reparse guards)'
    } finally { [IO.Directory]::Delete($Stage, $true) }
}

if ($Help) {
    Write-Output 'Usage: install.ps1 [-InstallDir DIR | -BinDir DIR] [-BinName NAME]'
    Write-Output '  [-Version VERSION] [-Arch ARCH] [-Os OS] [-Libc LIBC] [-BaseUrl HTTPS_URL] [-Force] [-Check | -SelfTest] [-Help]'
    exit 0
}

if ($SelfTest) {
    if ($Check) { throw 'Use either -Check or -SelfTest' }
    Test-Installer
    exit 0
}

if (!$BaseUrl) { $BaseUrl = Get-AppEnv 'BASE_URL' }
if (!$BaseUrl) { $BaseUrl = $ReleaseBase }
$BaseUri = $null
if ($BaseUrl.Length -gt 2048 -or $BaseUrl -cnotmatch '\Ahttps://[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)*(:[0-9]{1,5})?(/[a-zA-Z0-9._~+/-]*)?\z' -or
    "$BaseUrl/" -cmatch '/\.\.?/' -or ![Uri]::TryCreate($BaseUrl, [UriKind]::Absolute, [ref]$BaseUri) -or
    $BaseUri.Scheme -ne 'https' -or $BaseUri.Port -eq 0) {
    throw 'Invalid HTTPS base URL'
}
$BaseUrl = $BaseUrl.TrimEnd('/')

if (!$Version) { $Version = Get-AppEnv 'VERSION' }
if (!$Version) { $Version = $ReleaseVersion }
if ($Version -cne 'latest') { $Version = Get-ReleaseVersion $Version }

if (!$Os) { $Os = Get-AppEnv 'OS' }
if (!$Os) {
    if ($OnWindows) { $Os = 'windows' }
    elseif ($RunningMacOS) { $Os = 'macos' }
    elseif ($RunningLinux) { $Os = 'linux' }
    else { throw 'Unsupported host OS' }
}
$Os = $Os.ToLowerInvariant()
if ($Os -notin @('linux', 'macos', 'windows')) { throw 'Unsupported release OS' }

# CPU selection precedence: -Arch parameter > ARCH > VCRYPT_ARCH > host detection.
if (!$Arch) { $Arch = $env:ARCH }
if (!$Arch) { $Arch = Get-AppEnv 'ARCH' }
if (!$Arch) {
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $Arch = $env:PROCESSOR_ARCHITEW6432
        if (!$Arch) { $Arch = $env:PROCESSOR_ARCHITECTURE }
    } else {
        $Arch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    }
}
$Cpu = switch -Regex ($Arch) {
    '\A(x86_64|x64|amd64)\z' { 'x86_64' }
    '\A(aarch64|arm64)\z' { 'aarch64' }
    '\A(i686|i386|x86|386|amd32)\z' { 'i686' }
    '\A(armv7l|armv7|armhf|arm32|arm)\z' { 'armv7l' }
    default { throw 'Unsupported release architecture' }
}
$Arch = switch ($Cpu) {
    'x86_64' { 'amd64' }
    'aarch64' { 'arm64' }
    'i686' { 'amd32' }
    'armv7l' { 'arm32' }
}

if (!$PSBoundParameters.ContainsKey('Libc')) {
    $EnvLibc = Get-AppEnv 'LIBC'
    if ($null -eq $EnvLibc) { $Libc = $DefaultLinuxLibc }
    else { $Libc = $EnvLibc }
}
if ($Libc -cnotin @('glibc', 'musl', '')) { throw 'Unsupported release libc' }
if ($Os -ne 'linux') { $Libc = '' }
$Suffix = ''
if ($Libc) { $Suffix = "-$Libc" }
$Target = "$Os-$Arch$Suffix"
if ($ReleaseTargets -and $Target -cnotin ($ReleaseTargets -split ' ')) {
    throw "Unsupported release target: $Target"
}

$Ext = 'tar.gz'
if ($Os -eq 'windows') {
    $Ext = 'zip'
    if ($ArchiveBin -notmatch '\.exe\z') { $ArchiveBin += '.exe' }
}
$Destination = Get-Destination $ArchiveBin

if ($Check) {
    if ($Version -ceq 'latest') { Write-Output "Version lookup: $(Get-LatestUrl) (offline; latest unresolved)" }
    Write-Output "Target: $Target"
    Write-Output "Archive: $BaseUrl/v$Version/$(Get-ArchiveName $Version)"
    Write-Output "Destination: $Destination"
    exit 0
}

Assert-Destination $Destination $Force.IsPresent
$Stage = New-InstallerStage
try {
    if ($Version -ceq 'latest') {
        $Pointer = [IO.Path]::Combine($Stage, 'latest')
        Save-Https "$(Get-LatestUrl)" $Pointer 1024
        $Version = Get-ReleaseVersion ([IO.File]::ReadAllText($Pointer) -creplace '\r?\n\z', '')
        if ($Version -ceq 'latest') { throw 'Invalid latest version' }
    }
    $ArchiveName = Get-ArchiveName $Version
    $ReleaseUrl = "$BaseUrl/v$Version"
    $Manifest = [IO.Path]::Combine($Stage, 'sums')
    $Archive = [IO.Path]::Combine($Stage, 'archive')
    Save-Https "$ReleaseUrl/$ChecksumsFile" $Manifest 1048576
    $Expected = Get-ManifestDigest $Manifest $ArchiveName
    Save-Https "$ReleaseUrl/$ArchiveName" $Archive 268435456
    Expand-VerifiedPayload $Stage $Expected $Ext $ArchiveBin
    Install-VerifiedPayload ([IO.Path]::Combine($Stage, 'payload')) $Destination $Force.IsPresent
} finally {
    [IO.Directory]::Delete($Stage, $true)
}
