<#
.SYNOPSIS
  Downloads and verifies the build tools required by the Windows-bundled MSBuild 4.8 into tools\packages.

.DESCRIPTION
  - Microsoft.Net.Compilers.Toolset           : Roslyn csc.exe (C# 7.3). Windows ships only a C# 5 compiler.
  - Microsoft.NETFramework.ReferenceAssemblies.net48 : .NET Framework 4.8 reference assemblies
                                                (no targeting pack / Visual Studio install needed).
  Verifies SHA-256 hashes of all compiler/reference binaries (and Zip Slip safety) before activation.
  Only needs network access the first time. Works on Windows PowerShell 5.1 and PowerShell 7.
#>
[CmdletBinding()]
param(
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$packages = @(
    @{
        Id = 'Microsoft.Net.Compilers.Toolset'
        Version = '4.11.0'
        Check = 'tasks\net472\csc.exe'
        CheckSha256 = '4bc83b265ec572426400be71362cee353bf438a6ebf3dc8c307f91f76ebf0a2b'
        ManifestDir = 'tasks\net472'
        ManifestSha256 = '13a6553b493006eb65d3dc0a95e7de3f86ba14be45290edaa27e3a3f0acedbab'
        VerifyAuthenticode = $true
    },
    @{
        Id = 'Microsoft.NETFramework.ReferenceAssemblies.net48'
        Version = '1.0.3'
        Check = 'build\.NETFramework\v4.8\mscorlib.dll'
        CheckSha256 = '6b35530467b914b0b195146ca1d1485ddd219afaad6461103f16f54e952f75a9'
        ManifestDir = 'build\.NETFramework\v4.8'
        ManifestSha256 = '0fa75f8689e4f4c59ec6211eaf5fde69526199ca7dd4450f11aaf8110518bea6'
        VerifyAuthenticode = $false
    }
)

function Get-FileSha256Hex {
    param([Parameter(Mandatory = $true)][string]$Path)
    $sha = [Security.Cryptography.SHA256]::Create()
    $fs = [IO.File]::OpenRead($Path)
    try {
        return (-join ($sha.ComputeHash($fs) | ForEach-Object { $_.ToString('x2') }))
    }
    finally {
        $fs.Dispose()
        $sha.Dispose()
    }
}

function Get-DirectoryManifestSha256Hex {
    param([Parameter(Mandatory = $true)][string]$RootDir)
    if (-not (Test-Path -LiteralPath $RootDir -PathType Container)) {
        throw "Expected package directory not found: $RootDir"
    }
    $full = [IO.Path]::GetFullPath($RootDir).TrimEnd('\') + '\'
    $files = Get-ChildItem -LiteralPath $RootDir -File -Recurse -Force | Sort-Object {
        $_.FullName.Substring($full.Length).Replace('\', '/').ToLowerInvariant()
    }
    $sb = New-Object Text.StringBuilder
    foreach ($f in $files) {
        $rel = $f.FullName.Substring($full.Length).Replace('\', '/').ToLowerInvariant()
        $h = Get-FileSha256Hex -Path $f.FullName
        [void]$sb.Append($rel).Append(':').Append($h).Append("`n")
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return (-join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($sb.ToString())) | ForEach-Object { $_.ToString('x2') }))
    }
    finally {
        $sha.Dispose()
    }
}

function Expand-ZipSafely {
    param(
        [Parameter(Mandatory = $true)][string]$ZipPath,
        [Parameter(Mandatory = $true)][string]$DestinationDir
    )
    New-Item -ItemType Directory -Force -Path $DestinationDir | Out-Null
    $destFull = [IO.Path]::GetFullPath($DestinationDir).TrimEnd('\') + '\'
    $archive = [IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($entry in $archive.Entries) {
            $relPath = $entry.FullName.Replace('/', '\')
            if ([string]::IsNullOrEmpty($relPath) -or $relPath.StartsWith('\') -or [IO.Path]::IsPathRooted($relPath)) {
                throw "Unsafe zip entry path: $($entry.FullName)"
            }
            $targetPath = [IO.Path]::GetFullPath((Join-Path $DestinationDir $relPath))
            if (-not $targetPath.StartsWith($destFull, [StringComparison]::OrdinalIgnoreCase)) {
                throw "Zip entry escapes destination directory: $($entry.FullName)"
            }
            if ($entry.FullName.EndsWith('/') -or $entry.FullName.EndsWith('\')) {
                New-Item -ItemType Directory -Force -Path $targetPath | Out-Null
                continue
            }
            $parentDir = [IO.Path]::GetDirectoryName($targetPath)
            if (-not [string]::IsNullOrEmpty($parentDir) -and -not (Test-Path -LiteralPath $parentDir)) {
                New-Item -ItemType Directory -Force -Path $parentDir | Out-Null
            }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $targetPath, $true)
        }
    }
    finally {
        $archive.Dispose()
    }
}

function Assert-AuthenticodeValidMicrosoft {
    param([Parameter(Mandatory = $true)][string]$FilePath)
    if (-not ('CuaLinkWinTrustVerifier' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class CuaLinkWinTrustVerifier
{
    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, ref WINTRUST_DATA pWVTData);

    public static int VerifyFile(string filePath)
    {
        var actionId = new Guid("00aac56b-cd44-11d0-8cc2-00c04fc295ee");
        var fileInfo = new WINTRUST_FILE_INFO
        {
            cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)),
            pcwszFilePath = filePath,
            hFile = IntPtr.Zero,
            pgKnownSubject = IntPtr.Zero
        };
        IntPtr fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
        try
        {
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);
            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_NONE,
                dwUnionChoice = WTD_CHOICE_FILE,
                pFile = fileInfoPtr,
                dwStateAction = WTD_STATEACTION_VERIFY,
                dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL
            };
            int status = WinVerifyTrust(IntPtr.Zero, actionId, ref data);
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(IntPtr.Zero, actionId, ref data);
            return status;
        }
        finally
        {
            Marshal.DestroyStructure(fileInfoPtr, typeof(WINTRUST_FILE_INFO));
            Marshal.FreeHGlobal(fileInfoPtr);
        }
    }
}
"@
    }
    $wvtStatus = [CuaLinkWinTrustVerifier]::VerifyFile($FilePath)
    if ($wvtStatus -ne 0) {
        throw ("WinVerifyTrust failed with HRESULT 0x{0:X8}" -f $wvtStatus)
    }
    $cert = [Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($FilePath)
    if ($null -eq $cert -or $cert.Subject -notlike '*O=Microsoft Corporation*') {
        $subj = if ($null -ne $cert) { $cert.Subject } else { 'None' }
        throw "Unexpected Authenticode signer: $subj"
    }
}

function Assert-PackageIntegrity {
    param(
        [Parameter(Mandatory = $true)][hashtable]$Pkg,
        [Parameter(Mandatory = $true)][string]$PackageRoot
    )
    $checkPath = Join-Path $PackageRoot $Pkg.Check
    if (-not (Test-Path -LiteralPath $checkPath -PathType Leaf)) {
        throw "Unexpected package layout: $checkPath not found"
    }
    $actualCheck = Get-FileSha256Hex -Path $checkPath
    if ($actualCheck -ne $Pkg.CheckSha256) {
        throw "SHA-256 mismatch for $($Pkg.Id) ($($Pkg.Check)): expected $($Pkg.CheckSha256), got $actualCheck"
    }

    $manifestRoot = Join-Path $PackageRoot $Pkg.ManifestDir
    $actualManifest = Get-DirectoryManifestSha256Hex -RootDir $manifestRoot
    if ($actualManifest -ne $Pkg.ManifestSha256) {
        throw "Directory manifest SHA-256 mismatch for $($Pkg.Id) ($($Pkg.ManifestDir)): expected $($Pkg.ManifestSha256), got $actualManifest"
    }

    if ($Pkg.VerifyAuthenticode) {
        try {
            Assert-AuthenticodeValidMicrosoft -FilePath $checkPath
        }
        catch {
            throw "Authenticode signature verification failed for $($Pkg.Id) ($($Pkg.Check)): $($_.Exception.Message)"
        }
    }
}

$packagesDir = Join-Path $PSScriptRoot 'packages'
New-Item -ItemType Directory -Force -Path $packagesDir | Out-Null

# Enforce TLS 1.2+ only (disable legacy TLS 1.0/1.1/SSL3).
$tlsProtocols = [Net.SecurityProtocolType]::Tls12
if ([Enum]::GetNames([Net.SecurityProtocolType]) -contains 'Tls13') {
    $tlsProtocols = $tlsProtocols -bor [Net.SecurityProtocolType]::Tls13
}
[Net.ServicePointManager]::SecurityProtocol = $tlsProtocols
Add-Type -AssemblyName System.IO.Compression.FileSystem

foreach ($pkg in $packages) {
    $id = $pkg.Id.ToLowerInvariant()
    $dest = Join-Path $packagesDir $id
    $stamp = Join-Path $dest '.version'

    if (-not $Force -and (Test-Path -LiteralPath (Join-Path $dest $pkg.Check)) -and (Test-Path -LiteralPath $stamp) -and
        ((Get-Content -LiteralPath $stamp -Raw).Trim() -eq $pkg.Version)) {
        Assert-PackageIntegrity -Pkg $pkg -PackageRoot $dest
        Write-Host "[restore] $($pkg.Id) $($pkg.Version) is up to date (verified)"
        continue
    }

    $url = "https://api.nuget.org/v3-flatcontainer/$id/$($pkg.Version)/$id.$($pkg.Version).nupkg"
    $runId = [Guid]::NewGuid().ToString('N')
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("cualink-$runId.zip")
    $stage = Join-Path $packagesDir ("$id.staging-$runId")
    Write-Host "[restore] Downloading $($pkg.Id) $($pkg.Version)"
    try {
        Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing
        Expand-ZipSafely -ZipPath $tmp -DestinationDir $stage
        Assert-PackageIntegrity -Pkg $pkg -PackageRoot $stage
        Set-Content -LiteralPath (Join-Path $stage '.version') -Value $pkg.Version -Encoding ASCII
        if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
        Move-Item -LiteralPath $stage -Destination $dest
    }
    finally {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $stage) {
            Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Write-Host "[restore] Done: $packagesDir"
