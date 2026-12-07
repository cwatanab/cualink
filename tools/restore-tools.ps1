<#
.SYNOPSIS
  Downloads the build tools required by the Windows-bundled MSBuild 4.8 into tools\packages.

.DESCRIPTION
  - Microsoft.Net.Compilers.Toolset           : Roslyn csc.exe (C# 7.3). Windows ships only a C# 5 compiler.
  - Microsoft.NETFramework.ReferenceAssemblies.net48 : .NET Framework 4.8 reference assemblies
                                                (no targeting pack / Visual Studio install needed).
  Only needs network access the first time. Works on Windows PowerShell 5.1 and PowerShell 7.
#>
[CmdletBinding()]
param(
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$packages = @(
    @{ Id = 'Microsoft.Net.Compilers.Toolset'; Version = '4.11.0'; Check = 'tasks\net472\csc.exe' },
    @{ Id = 'Microsoft.NETFramework.ReferenceAssemblies.net48'; Version = '1.0.3'; Check = 'build\.NETFramework\v4.8\mscorlib.dll' }
)

$packagesDir = Join-Path $PSScriptRoot 'packages'
New-Item -ItemType Directory -Force -Path $packagesDir | Out-Null

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.IO.Compression.FileSystem

foreach ($pkg in $packages) {
    $id = $pkg.Id.ToLowerInvariant()
    $dest = Join-Path $packagesDir $id
    $stamp = Join-Path $dest '.version'

    if (-not $Force -and (Test-Path (Join-Path $dest $pkg.Check)) -and (Test-Path $stamp) -and
        ((Get-Content -LiteralPath $stamp -Raw).Trim() -eq $pkg.Version)) {
        Write-Host "[restore] $($pkg.Id) $($pkg.Version) is up to date"
        continue
    }

    $url = "https://api.nuget.org/v3-flatcontainer/$id/$($pkg.Version)/$id.$($pkg.Version).nupkg"
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("cualink-" + [Guid]::NewGuid().ToString('N') + '.zip')
    Write-Host "[restore] Downloading $($pkg.Id) $($pkg.Version)"
    try {
        Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing
        if (Test-Path $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
        [IO.Compression.ZipFile]::ExtractToDirectory($tmp, $dest)
    }
    finally {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }

    if (-not (Test-Path (Join-Path $dest $pkg.Check))) {
        throw "Unexpected package layout: $(Join-Path $dest $pkg.Check) not found"
    }
    Set-Content -LiteralPath $stamp -Value $pkg.Version -Encoding ASCII
}

Write-Host "[restore] Done: $packagesDir"
