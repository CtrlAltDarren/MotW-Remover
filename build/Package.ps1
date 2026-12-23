[CmdletBinding()]
param([Parameter(Mandatory)][string]$Tag)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$manifest = Test-ModuleManifest -Path (Join-Path $root 'MotWRemover/MotWRemover.psd1')
if ("v$($manifest.Version)" -cne $Tag) { throw 'Invalid release version' }
& (Join-Path $PSScriptRoot 'Build-StandaloneScript.ps1') -Check
$dist = Join-Path $root dist
[void][IO.Directory]::CreateDirectory($dist)
$archive = Join-Path $dist "MotWRemover-$Tag-Module.zip"
$standalone = Join-Path $dist 'MotW-Remover.ps1'
Copy-Item -LiteralPath (Join-Path $root 'MotW-Remover.ps1') -Destination $standalone
Compress-Archive -LiteralPath (Join-Path $root 'MotWRemover') -DestinationPath $archive -Force
$checksums = foreach ($path in $standalone,$archive) {
    (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + [IO.Path]::GetFileName($path)
}
$checksums | Set-Content -LiteralPath (Join-Path $dist 'SHA256SUMS.txt') -Encoding ascii
