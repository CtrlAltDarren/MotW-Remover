[CmdletBinding()]
param([string]$Tag)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$manifest = Test-ModuleManifest -Path (Join-Path $root 'MotWRemover/MotWRemover.psd1')
if ($Tag -and $Tag -cne "v$($manifest.Version)") { throw "Tag $Tag does not match manifest." }
& (Join-Path $PSScriptRoot 'Build-StandaloneScript.ps1') -Check
$info = Test-ScriptFileInfo -LiteralPath (Join-Path $root 'MotW-Remover.ps1')
if ($info.Version -ne $manifest.Version.ToString()) { throw 'Script metadata mismatch' }
Import-Module Pester -RequiredVersion 5.7.1 -Force
$result = Invoke-Pester -Path (Join-Path $root 'tests/MotWRemover.Tests.ps1') -PassThru
if ($result.Result -ne 'Passed' -or !$result.PassedCount) { throw 'Pester failed' }
& (Join-Path $root 'tests/Test-NTFS.ps1')
