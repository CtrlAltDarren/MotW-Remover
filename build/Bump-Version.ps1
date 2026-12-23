[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$')][string]$Version)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$null = [version]$Version
$path = Join-Path $root 'MotWRemover/MotWRemover.psd1'
$old = (Import-PowerShellDataFile -LiteralPath $path).ModuleVersion
foreach ($name in 'MotWRemover/MotWRemover.psd1','MotWRemover/MotWRemover.psm1') {
    $path = Join-Path $root $name
    $text = [IO.File]::ReadAllText($path)
    if (!$text.Contains("'$old'")) { throw "Version out of sync in $name" }
    [IO.File]::WriteAllText($path,$text.Replace("'$old'","'$Version'"))
}
& (Join-Path $PSScriptRoot 'Build-StandaloneScript.ps1')
