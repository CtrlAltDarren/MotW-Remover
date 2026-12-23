[CmdletBinding()]
param([switch]$Check)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$module = Join-Path $root 'MotWRemover'
$manifest = Import-PowerShellDataFile -LiteralPath (Join-Path $module 'MotWRemover.psd1')
$version = $manifest.ModuleVersion
$header = @"
<#PSScriptInfo

.VERSION $version
.DESCRIPTION $($manifest.Description)
.GUID 70b8bca9-044a-4a12-8bf6-a9a36306bb80
.AUTHOR CtrlAltDarren
.COPYRIGHT (c) 2026 CtrlAltDarren. MIT License.
.TAGS $($manifest.PrivateData.PSData.Tags -join ' ')
.LICENSEURI $($manifest.PrivateData.PSData.LicenseUri)
.PROJECTURI $($manifest.PrivateData.PSData.ProjectUri)
#>
#Requires -Version 5.1

<#
.DESCRIPTION
$($manifest.Description)
#>
"@
$parameters = @'
[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param(
    [Parameter(Position=0)][string[]]$Path,
    [switch]$AuditOnly,
    [switch]$Cli,
    [switch]$IncludeHighRisk,
    [ValidateRange(1,100000)][int]$MaxFiles = 2000,
    [string]$LogPath,
    [switch]$CreateShortcut
)
$ErrorActionPreference = 'Stop'
$script:MotWHome = $PSScriptRoot
$script:MotWEntry = $PSCommandPath
'@
$entry = @'
if ($CreateShortcut) {
    if ($AuditOnly -or $Cli -or $Path) { throw 'Run -CreateShortcut separately.' }
    Install-MotWShortcut
} elseif ($Cli -or $AuditOnly -or $WhatIfPreference) {
    if (!$Path) { throw 'Supply -Path with an absolute file or folder path.' }
    if ($AuditOnly) {
        Get-MotWFile -Path $Path -MaxFiles $MaxFiles -LogPath $LogPath
    } else {
        $options = @{}
        foreach ($key in 'WhatIf','Confirm') {
            if ($PSBoundParameters.ContainsKey($key)) { $options[$key] = $PSBoundParameters[$key] }
        }
        Unblock-MotWFile -Path $Path -MaxFiles $MaxFiles -LogPath $LogPath -IncludeHighRisk:$IncludeHighRisk @options
    }
} else {
    Start-MotWRemover -Path $Path -MaxFiles $MaxFiles -LogPath $LogPath
}
'@
$parts = @($header,$parameters,("`$script:MotWVersion = '$version'"))
foreach ($file in 'Engine.ps1','Desktop.ps1') {
    $parts += [IO.File]::ReadAllText((Join-Path $module $file)).Trim()
}
$parts += $entry
$content = (($parts -join "`n`n") -replace '\r\n?', "`n") + "`n"
$dest = Join-Path $root 'MotW-Remover.ps1'
$encoding = [Text.UTF8Encoding]::new($false)
if ($Check) {
    if (![Linq.Enumerable]::SequenceEqual([IO.File]::ReadAllBytes($dest),$encoding.GetBytes($content))) {
        throw 'Standalone drift. Run build/Build-StandaloneScript.ps1 and commit the output.'
    }
} else { [IO.File]::WriteAllText($dest,$content,$encoding) }
