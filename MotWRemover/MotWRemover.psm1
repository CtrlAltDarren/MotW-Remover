$script:MotWHome = $PSScriptRoot
$script:MotWEntry = Join-Path $PSScriptRoot 'MotWRemover.psd1'
$script:MotWVersion = '2.0.0'
. (Join-Path $PSScriptRoot 'Engine.ps1')
. (Join-Path $PSScriptRoot 'Desktop.ps1')
Export-ModuleMember -Function Start-MotWRemover, Get-MotWFile, Unblock-MotWFile, Install-MotWShortcut
