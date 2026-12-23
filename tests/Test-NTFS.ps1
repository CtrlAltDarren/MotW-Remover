$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'MotWRemover/MotWRemover.psd1') -Force
$bundle = Join-Path $root 'MotW-Remover.ps1'
$temp = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString()))).FullName
try {
    $report = Join-Path $temp 'report[1].pdf'
    $files = @($report,(Join-Path $temp 'sample.zip'),(Join-Path $temp 'invoice.pdf.exe'))
    foreach ($file in $files) {
        [IO.File]::WriteAllText($file,'inert test fixture')
        Set-Content -LiteralPath $file -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://TEST.example/file?sig=private#fragment"
    }
    $hash = (Get-FileHash -LiteralPath $report).Hash
    $rows = @(& $bundle -Path $temp -AuditOnly)
    if ($rows.Count -ne 3 -or $rows[0].SourceDomain -ne 'test.example') { throw 'Standalone audit failed' }
    if (@(Get-MotWFile -Path @($temp,$report,$temp) -MaxFiles 3).Count -ne 3) { throw 'Duplicate or overlapping selection' }
    if (@($rows | Where-Object { !$_.ReviewId -or $_.ReportType -ne 'Scan' }).Count) { throw 'Missing standalone review identity' }
    $blocked = $false
    try { Get-MotWFile -Path $temp -MaxFiles 2 } catch { $blocked = $_.Exception.Message -match 'Scan limit' }
    if (!$blocked) { throw 'Oversized scan accepted' }
    $null = Unblock-MotWFile -Path $temp -WhatIf
    if (@(Get-MotWFile $temp).Count -ne 3) { throw 'WhatIf changed the files' }
    $log = Join-Path $temp 'audit[1].csv'
    $result = @(Unblock-MotWFile -Path $temp -LogPath $log -Confirm:$false)
    if (@(Import-Csv -LiteralPath $log | Where-Object ReportType -eq 'Action').Count -ne 3) { throw 'Missing action results' }
    if (@($result | Where-Object Status -eq Unblocked).Count -ne 1 -or @(Get-MotWFile $temp).Count -ne 2) { throw 'Default selection failed' }
    if ((Get-FileHash -LiteralPath $report).Hash -ne $hash) { throw 'Primary stream changed' }
    if ((Get-Content -LiteralPath $log -Raw) -match 'sig=|private|fragment' -or @(Import-Csv -LiteralPath $log).Count -ne 3) { throw 'Audit failed' }
    Write-Output "NTFS integration passed on $($PSVersionTable.PSVersion)"
} finally {
    if ($temp -and [IO.Path]::GetDirectoryName($temp) -eq [IO.Path]::GetTempPath().TrimEnd('\')) {
        Remove-Item -LiteralPath $temp -Recurse -Force
    }
}
