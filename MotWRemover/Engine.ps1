function Get-MotWRiskClassification {
    param([string]$Name)
    $ext = [IO.Path]::GetExtension($Name).ToLowerInvariant()
    if ($Name -match '[\u202a-\u202e\u2066-\u2069]' -or
        $Name -match '\.(pdf|docx?|xlsx?|pptx?|png|jpe?g|txt|csv|exe|msi|ps1|bat|cmd|vbs|js|hta|scr|lnk|iso|vhd|chm|docm|xlsm|pptm)\s*\.[^.]+$') {
        return 'HighRisk'
    }
    if ($ext -in '.zip','.7z','.rar','.cab') { return 'Archive' }
    if ($ext -in '.pdf','.docx','.xlsx','.pptx','.png','.jpg','.jpeg','.txt','.csv') { return 'Standard' }
    # Unknown types require the same explicit review as programs and scripts.
    return 'HighRisk'
}

function ConvertFrom-ZoneIdentifier {
    param([string]$Text)
    $data = @{ ZoneId = $null; HostUrl = ''; ReferrerUrl = ''; SourceDomain = '' }
    foreach ($line in ($Text -split '\r?\n')) {
        if ($line -match '^\s*ZoneId\s*=\s*([0-4])\s*$') { $data.ZoneId = [int]$Matches[1] }
        if ($line -match '^\s*(HostUrl|ReferrerUrl)\s*=\s*(\S+)\s*$') {
            $key = $Matches[1]
            $url = $null
            if ([Uri]::TryCreate(($Matches[2] -split '[?#]',2)[0], [UriKind]::Absolute, [ref]$url) -and
                $url.Scheme -in 'http','https' -and $url.Host) {
                $data[$key] = $url.GetComponents([UriComponents]::SchemeAndServer -bor [UriComponents]::Path, [UriFormat]::UriEscaped)
            }
        }
    }
    foreach ($key in 'HostUrl','ReferrerUrl') {
        if ($data[$key]) { $data.SourceDomain = ([uri]$data[$key]).IdnHost.ToLowerInvariant(); break }
    }
    [pscustomobject]$data
}

function Test-MotWProtectedPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -match '^[\\/]{2}[?.][\\/]' -or
        $Path -match '^(?![A-Za-z]:[\\/]).*:' -or $Path -match '^.:.*:' -or
        $Path -match '(^|[\\/])[^\\/]*[ .]([\\/]|$)') { return $true }
    try {
        $full = [IO.Path]::GetFullPath($Path).TrimEnd('\','/')
        $root = [IO.Path]::GetPathRoot($full + '\').TrimEnd('\','/')
        if (!$root -or $root -eq $full) { return $true }
        foreach ($system in @($env:SystemRoot,$env:ProgramFiles,$env:ProgramW6432,${env:ProgramFiles(x86)},$env:ProgramData,
            "$env:SystemDrive\Windows","$env:SystemDrive\Program Files","$env:SystemDrive\Program Files (x86)","$env:SystemDrive\ProgramData")) {
            if ($system -and ($full -eq $system -or $full.StartsWith($system + '\',[StringComparison]::OrdinalIgnoreCase))) { return $true }
        }
        if ($full -eq $env:USERPROFILE -or $full -match '^[A-Za-z]:\\Users(\\[^\\]+)?$') { return $true }
        return $false
    } catch { return $true }
}

function Get-MotWTarget {
    param([string]$Path)
    if ($Path -notmatch '^(?:[A-Za-z]:[\\/]|\\\\[^\\]+\\[^\\]+)' -or (Test-MotWProtectedPath $Path)) {
        throw 'Protected location. Choose an absolute path inside a working folder, such as Downloads.'
    }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSProvider.Name -ne 'FileSystem' -or (Test-MotWProtectedPath $item.FullName)) { throw 'Protected location.' }
    $ancestor = $item
    while ($ancestor) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked files and folders are protected.' }
        if ($ancestor -is [IO.FileInfo]) { $ancestor = $ancestor.Directory } else { $ancestor = $ancestor.Parent }
    }
    return $item
}

function Get-MotWRecord {
    param([IO.FileInfo]$File, [string]$RelativePath)
    $streams = @(Get-Item -LiteralPath $File.FullName -Stream * -ErrorAction Stop)
    $zone = $streams | Where-Object Stream -eq 'Zone.Identifier' | Select-Object -First 1
    if (!$zone) { return }
    if ($zone.Length -gt 65536) { throw 'Oversized zone metadata.' }
    $metadata = ConvertFrom-ZoneIdentifier (Get-Content -LiteralPath $File.FullName -Stream Zone.Identifier -Raw -ErrorAction Stop)
    [pscustomobject]@{
        Path = $File.FullName
        RelativePath = $RelativePath
        Extension = $File.Extension
        Risk = Get-MotWRiskClassification $File.Name
        ZoneId = $metadata.ZoneId
        SourceDomain = $metadata.SourceDomain
        Bytes = $File.Length
        ModifiedUtc = $File.LastWriteTimeUtc.Ticks
        Status = 'Marked'
    }
}

function Write-MotWLog {
    param([object[]]$Rows,[string]$LogPath)
    if (!$LogPath) { return }
    if ([IO.Path]::GetExtension($LogPath) -ne '.csv' -or $LogPath -match '^.:.*:|^(?![A-Za-z]:).*:') { throw 'Choose a new .csv file.' }
    $utc = [datetime]::UtcNow.ToString('o')
    $format = @{}
    if ($PSVersionTable.PSVersion.Major -lt 6) { $format.NoTypeInformation = $true }
    $csv = @($Rows | Select-Object @{n='TimestampUtc';e={$utc}},Path,Extension,Risk,ZoneId,SourceDomain,Bytes,Status |
        ConvertTo-Csv @format)
    if (!$csv.Count) { $csv = @('"TimestampUtc","Path","Extension","Risk","ZoneId","SourceDomain","Bytes","Status"') }
    # Never replace a selected document or an earlier audit.
    $dest = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LogPath)
    $stream = [IO.File]::Open($dest,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
    try {
        $writer = [IO.StreamWriter]::new($stream,[Text.UTF8Encoding]::new($true))
        try { foreach ($line in $csv) { $writer.WriteLine($line) } } finally { $writer.Dispose() }
    } finally { $stream.Dispose() }
}

function Get-MotWFile {
    <#
    .SYNOPSIS
    Lists marked files under absolute paths, without changing the files.
    .EXAMPLE
    Get-MotWFile -Path "$HOME\Downloads" -LogPath .\audit.csv
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory,Position=0)][Alias('LiteralPath')][string[]]$Path,
        [ValidateRange(1,100000)][int]$MaxFiles = 2000,
        [string]$LogPath
    )
    $queue = [Collections.Generic.Queue[object]]::new()
    $files = [Collections.Generic.List[object]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $Path) {
        $item = Get-MotWTarget $p
        $base = if ($item.PSIsContainer) { $item.FullName.TrimEnd('\') } else { $item.DirectoryName.TrimEnd('\') }
        $queue.Enqueue(@{Item=$item; Base=$base})
    }
    while ($queue.Count) {
        $next = $queue.Dequeue()
        $item = $next.Item
        if (!$seen.Add($item.FullName)) { continue }
        if ($item.PSIsContainer) {
            Get-ChildItem -LiteralPath $item.FullName -Force -ErrorAction Stop | ForEach-Object {
                if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint -or (Test-MotWProtectedPath $_.FullName)) {
                    Write-Warning 'Skipped a protected or linked item.'
                } elseif ($_.PSIsContainer) {
                    $queue.Enqueue(@{Item=$_; Base=$next.Base})
                } elseif ($seen.Add($_.FullName)) {
                    $files.Add(@{Item=$_; Base=$next.Base})
                    if ($files.Count -gt $MaxFiles) { throw "Scan limit exceeded ($MaxFiles files). Choose a smaller folder." }
                }
            }
        } else { $files.Add($next) }
        if ($files.Count -gt $MaxFiles) { throw "Scan limit exceeded ($MaxFiles files). Choose a smaller folder." }
    }
    $rows = @(foreach ($candidate in $files) {
        $file = $candidate.Item
        $relative = if ($Path.Count -gt 1) { $file.FullName } else { $file.FullName.Substring($candidate.Base.Length + 1) }
        Get-MotWRecord $file $relative
    })
    Write-MotWLog $rows $LogPath
    $rows
}

function Unblock-MotWFile {
    <#
    .SYNOPSIS
    Review marked files and remove the zone stream from explicitly trusted files.
    .EXAMPLE
    Unblock-MotWFile -Path "$HOME\Downloads\Report.pdf" -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
    param(
        [Parameter(Mandatory,Position=0)][Alias('LiteralPath')][string[]]$Path,
        [ValidateRange(1,100000)][int]$MaxFiles = 2000,
        [switch]$IncludeHighRisk,
        [string]$LogPath,
        [Parameter(DontShow)][object[]]$Reviewed
    )
    $rows = @(Get-MotWFile -Path $Path -MaxFiles $MaxFiles)
    $index = @{}
    foreach ($row in $rows) { $index[$row.Path] = $row }
    if ($Reviewed) { $rows = $Reviewed }
    foreach ($row in $rows) {
        $current = $index[$row.Path]
        if (!$current -or $current.ModifiedUtc -ne $row.ModifiedUtc -or $current.Bytes -ne $row.Bytes -or
            $current.SourceDomain -ne $row.SourceDomain -or $current.ZoneId -ne $row.ZoneId -or $current.Risk -ne $row.Risk) {
            $row.Status = 'Changed - rescan'
        } elseif ($current.Risk -ne 'Standard' -and !$IncludeHighRisk) {
            $row.Status = 'Protected'
        } elseif ($PSCmdlet.ShouldProcess($current.Path, "Remove Mark of the Web ($($current.Risk))")) {
            try {
                $file = Get-MotWTarget $current.Path
                if ($file.PSIsContainer -or $file.LastWriteTimeUtc.Ticks -ne $current.ModifiedUtc -or $file.Length -ne $current.Bytes) {
                    throw 'File changed.'
                }
                Unblock-File -LiteralPath $file.FullName -ErrorAction Stop -Confirm:$false
                if (Get-MotWRecord $file $current.RelativePath) { throw 'Zone stream still exists.' }
                $row.Status = 'Unblocked'
            } catch {
                $row.Status = 'Failed - ' + $_.Exception.GetType().Name
            }
        } else { $row.Status = 'Skipped' }
    }
    if ($LogPath -and !$WhatIfPreference) { Write-MotWLog $rows $LogPath }
    $rows
}
