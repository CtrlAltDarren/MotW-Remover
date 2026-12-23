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

function Get-MotWItemState {
    param([IO.FileSystemInfo]$Item)
    # Offline, recall on open, or recall on data access. Never request hydration.
    if ([int]$Item.Attributes -band 0x441000) { return 'Unavailable' }
    if (!($Item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return 'Local' }

    Initialize-MotWNative
    [MotW.CloudFile]::State($Item.FullName)
}

function Initialize-MotWNative {
    if (!('MotW.CloudFile' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace MotW {
    public static class CloudFile {
        [StructLayout(LayoutKind.Sequential)]
        private struct AttributeTag { public uint Attributes, Tag; }

        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
        private static extern SafeFileHandle CreateFileW(string name, uint access, uint share,
            IntPtr security, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", ExactSpelling=true)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int infoClass,
            out AttributeTag info, uint size);

        [StructLayout(LayoutKind.Sequential)]
        private struct FileId { public ulong Volume, Low, High; }
        [StructLayout(LayoutKind.Sequential)]
        private struct Standard { public long Allocated, Length; public uint Links; public byte Pending, Directory; }

        [DllImport("kernel32.dll", EntryPoint="GetFileInformationByHandleEx", ExactSpelling=true)]
        private static extern bool QueryId(SafeFileHandle file, int kind, out FileId id, uint size);
        [DllImport("kernel32.dll", EntryPoint="GetFileInformationByHandleEx", ExactSpelling=true)]
        private static extern bool QueryStandard(SafeFileHandle file, int kind, out Standard data, uint size);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, System.Text.StringBuilder path,
            uint size, uint flags);

        // Read attributes only. At confirmation, deny concurrent writes and renames
        // of the primary file until the existing PowerShell operation has finished.
        public static SafeFileHandle Open(string path, bool protect) {
            const uint ReadAttributes = 0x80, ShareRead = 1, ShareAll = 7, OpenReparsePoint = 0x00200000;
            return CreateFileW(path, ReadAttributes, protect ? ShareRead : ShareAll, IntPtr.Zero,
                3, OpenReparsePoint, IntPtr.Zero);
        }

        public static string Identity(SafeFileHandle file, string path) {
            const int FileIdInfo = 18, FileStandardInfo = 1, FileAttributeTagInfo = 9;
            FileId id;
            Standard data;
            AttributeTag attr;
            if (file.IsInvalid ||
                !QueryId(file, FileIdInfo, out id, (uint)Marshal.SizeOf(typeof(FileId))) ||
                !QueryStandard(file, FileStandardInfo, out data, (uint)Marshal.SizeOf(typeof(Standard))) ||
                !GetFileInformationByHandleEx(file, FileAttributeTagInfo, out attr, (uint)Marshal.SizeOf(typeof(AttributeTag))) ||
                (id.Low == 0 && id.High == 0) || data.Links != 1 || data.Pending != 0 || data.Directory != 0 ||
                (attr.Attributes & 0x441000u) != 0 || (attr.Tag != 0 && !IsCloudTag(attr.Tag))) return null;
            var actual = new System.Text.StringBuilder(path.Length + 16);
            uint length = GetFinalPathNameByHandleW(file, actual, (uint)actual.Capacity, 0);
            string expected = path.StartsWith(@"\\") ? @"\\?\UNC\" + path.Substring(2) : @"\\?\" + path;
            if (length == 0 || length >= actual.Capacity ||
                !String.Equals(actual.ToString(), expected, StringComparison.OrdinalIgnoreCase)) return null;
            return id.Volume.ToString("X16") + id.High.ToString("X16") + id.Low.ToString("X16");
        }

        public static bool IsCloudTag(uint tag) {
            // Only IO_REPARSE_TAG_CLOUD and CLOUD_1 through CLOUD_F (MS-FSCC).
            return (tag & 0xFFFF0FFFu) == 0x9000001Au;
        }

        public static string State(string path) {
            const uint BackupSemantics = 0x02000000, OpenReparsePoint = 0x00200000;
            const int FileAttributeTagInfo = 9;
            // Query metadata on the reparse point itself, without following the target.
            using (var file = CreateFileW(path, 0, 7, IntPtr.Zero, 3,
                                           BackupSemantics | OpenReparsePoint, IntPtr.Zero)) {
                AttributeTag info;
                if (file.IsInvalid || !GetFileInformationByHandleEx(file, FileAttributeTagInfo,
                        out info, (uint)Marshal.SizeOf(typeof(AttributeTag)))) return "Unknown";
                if (!IsCloudTag(info.Tag)) return "Linked";
                return (info.Attributes & 0x441000u) == 0 ? "Local" : "Unavailable";
            }
        }
    }
}
"@
    }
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
        switch (Get-MotWItemState $ancestor) {
            'Local' { }
            'Unavailable' { throw 'Online-only item. Make it available on this device in File Explorer, then scan again.' }
            'Linked' { throw 'Linked files and folders are protected. Choose the original location instead.' }
            default { throw 'Could not verify this location. Choose a local file or folder.' }
        }
        if ($ancestor -is [IO.FileInfo]) { $ancestor = $ancestor.Directory } else { $ancestor = $ancestor.Parent }
    }
    return $item
}

function Get-MotWRecord {
    param([IO.FileInfo]$File, [string]$RelativePath, [Microsoft.Win32.SafeHandles.SafeFileHandle]$Guard)
    $zone = $null
    foreach ($stream in (Get-Item -LiteralPath $File.FullName -Force -Stream * -ErrorAction Stop)) {
        if ($stream.Stream -eq 'Zone.Identifier') { $zone = $stream; break }
    }
    if (!$zone) { return }
    if ($zone.Length -gt 65536) { throw 'Oversized zone metadata.' }
    if ($Guard) {
        $identity = [MotW.CloudFile]::Identity($Guard,$File.FullName)
    } else {
        Initialize-MotWNative
        $handle = [MotW.CloudFile]::Open($File.FullName,$false)
        try { $identity = [MotW.CloudFile]::Identity($handle,$File.FullName) }
        finally { $handle.Dispose() }
    }
    $metadata = ConvertFrom-ZoneIdentifier (Get-Content -LiteralPath $File.FullName -Force -Stream Zone.Identifier -Raw -ErrorAction Stop)
    [pscustomobject]@{
        Path = $File.FullName
        RelativePath = $RelativePath
        Extension = $File.Extension
        Risk = Get-MotWRiskClassification $File.Name
        ZoneId = $metadata.ZoneId
        SourceDomain = $metadata.SourceDomain
        Bytes = $File.Length
        ModifiedUtc = $File.LastWriteTimeUtc.Ticks
        ReviewId = $identity
        ReportType = 'Scan'
        Status = if ($identity) { 'Marked' } else { 'Failed - cannot verify identity' }
    }
}

function Open-MotWLog {
    param([string]$LogPath)
    if ([IO.Path]::GetExtension($LogPath) -ne '.csv' -or $LogPath -match '^.:.*:|^(?![A-Za-z]:).*:') {
        throw 'Choose a new .csv file.'
    }
    $stream = $writer = $null
    try {
        $dest = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LogPath)
        $stream = [IO.File]::Open($dest,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
        $writer = [IO.StreamWriter]::new($stream,[Text.UTF8Encoding]::new($true))
        $writer.WriteLine('"TimestampUtc","ReportType","Path","Extension","Risk","ZoneId","SourceDomain","Bytes","Status"')
        $writer.Flush()
        $writer
    } catch {
        if ($stream) { $stream.Dispose() }
        throw 'Cannot create the audit log. Choose a new CSV name in a writable folder.'
    }
}

function Write-MotWLogEntry {
    param([IO.TextWriter]$Writer,$Row)
    # Quote every column and omit raw zone URLs and internal identifiers.
    $values = @([datetime]::UtcNow.ToString('o'),$Row.ReportType,$Row.Path,$Row.Extension,
        $Row.Risk,$Row.ZoneId,$Row.SourceDomain,$Row.Bytes,$Row.Status)
    for ($i = 0; $i -lt $values.Count; $i++) {
        $values[$i] = '"' + ([string]$values[$i]).Replace('"','""') + '"'
    }
    $Writer.WriteLine(($values -join ','))
}

function Write-MotWLog {
    param([object[]]$Rows,[string]$LogPath)
    if (!$LogPath) { return }
    $writer = Open-MotWLog $LogPath
    try {
        foreach ($row in $Rows) { Write-MotWLogEntry $writer $row }
    } finally { $writer.Dispose() }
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
    $unreadable = 0
    $unavailable = 0
    $protected = 0
    foreach ($p in $Path) {
        $item = Get-MotWTarget $p
        $base = if ($item.PSIsContainer) { $item.FullName.TrimEnd('\') } else { $item.DirectoryName.TrimEnd('\') }
        $queue.Enqueue(@{Item=$item; Base=$base; Explicit=$true})
    }
    while ($queue.Count) {
        $next = $queue.Dequeue()
        $item = $next.Item
        if (!$seen.Add($item.FullName)) { continue }
        if ($item.PSIsContainer) {
            Get-ChildItem -LiteralPath $item.FullName -Force -ErrorAction Stop | ForEach-Object {
                $state = Get-MotWItemState $_
                if ($state -eq 'Unavailable') {
                    $unavailable++
                } elseif ($state -ne 'Local' -or (Test-MotWProtectedPath $_.FullName)) {
                    $protected++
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
    if ($protected) { Write-Warning "Skipped $protected linked, protected or unverified item(s)." }
    if ($unavailable) {
        Write-Warning "Skipped $unavailable online-only item(s). Make them available on this device to include them."
    }
    $rows = @(foreach ($candidate in $files) {
        $file = $candidate.Item
        $relative = if ($Path.Count -gt 1) { $file.FullName } else { $file.FullName.Substring($candidate.Base.Length + 1) }
        try {
            Get-MotWRecord $file $relative
        } catch [IO.IOException], [UnauthorizedAccessException], [Management.Automation.ItemNotFoundException] {
            if ($candidate.Explicit) { throw }
            $unreadable++
        }
    })
    if ($unreadable) { Write-Warning "Skipped $unreadable unreadable file(s). Check access and scan again." }
    Write-MotWLog $rows $LogPath
    $rows
}

function Get-MotWFailure {
    param([Management.Automation.ErrorRecord]$Record)
    $cause = $Record.Exception.GetBaseException()
    if ($cause -is [UnauthorizedAccessException] -or $Record.CategoryInfo.Category -eq 'PermissionDenied') {
        return 'Failed - access denied'
    }
    if ($cause -is [IO.FileNotFoundException] -or $cause -is [IO.DirectoryNotFoundException] -or
        $Record.CategoryInfo.Category -eq 'ObjectNotFound') { return 'Failed - missing file' }
    if ($cause -is [IO.IOException]) { return 'Failed - file in use or unreadable' }
    'Failed - could not verify file'
}

function Invoke-MotWReviewedFile {
    param($Row)
    if (!$Row.ReviewId) { return 'Failed - cannot verify identity' }
    $guard = $null
    try {
        $file = Get-MotWTarget $Row.Path
        if ($file.PSIsContainer -or $file.FullName -cne $Row.Path) { return 'Changed - rescan' }
        Initialize-MotWNative
        $guard = [MotW.CloudFile]::Open($file.FullName,$true)
        if ($guard.IsInvalid) { return 'Failed - locked or inaccessible' }
        $file.Refresh()
        $current = Get-MotWRecord $file $Row.RelativePath $guard
        if (!$current -or !$current.ReviewId -or $current.ReviewId -cne $Row.ReviewId -or
            $current.ModifiedUtc -ne $Row.ModifiedUtc -or $current.Bytes -ne $Row.Bytes -or
            $current.SourceDomain -ne $Row.SourceDomain -or $current.ZoneId -ne $Row.ZoneId -or
            $current.Risk -ne $Row.Risk) { return 'Changed - rescan' }

        Unblock-File -LiteralPath $file.FullName -ErrorAction Stop -Confirm:$false
        try {
            if (Get-MotWRecord $file $Row.RelativePath $guard) { return 'Failed - mark still present' }
        } catch { return 'Failed - verify result by rescanning' }
        'Unblocked'
    } catch {
        Get-MotWFailure $_
    } finally {
        if ($guard) { $guard.Dispose() }
    }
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
    if ($PSBoundParameters.ContainsKey('Reviewed')) {
        # The desktop submits only the individual paths from the confirmed selection.
        $allowed = [Collections.Generic.HashSet[string]]::new([string[]]$Path,[StringComparer]::OrdinalIgnoreCase)
        if ($Reviewed.Count -gt $MaxFiles) { throw "Scan limit exceeded ($MaxFiles files)." }
        foreach ($row in $Reviewed) {
            if (!$allowed.Remove($row.Path)) { throw 'Selection changed. Scan again.' }
        }
        $rows = @($Reviewed)
    } else {
        $rows = @(Get-MotWFile -Path $Path -MaxFiles $MaxFiles)
    }
    $writer = $null
    $interrupted = $false
    if ($LogPath -and !$WhatIfPreference) { $writer = Open-MotWLog $LogPath }
    try {
        foreach ($row in $rows) {
            $row.ReportType = if ($WhatIfPreference) { 'Preview' } else { 'Action' }
            if ($interrupted) {
                $row.Status = 'Skipped - log failed'
            } elseif (!$row.ReviewId) {
                $row.Status = 'Failed - cannot verify identity'
            } elseif ($row.Risk -ne 'Standard' -and !$IncludeHighRisk) {
                $row.Status = 'Protected'
            } elseif ($PSCmdlet.ShouldProcess($row.Path, "Remove Mark of the Web ($($row.Risk))")) {
                $row.Status = Invoke-MotWReviewedFile $row
            } elseif ($WhatIfPreference) {
                $row.Status = 'Preview - no changes'
            } else { $row.Status = 'Skipped - cancelled' }

            if ($writer -and !$interrupted) {
                try {
                    Write-MotWLogEntry $writer $row
                    $writer.Flush()
                } catch { $interrupted = $true }
            }
        }
    } finally {
        if ($writer) {
            try { $writer.Dispose() } catch { $interrupted = $true }
        }
    }
    if ($interrupted) {
        foreach ($row in $rows) { $row | Add-Member -NotePropertyName LogIncomplete -NotePropertyValue $true -Force }
        Write-Warning 'Audit log incomplete. Processing stopped. Save the returned results to a new CSV before retrying.'
    }
    $rows
}
