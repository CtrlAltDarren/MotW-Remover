# MotW Remover for Windows 10 and 11

[![CI & Security](https://github.com/CtrlAltDarren/MotW-Remover/actions/workflows/ci.yml/badge.svg)](https://github.com/CtrlAltDarren/MotW-Remover/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/CtrlAltDarren/MotW-Remover/badge)](https://scorecard.dev/viewer/?uri=github.com/CtrlAltDarren/MotW-Remover)
[![GitHub Release](https://img.shields.io/github/v/release/CtrlAltDarren/MotW-Remover)](https://github.com/CtrlAltDarren/MotW-Remover/releases/latest)
[![PowerShell Gallery version](https://img.shields.io/powershellgallery/v/MotWRemover)](https://www.powershellgallery.com/packages/MotWRemover)
[![PowerShell Gallery downloads](https://img.shields.io/powershellgallery/dt/MotWRemover)](https://www.powershellgallery.com/packages/MotWRemover)
![PowerShell 5.1 | 7+](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-075eb7)
![Platform Windows 10 | 11](https://img.shields.io/badge/Windows-10%20%7C%2011-075eb7)
[![MIT License](https://img.shields.io/github/license/CtrlAltDarren/MotW-Remover)](LICENSE)

Review and bulk unblock **trusted PDF and Office downloads** when Mark of the Web prevents Windows File Explorer Preview Pane from showing them. Use the WPF desktop app or PowerShell to see which files have a `Zone.Identifier` stream and export a CSV audit.

**Removing the mark reduces protection.** Check the file and sender first. Neither a familiar extension nor a displayed source domain proves a file is safe. This tool does not scan for malware. Keep a backup if you need the original zone data.

## Install and open

Use Windows 10 or 11 with NTFS and Windows PowerShell 5.1 or PowerShell 7. No administrator access is needed.

1. Open **Start**, type **Windows PowerShell** and press **Enter**.
2. Install [MotW Remover from PowerShell Gallery](https://www.powershellgallery.com/packages/MotWRemover) once. Copy this line into PowerShell and press **Enter**.

   ```powershell
   Install-Module -Name MotWRemover -Repository PSGallery -Scope CurrentUser
   ```

3. Once installation finishes, open the app with this command.

   ```powershell
   Start-MotWRemover
   ```

**Next time**, just run `Start-MotWRemover` in the same PowerShell edition or select **Add Desktop Shortcut** in the app.

Prefer a ZIP or standalone script? See [manual downloads and verification](https://github.com/CtrlAltDarren/MotW-Remover/releases/latest). If your organisation blocks scripts, ask your IT team for help.

## Review files

1. Drop files or a folder, choose a location or paste an absolute path. **Scan** reads the folder tree and checks the zone streams. No file changes occur during scanning.
2. Check each selected file. Clear any you do not recognise. The source domain comes from optional, unverified metadata. A blank field means no usable domain was found.
3. Choose **Unblock Selected Files** and confirm. Check each status and use **Export CSV Log** to save a new log. The tool uses `Unblock-File` and checks that the stream is gone. It does not open the files.

![Three standard documents selected with a ZIP and installer left protected](Images/v2-scan-results.png)

| Review label | Default | File types |
| --- | --- | --- |
| Standard document / media | Selected | PDF, DOCX, XLSX, PPTX, PNG, JPG, JPEG, TXT, CSV |
| Archive (Caution) | Unchecked | ZIP, 7Z, RAR, CAB. Extracted files may lose internet warnings. |
| High-Risk (Protected) | Unchecked | Programs, scripts, installers, shortcuts, disk images, compiled help, macro-enabled documents, misleading double extensions and unknown types |

A standard file type does not prove a file is safe. Protected files require separate confirmation. Turning protection back on clears protected selections. Cancelling the final confirmation leaves all marks in place. The examples use fictional paths and sources.

**File checks in v2.0.1**

The desktop app records the Windows volume and file ID during review. After confirmation it checks the path, identity, file size, modification time, file category, zone ID and source domain again. If a file moved, disappeared, was replaced or cannot be verified, leave it marked and scan again. Files with multiple hard links cannot be selected. Continue to avoid folders other people can modify.

<details><summary>Warning</summary>

![Amber warning when a protected archive is selected](Images/v2-high-risk-warning.png)

</details>

<details><summary>Results</summary>

![Three sample documents unblocked while the archive and installer remain protected](Images/v2-unblocked-complete.png)

</details>

<details><summary>Protected paths</summary>

![Root drive scan blocked without changing files](Images/v2-protected-location.png)

</details>

## PowerShell and audit logs

```powershell
$folder = Join-Path $HOME 'Downloads'
Get-MotWFile -Path $folder -MaxFiles 2000 -LogPath .\review.csv
Unblock-MotWFile -Path (Join-Path $folder 'Report [1].pdf') -WhatIf
Install-MotWShortcut -WhatIf

.\MotW-Remover.ps1 -AuditOnly -Path $folder -LogPath .\inventory.csv
.\MotW-Remover.ps1 -Cli -Path $folder -WhatIf
```

- `Get-MotWFile` lists marked files. `Unblock-MotWFile` prompts by default and skips archives and high-risk files unless explicitly included with `-IncludeHighRisk`. Use `-WhatIf` first. The standalone `-Cli` mode uses the same controls. `-AuditOnly` takes precedence over unblocking.
- `Start-MotWRemover` opens the GUI. `Install-MotWShortcut` or the standalone `-CreateShortcut` creates a per-user shortcut with the blue shield icon. Repeat the command to refresh the icon for the same installation. Keep the script or module at its original path and the icon in `%LOCALAPPDATA%\MotWRemover`. Optional `banner.jpg` or `logo.jpg` beside the app replaces the header artwork only.
- The default limit is 2,000 files across the selection. `-MaxFiles` changes it. Root drives, UNC share roots, Windows, Program Files, ProgramData and bare profile roots are protected. Avoid folders that others can change while you review them.
- Desktop and Documents work when redirected to OneDrive. The scan checks locally available files and reports skipped online-only items. To include one, make it available on this device in File Explorer, wait for it to download, then scan again.
- Symbolic links, junctions and unverified reparse points stay protected. The scan reports unreadable files it skips inside a folder. Access errors on a selected file or folder can still stop a scan.
- Use a new `.csv` path for each log. Logs contain UTC timestamps, full local paths, types, risk labels, zone IDs, source domains, sizes and results. Keep logs private. Raw URLs, query strings and fragments are omitted. In the GUI, `-LogPath` records the first completed scan. Use **Export CSV Log** again for final results. Version 2.0.1 labels each row with a `ReportType` of `Scan` or `Action`.

### Saving action results in v2.0.1

The 2.0.0 command can change files before discovering that a requested CSV cannot be saved. Version 2.0.1 opens a new CSV and writes its header before the first change. It flushes each outcome before continuing. If a write fails, processing stops and the command flags the returned rows with `LogIncomplete`. Already completed changes remain in effect. Save the results to another new file and rescan before trying again. A preview with `-WhatIf` creates no log. If you import CSV logs, read the columns by name to accommodate the new `ReportType` column.

```powershell
# Use only a file you have reviewed and trust. Keep the results in this session.
$results = Unblock-MotWFile -Path "$HOME\Downloads\Report.pdf" -LogPath .\actions.csv
if ($results.LogIncomplete -contains $true) {
    $results | Select-Object ReportType,Path,Extension,Risk,ZoneId,SourceDomain,Bytes,Status |
        Export-Csv -LiteralPath .\recovered.csv -Encoding UTF8 -NoClobber -NoTypeInformation
}
```

## FAQ

### Why does File Explorer say “The file you are attempting to preview could harm your computer”?

Windows can disable previews for internet downloads and files on an Internet Zone share. For a trusted local file, check Properties for Unblock. You may need to sign out and back in. A missing PDF preview handler or a share policy can still prevent a preview.

### What does “This file came from another computer and might be blocked” mean?

Windows recorded the file’s origin. Check the sender and contents before removing the mark. Leave unfamiliar files marked. For a single trusted file, use Properties → Unblock → Apply.

### Will this fix Office Protected View blocks?

Removing the internet mark may help with a trusted download. Office can still enforce Protected View because of its location, file validation, attachments or administrator policy. Leave those protections enabled.

Microsoft explains [File Explorer preview protection](https://support.microsoft.com/en-us/servicing/os/windows/docs/2025/10/file-explorer-automatically-disables-the-preview-feature-for-files-downloaded-from-the-internet) and [Office Protected View](https://support.microsoft.com/en-us/office/collab-files/what-is-protected-view).

[Website](https://ctrlaltdarren.github.io/MotW-Remover/) · [Changes](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [MIT licence](LICENSE)
