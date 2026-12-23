# MotW Remover for Windows 10 and 11

[![CI & Security](https://github.com/CtrlAltDarren/MotW-Remover/actions/workflows/ci.yml/badge.svg)](https://github.com/CtrlAltDarren/MotW-Remover/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/CtrlAltDarren/MotW-Remover/badge)](https://scorecard.dev/viewer/?uri=github.com/CtrlAltDarren/MotW-Remover)
[![GitHub Release](https://img.shields.io/github/v/release/CtrlAltDarren/MotW-Remover)](https://github.com/CtrlAltDarren/MotW-Remover/releases/latest)
![PowerShell 5.1 | 7+](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-075eb7)
![Platform Windows 10 | 11](https://img.shields.io/badge/Windows-10%20%7C%2011-075eb7)
[![MIT License](https://img.shields.io/github/license/CtrlAltDarren/MotW-Remover)](LICENSE)

Review and bulk unblock **trusted PDF and Office downloads** when Mark of the Web prevents Windows File Explorer Preview Pane from showing them. Use the WPF desktop app or PowerShell to see which files have a `Zone.Identifier` stream and export a CSV audit.

**Removing the mark reduces protection.** Check the file and sender first. Neither a familiar extension nor a displayed source domain proves a file is safe. This tool does not scan for malware. Keep a backup if you need the original zone data.

## Install and open

**PowerShell Gallery** — `MotWRemover` 2.0.0 is pending publication. The module is available now from the [verified GitHub release](https://github.com/CtrlAltDarren/MotW-Remover/releases/tag/v2.0.0). Use Windows PowerShell 5.1 or PowerShell 7 on Windows 10 or 11 with NTFS.

### Open the app now

[Open the PowerShell quick start](https://github.com/CtrlAltDarren/MotW-Remover/releases/tag/v2.0.0#start-the-desktop-app-now) and copy the first block into PowerShell. It downloads the module ZIP, verifies its SHA-256 hash and opens the desktop app. No elevation or GitHub CLI is required. Use the app only where local script policy permits it.

### Keep a local copy

Download the **module ZIP** from [Assets](https://github.com/CtrlAltDarren/MotW-Remover/releases/tag/v2.0.0). Verify it using the release instructions, then extract it to a permanent folder. Open PowerShell **in the folder containing the extracted `MotWRemover` directory** and run the following commands.

```powershell
Import-Module .\MotWRemover\MotWRemover.psd1 -ErrorAction Stop
Start-MotWRemover
```

For the single-file version, verify `MotW-Remover.ps1` and run `.\MotW-Remover.ps1` from its folder. The [release notes](https://github.com/CtrlAltDarren/MotW-Remover/releases/tag/v2.0.0) include optional GitHub CLI provenance checks and the installation commands for when Gallery publication completes.

## Review files

1. Drop files or a folder, choose a location or paste an absolute path. **Scan** reads the folder tree and checks the zone streams. No file changes occur during scanning.
2. Check each selected file. Clear any you do not recognise. The source domain comes from optional, unverified metadata. A blank field means no usable domain was found.
3. Choose **Unblock Selected Files** and confirm. Check each status and use **Export CSV Log** to save a new log. The tool uses `Unblock-File` and checks that the stream is gone. It does not open the files.

![Three standard documents selected with a ZIP and installer left protected](Images/v2-scan-results.png)

| Review label | Default | File types |
| --- | --- | --- |
| Safe Document / Media | Selected | PDF, DOCX, XLSX, PPTX, PNG, JPG, JPEG, TXT, CSV |
| Archive (Caution) | Unchecked | ZIP, 7Z, RAR, CAB. Extracted files may lose internet warnings. |
| High-Risk (Protected) | Unchecked | Programs, scripts, installers, shortcuts, disk images, compiled help, macro-enabled documents, misleading double extensions and unknown types |

Protected files require separate confirmation. Turning protection back on clears protected selections. The examples use fictional paths and sources.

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
- `Start-MotWRemover` opens the GUI. `Install-MotWShortcut` or the standalone `-CreateShortcut` creates a per-user shortcut. Keep the script or module at its original path. Optional `banner.jpg` or `logo.jpg` beside it replaces the shield.
- The default limit is 2,000 files across the selection. `-MaxFiles` changes it. Root drives, UNC share roots, Windows, Program Files, ProgramData and bare profile roots are protected. Linked items may be skipped, including some cloud-backed files. Access errors can stop a scan. Avoid folders that others can change while you review them.
- Use a new `.csv` path for each log. Logs contain UTC timestamps, full local paths, types, risk labels, zone IDs, source domains, sizes and results. Keep logs private. Raw URLs, query strings and fragments are omitted. In the GUI, `-LogPath` records the first completed scan. Export again for final results.

## FAQ

### Why does File Explorer say “The file you are attempting to preview could harm your computer”?

Windows can disable previews for internet downloads and files on an Internet Zone share. For a trusted local file, check Properties for Unblock. You may need to sign out and back in. A missing PDF preview handler or a share policy can still prevent a preview.

### What does “This file came from another computer and might be blocked” mean?

Windows recorded the file’s origin. Check the sender and contents before removing the mark. Leave unfamiliar files marked. For a single trusted file, use Properties → Unblock → Apply.

### Will this fix Office Protected View blocks?

Removing the internet mark may help with a trusted download. Office can still enforce Protected View because of its location, file validation, attachments or administrator policy. Leave those protections enabled.

Microsoft explains [File Explorer preview protection](https://support.microsoft.com/en-us/servicing/os/windows/docs/2025/10/file-explorer-automatically-disables-the-preview-feature-for-files-downloaded-from-the-internet) and [Office Protected View](https://support.microsoft.com/en-us/office/collab-files/what-is-protected-view).

[Website](https://ctrlaltdarren.github.io/MotW-Remover/) · [Changes](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [MIT licence](LICENSE)
