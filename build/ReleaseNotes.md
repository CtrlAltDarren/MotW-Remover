## Open MotW Remover on Windows 10 or 11

1. Open **Windows PowerShell** or **PowerShell 7**.
2. Install this version from [PowerShell Gallery](https://www.powershellgallery.com/packages/MotWRemover/{{VERSION}}) for your account.

   ```powershell
   Install-Module -Name MotWRemover -RequiredVersion {{VERSION}} -Repository PSGallery -Scope CurrentUser
   ```

3. Open the app. If you previously loaded another version, open a new window of the same PowerShell edition first.

   ```powershell
   Start-MotWRemover
   ```

Next time, use just the second command. If the Gallery package is still being published, use the verified ZIP below.

[What changed in v{{VERSION}}](https://github.com/CtrlAltDarren/MotW-Remover/blob/v{{VERSION}}/CHANGELOG.md)

<details>
<summary>Open the verified ZIP without installing the module</summary>

These commands download v{{VERSION}} to a temporary folder, check the download and open the app. No administrator access is needed.

```powershell
$url = 'https://github.com/CtrlAltDarren/MotW-Remover/releases/download/v{{VERSION}}/MotWRemover-v{{VERSION}}-Module.zip'
$expected = 'SHA256:{{ZIP_SHA256}}'
$folder = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
$null = New-Item -ItemType Directory -Path $folder -ErrorAction Stop
$zip = Join-Path $folder 'MotWRemover.zip'
Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing -ErrorAction Stop
$digest = Get-FileHash -LiteralPath $zip -Algorithm SHA256 -ErrorAction Stop
if ("$($digest.Algorithm):$($digest.Hash)" -eq $expected) {
    Expand-Archive -LiteralPath $zip -DestinationPath $folder -ErrorAction Stop
    Import-Module (Join-Path $folder 'MotWRemover\MotWRemover.psd1') -ErrorAction Stop
    Start-MotWRemover
} else {
    throw 'The download did not match the published SHA-256. Nothing was opened.'
}
```

If your organisation blocks scripts, ask your IT team for help. To reopen the app in the same PowerShell window, type `Start-MotWRemover` and press **Enter**.

</details>

## Review your files

Drag your files or folder into the app and select **Scan**. Scanning leaves your files unchanged.

**Only unblock files you trust.** Unblocking reduces Windows security warnings. Untick any files you’re unsure about, then select **Unblock Selected Files** and confirm.

[See a screenshot](https://github.com/CtrlAltDarren/MotW-Remover#review-files) · [Get help](https://ctrlaltdarren.github.io/MotW-Remover/#faq)

<details>
<summary>Manual downloads and verification</summary>

Choose **one** download. The source code archives are for developers.

- [Standalone PowerShell script](https://github.com/CtrlAltDarren/MotW-Remover/releases/download/v{{VERSION}}/MotW-Remover.ps1) — a single file that opens the app.
- [PowerShell module ZIP](https://github.com/CtrlAltDarren/MotW-Remover/releases/download/v{{VERSION}}/MotWRemover-v{{VERSION}}-Module.zip) — the desktop app and PowerShell commands.

Before running either file, compare its SHA-256 hash with its entry in [SHA256SUMS.txt](https://github.com/CtrlAltDarren/MotW-Remover/releases/download/v{{VERSION}}/SHA256SUMS.txt). Open PowerShell in the download folder and run the line for your file. Stop if the values differ.

```powershell
Get-FileHash -LiteralPath .\MotW-Remover.ps1 -Algorithm SHA256
Get-FileHash -LiteralPath .\MotWRemover-v{{VERSION}}-Module.zip -Algorithm SHA256
```

**For the script**, run `.\MotW-Remover.ps1` in that folder.

**For the ZIP**, choose **Extract All** and keep the extracted folder. Open PowerShell in the folder that contains the `MotWRemover` folder, then run both lines.

```powershell
Import-Module .\MotWRemover\MotWRemover.psd1 -ErrorAction Stop
Start-MotWRemover
```

Select **Add Desktop Shortcut** in the app if you want to open it again later. Keep the script or extracted folder in place.

</details>

<details>
<summary>For administrators — verify the GitHub build</summary>

With [GitHub CLI](https://cli.github.com/) installed and signed in, open PowerShell in an empty folder. These commands download the release files and check that GitHub built them from this repository.

```powershell
gh release download v{{VERSION}} --repo CtrlAltDarren/MotW-Remover
gh attestation verify .\MotWRemover-v{{VERSION}}-Module.zip --repo CtrlAltDarren/MotW-Remover
gh attestation verify .\MotW-Remover.ps1 --repo CtrlAltDarren/MotW-Remover
gh attestation verify .\SHA256SUMS.txt --repo CtrlAltDarren/MotW-Remover
Get-Content -LiteralPath .\SHA256SUMS.txt
Get-FileHash -LiteralPath .\MotW-Remover.ps1, .\MotWRemover-v{{VERSION}}-Module.zip -Algorithm SHA256
```

Stop if any check fails or either hash differs from its entry in `SHA256SUMS.txt`.

</details>
