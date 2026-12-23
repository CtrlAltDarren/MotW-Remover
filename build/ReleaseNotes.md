## Open MotW Remover in PowerShell

Review downloaded files on Windows 10 or 11. Only unblock files you trust. Removing Mark of the Web reduces Windows protections.

**PowerShell Gallery** — Check for `MotWRemover` {{VERSION}} in the [Gallery](https://www.powershellgallery.com/packages?q=MotWRemover) before using the Gallery instructions below. The PowerShell quick start works independently of Gallery publication.

### Start the desktop app now

Open **Windows PowerShell 5.1** or **PowerShell 7** on Windows. Copy the whole block into the same window. It downloads the official module ZIP into a new temporary folder, checks its SHA-256 hash, then opens the app. No administrator access, GitHub CLI or previous downloads are required. Follow your organisation’s script policy.

```powershell
$url = 'https://github.com/CtrlAltDarren/MotW-Remover/releases/download/v{{VERSION}}/MotWRemover-v{{VERSION}}-Module.zip'
$expected = '{{ZIP_SHA256}}'
$folder = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
$null = New-Item -ItemType Directory -Path $folder -ErrorAction Stop
$zip = Join-Path $folder 'MotWRemover.zip'
Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing -ErrorAction Stop
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -eq $expected) {
    Expand-Archive -LiteralPath $zip -DestinationPath $folder -ErrorAction Stop
    Import-Module (Join-Path $folder 'MotWRemover\MotWRemover.psd1') -ErrorAction Stop
    Start-MotWRemover
} else {
    throw 'The download did not match the published SHA-256. Nothing was opened.'
}
```

To reopen the app in the same session, run `Start-MotWRemover`. This temporary copy is for one session. For a permanent shortcut, keep the extracted module in a stable folder before creating the shortcut.

<details>
<summary>Install from PowerShell Gallery once this version is published</summary>

Check that the listing is published by CtrlAltDarren and links to this repository before installing. In a new PowerShell session, run the following commands.

```powershell
Install-Module -Name MotWRemover -RequiredVersion {{VERSION}} -Repository PSGallery -Scope CurrentUser -ErrorAction Stop
Import-Module -Name MotWRemover -RequiredVersion {{VERSION}} -ErrorAction Stop
Start-MotWRemover
```

</details>

<details>
<summary>Optional administrator verification with GitHub CLI</summary>

Install [GitHub CLI](https://cli.github.com/) and sign in with `gh auth login`. Open PowerShell in an empty folder and download the release assets before verifying their provenance.

```powershell
gh release download v{{VERSION}} --repo CtrlAltDarren/MotW-Remover
gh attestation verify .\MotWRemover-v{{VERSION}}-Module.zip --repo CtrlAltDarren/MotW-Remover
gh attestation verify .\MotW-Remover.ps1 --owner CtrlAltDarren
gh attestation verify .\SHA256SUMS.txt --repo CtrlAltDarren/MotW-Remover
Get-Content -LiteralPath .\SHA256SUMS.txt
Get-FileHash -LiteralPath .\MotW-Remover.ps1, .\MotWRemover-v{{VERSION}}-Module.zip -Algorithm SHA256
```

Check that each verification succeeds and both hashes match the corresponding entries in `SHA256SUMS.txt`. Stop on any mismatch. To use the standalone script after verification, run `.\MotW-Remover.ps1` from that folder.

</details>

[File review, audit commands and FAQ](https://github.com/CtrlAltDarren/MotW-Remover#readme)
