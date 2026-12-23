Review downloaded files in the WPF desktop app or PowerShell. Check the source and trustworthiness of every file. Removing Mark of the Web reduces Windows protections. Programs, unknown types and archives start unchecked.

Download the standalone script or extract the module ZIP. Verify the downloaded artifacts before use.

```powershell
gh attestation verify .\MotW-Remover.ps1 --owner CtrlAltDarren
gh attestation verify .\SHA256SUMS.txt --repo CtrlAltDarren/MotW-Remover
Get-Content -LiteralPath .\SHA256SUMS.txt
Get-FileHash -LiteralPath .\MotW-Remover.ps1 -Algorithm SHA256
```

Compare the hash against the matching entry. Run the same checks for the ZIP if used. [Instructions and FAQ](https://github.com/CtrlAltDarren/MotW-Remover#readme)
