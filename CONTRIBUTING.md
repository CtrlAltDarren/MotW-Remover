# Contributing

Change the module sources in MotWRemover. Rebuild the standalone script with `./build/Build-StandaloneScript.ps1`. Run `./build/Test-Release.ps1` in both Windows PowerShell 5.1 and PowerShell 7 on NTFS with Pester 5.7.1 and PowerShellGet 2.x available. Run `./build/Analyze.ps1` in PowerShell 7 with PSScriptAnalyzer 1.25.0. The NTFS test creates and removes isolated fixtures in the user's temporary folder.

Use `./build/Capture-Views.ps1` on a Windows desktop to regenerate the example images. It uses fictional data and drives the review window offscreen. Review the result before committing. Never commit actual audit logs.

Open a pull request to main. Keep actions pinned by commit. Report security issues via [SECURITY.md](SECURITY.md).

Maintainers can synchronise a stable version with `./build/Bump-Version.ps1 -Version 2.0.1` (example). Update release documentation and test before merging. Push the matching tag or dispatch Release on main once.
