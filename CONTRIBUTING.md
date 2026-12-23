# Contributing

Please follow our [code of conduct](CODE_OF_CONDUCT.md) in issues, discussions and reviews.

Anyone can [report a bug or suggest a feature](https://github.com/CtrlAltDarren/MotW-Remover/issues/new/choose). Issues are public. Use fictional file names and paths, and leave out audit logs, signed URLs and personal information.

If you suspect a security vulnerability, [report it privately](https://github.com/CtrlAltDarren/MotW-Remover/security/advisories/new). See [the security policy](SECURITY.md) for what to include. Keep vulnerability details out of public issues and discussions.

Only repository collaborators can open pull requests. If you have a proposed fix and aren't a collaborator, describe it in the relevant issue unless it concerns a vulnerability.

## Development steps for collaborators

Change the module sources in MotWRemover. Rebuild the standalone script with `./build/Build-StandaloneScript.ps1`. Run `./build/Test-Release.ps1` in both Windows PowerShell 5.1 and PowerShell 7 on NTFS with Pester 5.7.1 and PowerShellGet 2.x available. Run `./build/Analyze.ps1` in PowerShell 7 with PSScriptAnalyzer 1.25.0. The NTFS test creates and removes isolated fixtures in the user's temporary folder.

Use `./build/Capture-Views.ps1` on a Windows desktop to regenerate the example images. It uses fictional data and drives the review window offscreen. Review the result before committing. Never commit actual audit logs.

Check [workflow permissions and tool versions](build/workflow-checks/README.md) when editing automation. Describe breaking changes and migration steps in the pull request. Keep private CSV files outside the repository and use only inert fixtures in tests.

Open a pull request targeting `main`. Pin GitHub Actions to full-length commit SHAs. All five required checks must pass on an up-to-date branch. Resolve review conversations before merging.

Maintainers can synchronise a stable version with `./build/Bump-Version.ps1 -Version 2.0.1` (example). Update release documentation and test before merging. Push the matching tag or dispatch Release on main once.
