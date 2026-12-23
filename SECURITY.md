# Security policy

[Report a vulnerability privately](https://github.com/CtrlAltDarren/MotW-Remover/security/advisories/new) to the MotW Remover maintainer, [@CtrlAltDarren](https://github.com/CtrlAltDarren). Keep security details out of public issues, discussions and pull requests.

Include the MotW Remover version, Windows build, PowerShell edition, what you expected to be protected and what happened. Provide the smallest reproducible example using inert test files and fictional paths. Omit credentials, private paths, real downloads, audit logs and source URLs.

## What happens next

The maintainer aims to acknowledge private reports within **five business days**. This target covers the first response. The time to resolve a report depends on its impact, reproducibility and the work needed to test a fix. The maintainer will use the private report to request details, share progress and coordinate disclosure with the reporter.

## Supported versions

Security fixes target the latest stable 2.x release. Use the [latest release](https://github.com/CtrlAltDarren/MotW-Remover/releases/latest) and include your installed version when reporting a problem. Older 2.x builds and 1.x, including the batch launcher, do not receive separate fixes.

## What the tool can and cannot verify

- Removing Mark of the Web deletes zone metadata and can reduce Windows protections. The tool cannot certify a download as safe or restore that metadata. Verify the source and contents of every selected file.
- Treat file names, extensions, zone data and reported source domains as untrusted. A familiar domain or file type is no guarantee of origin. Pay particular attention to executable files, scripts, archives and unknown types.
- Review files you control, without elevation. Linked paths and files changed between review and action can point to a different target. Avoid folders where others can replace files during review.
- Audit CSVs can disclose local paths and domains. Store them privately. Check each action result before relying on a log to establish what changed.
- Verify release provenance before running downloaded scripts or modules. Follow the [installation and verification guidance](README.md).
