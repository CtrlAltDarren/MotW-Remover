# Changelog

## 2.0.1 (unreleased)

### File review

- Recheck file identity and download metadata after confirmation. A replaced file or an unverified selection stays marked.
- Keep files with multiple hard links out of the selection. Count overlapping paths once and stop an oversized scan before returning actionable rows.
- Show errors in red, describe ordinary files as standard documents or media, and give desktop shortcuts a shield icon.

### Audit logs

- Open the requested action log before changing files and flush each result. A write failure stops further processing and flags incomplete results.
- Added the `ReportType` column after `TimestampUtc`. Read columns by name when importing CSV files. Use a new file for each export.

### Tests

- Added repeatable metadata, path, NTFS boundary, file replacement and audit tests for both PowerShell editions.

### Documentation

- Added a code of conduct and a private reporting link in the issue chooser and both issue forms.
- Documented how to report a vulnerability, when to expect a first response and which releases receive security fixes.

### Maintenance

- Added checks for action pins, workflow permissions and direct expression interpolation in shell scripts.

## [2.0.0](https://github.com/CtrlAltDarren/MotW-Remover/releases/tag/v2.0.0) — 2026-12-23

### Changed

- Replaced the WinForms script and batch launcher with a WPF review window, a PowerShell module and one generated script.

### Added

- Added source-domain review, conservative file selection, explicit confirmation and CSV audit logs.

### Security

- Added protected location checks, checks for linked items, the default 2,000-file limit and Windows binary path validation.
- Added two-edition Windows tests, security scanning, release checksums and build provenance.

## 1.x

The original Windows Forms utility analysed folders, checked zone streams and unblocked downloaded files.
