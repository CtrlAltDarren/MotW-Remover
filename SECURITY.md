# Security policy

Report security concerns using [private vulnerability reporting](https://github.com/CtrlAltDarren/MotW-Remover/security/advisories/new). Include the affected version, Windows build, PowerShell edition, expected boundary and a minimal reproduction with inert files. Omit private paths, credentials, URLs and real downloads.

Security maintenance targets the latest 2.x release. Retire the old batch launcher. Verify release provenance before running the script. Do not elevate the tool or use it in a folder other users can change during review. Treat file names and domain metadata as untrusted. Removing a zone stream cannot certify file content or restore the original metadata later.
