# Workflow maintenance

The repository maintainer (@CtrlAltDarren) reviews tool versions monthly and when a security update is announced. The workflow checker runs in the read-only Gitleaks job on every CI run, including pull requests. Node.js 22 or later and npm are development tools for this check only.

From the repository root, run these commands.

```powershell
npm --prefix build/workflow-checks ci --ignore-scripts --no-audit --no-fund
npm --prefix build/workflow-checks test
npm --prefix build/workflow-checks run check
```

## Review permissions

Every workflow declares its default permissions. The current default grants read access to contents. The checker accepts an empty map or reduced access. Additional writes have specific purposes.

| Job | Extra access | Reason |
| --- | --- | --- |
| CI analyzer and DevSkim | security-events | Upload SARIF findings |
| Release validate | security-events | Permit the called CI workflow to upload the same findings |
| Release release | contents, id-token, attestations | Create the GitHub release and attest its files |
| Scorecard | security-events, id-token | Upload SARIF and publish the Scorecard result |

The Gallery key belongs only in the Gallery publish step. Never include it in PR workflows or logs. Keep checkout credential persistence disabled. Pin each external action and reusable workflow to a reviewed full commit SHA. Local references stay relative to this repository. Pass expressions to shell steps through environment variables, quote variables and validate values before use. The checker examines declarations. Also review the scripts and action code when granting access.

## Track updates

Dependabot checks action pins and the checker’s npm dependency weekly. Review the upstream source and changelog before merging. For software installed directly by CI, check these upstream releases separately.

| Tool | Current version | Update together |
| --- | --- | --- |
| [Gitleaks](https://github.com/gitleaks/gitleaks/releases) | 8.30.1 | Linux x64 archive URL and verified SHA256 in [CI](../../.github/workflows/ci.yml) |
| [Pester](https://github.com/pester/Pester/releases) | 5.7.1 | CI download, [release tests](../Test-Release.ps1) and [contributor instructions](../../CONTRIBUTING.md) |
| [PSScriptAnalyzer](https://github.com/PowerShell/PSScriptAnalyzer/releases) | 1.25.0 | CI install, [analyser import and SARIF version](../Analyze.ps1) and contributor instructions |

For a tool update, compare the upstream release notes, verify the package source and any supplied checksum, update the table and open a pull request. Include the old and new versions and test results. Check both Windows editions, Gitleaks, PSScriptAnalyzer and Microsoft DevSkim on the PR commit. Review skipped tests separately. A green job can include a skipped test.

CodeQL’s Actions analysis covers workflow code. Keep it alongside the PowerShell tests and static analysis. Review changes to this checker, its lockfile or its CI step manually because a pull request can change the checks themselves.
