#Requires -Version 7.0
$ErrorActionPreference = 'Stop'
Import-Module PSScriptAnalyzer -RequiredVersion 1.25.0
$root = Split-Path -Parent $PSScriptRoot
$files = @(git -C $root ls-files --cached --others --exclude-standard -- '*.ps1' '*.psm1' '*.psd1')
if ($LASTEXITCODE -or !$files.Count) { throw 'Cannot enumerate sources' }
$issues = @(foreach ($name in $files) {
    Invoke-ScriptAnalyzer -Path (Join-Path $root $name) -Severity Warning,Error
})
$results = @(foreach ($issue in $issues) {
    $uri = [IO.Path]::GetRelativePath($root,$issue.ScriptPath).Replace('\','/')
    @{
        ruleId=$issue.RuleName
        level=([string]$issue.Severity).ToLowerInvariant()
        message=@{text=$issue.Message}
        locations=@(@{physicalLocation=@{artifactLocation=@{uri=$uri};region=@{startLine=[math]::Max(1,[int]$issue.Line)}}})
    }
})
$report = @{
    version='2.1.0'
    runs=@(@{
        tool=@{driver=@{name='PSScriptAnalyzer';version='1.25.0';informationUri='https://github.com/PowerShell/PSScriptAnalyzer'}}
        results=$results
    })
}
$report | ConvertTo-Json -Depth 14 | Set-Content -LiteralPath (Join-Path $root 'powershell.sarif') -Encoding utf8
if ($issues.Count) { $issues | Format-Table -Wrap; throw 'Fix all PowerShell warnings and errors' }
Write-Output "Checked $($files.Count) sources. Zero warnings or errors."
