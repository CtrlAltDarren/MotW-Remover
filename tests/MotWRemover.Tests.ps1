BeforeDiscovery {
    $root = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $root 'MotWRemover/MotWRemover.psd1') -Force -Global
}
Describe 'MotWRemover' {
    It 'exports only the four review commands' {
        ((Get-Command -Module MotWRemover).Name | Sort-Object) -join ',' | Should -Be 'Get-MotWFile,Install-MotWShortcut,Start-MotWRemover,Unblock-MotWFile'
    }
    InModuleScope MotWRemover {
        It 'preselects ordinary documents' {
            foreach ($ext in 'pdf','docx','xlsx','pptx','png','jpg','txt','csv') {
                Get-MotWRiskClassification "Project 1.$ext" | Should -Be Standard
            }
        }
        It 'requires review for active, unknown, and disguised types' {
            foreach ($ext in 'exe','msi','ps1','bat','cmd','vbs','js','hta','scr','lnk','iso','vhd','chm','docm','xlsm','pptm','pdf.exe','exe.pdf','unknown') {
                Get-MotWRiskClassification "Invoice.$ext" | Should -Be HighRisk
            }
        }
        It 'keeps archives separate' {
            foreach ($ext in 'ZIP','7z','rar','cab') { Get-MotWRiskClassification "Backup.$ext" | Should -Be Archive }
        }
        It 'denies roots, system trees, device paths and user roots' {
            foreach ($p in 'C:\','D:\','\\server\share','\\server\share\','C:\Windows','C:\Windows\System32','C:\Program Files','C:\Program Files (x86)','C:\ProgramData','C:\Users\User','\\?\C:\','C:\work\..\Windows') {
                Test-MotWProtectedPath $p | Should -BeTrue -Because $p
            }
            Test-MotWProtectedPath 'C:\Users\Example\Downloads' | Should -BeFalse
            Test-MotWProtectedPath '\\server\share\Reports' | Should -BeFalse
        }
        It 'drops query, fragment and user info from both URLs' {
            $z = ConvertFrom-ZoneIdentifier "ZoneId=3`nHostUrl=https://user:demo@EXAMPLE.org/a?sig=hidden#secret`nReferrerUrl=https://example.net/b#hidden"
            $z.ZoneId | Should -Be 3
            $z.SourceDomain | Should -Be 'example.org'
            $z.HostUrl | Should -Be 'https://example.org/a'
            $z.ReferrerUrl | Should -Be 'https://example.net/b'
            (ConvertFrom-ZoneIdentifier 'HostUrl=bad?token=abc').SourceDomain | Should -BeNullOrEmpty
        }
        It 'fails closed on missing Windows binaries' {
            Mock Test-Path { $false }
            { Get-MotWBinary PowerShell } | Should -Throw
            { Get-MotWBinary Explorer } | Should -Throw
        }
        It 'rejects a redirected SystemRoot' {
            $original = $env:SystemRoot
            try {
                $env:SystemRoot = 'C:\Downloads'
                { Get-MotWBinary PowerShell } | Should -Throw
            } finally { $env:SystemRoot = $original }
        }
        It 'loads the review surface with protection enabled' {
            $view = Get-MotWWindow
            try {
                $view.FindName('Protect').IsChecked | Should -BeTrue
                $view.FindName('Review').Columns.Count | Should -Be 7
            } finally { $view.Close() }
        }
    }
}
