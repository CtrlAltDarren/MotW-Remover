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
        It 'scans hidden items without losing other results' {
            $folder = New-Item -Path (Join-Path $TestDrive hidden) -ItemType Directory
            foreach ($name in 'visible.txt','hidden.txt','desktop.ini') {
                $file = New-Item -Path (Join-Path $folder.FullName $name) -ItemType File -Value 'test'
                if ($name -ne 'desktop.ini') { Set-Content -LiteralPath $file.FullName -Stream Zone.Identifier -Value 'ZoneId=3' }
                if ($name -ne 'visible.txt') { $file.Attributes = $file.Attributes -bor [IO.FileAttributes]::Hidden }
            }
            $rows = @(Get-MotWFile -Path $folder.FullName -WarningAction Stop)
            $rows.Count | Should -Be 2
            $rows.RelativePath | Should -Contain 'hidden.txt'
        }
        It 'rejects real junctions and their descendants while scanning regular siblings' {
            $folder = New-Item -Path (Join-Path $TestDrive links) -ItemType Directory
            $dest = New-Item -Path (Join-Path $TestDrive original) -ItemType Directory
            foreach ($dir in $folder,$dest) {
                $file = New-Item -Path (Join-Path $dir.FullName 'test.txt') -ItemType File -Value 'test'
                Set-Content -LiteralPath $file.FullName -Stream Zone.Identifier -Value 'ZoneId=3'
            }
            $link = Join-Path $folder.FullName 'junction'
            $null = New-Item -Path $link -ItemType Junction -Target $dest.FullName -ErrorAction Stop
            try {
                { Get-MotWFile -Path $link } | Should -Throw '*Linked files*'
                { Get-MotWFile -Path (Join-Path $link 'test.txt') } | Should -Throw '*Linked files*'
                $rows = @(Get-MotWFile -Path $folder.FullName -WarningAction SilentlyContinue -WarningVariable skipped)
                $rows.Count | Should -Be 1
                $rows[0].RelativePath | Should -Be 'test.txt'
                "$skipped" | Should -Match 'Skipped 1 linked'
                $outside = Join-Path $dest.FullName 'test.txt'
                $before = (Get-FileHash -LiteralPath $outside).Hash
                $result = Unblock-MotWFile $folder.FullName -Confirm:$false -WarningAction SilentlyContinue
                $result.Status | Should -Be 'Unblocked'
                (Get-MotWFile $outside).ZoneId | Should -Be 3
                (Get-FileHash -LiteralPath $outside).Hash | Should -Be $before
                foreach ($tag in '9000001A','9000601A','9000701A','9000F01A') {
                    [MotW.CloudFile]::IsCloudTag([Convert]::ToUInt32($tag,16)) | Should -BeTrue
                }
                foreach ($tag in 'A0000003','A000000C','9000601B','8000001A') {
                    [MotW.CloudFile]::IsCloudTag([Convert]::ToUInt32($tag,16)) | Should -BeFalse
                }
            } finally { [IO.Directory]::Delete($link) }
        }
        It 'reports online-only children and refuses a direct online-only selection' {
            $folder = New-Item -Path (Join-Path $TestDrive cloud) -ItemType Directory
            $file = New-Item -Path (Join-Path $folder.FullName 'remote.txt') -ItemType File
            Mock Get-MotWItemState { 'Unavailable' } -ParameterFilter { $Item.Name -eq 'remote.txt' }
            @(Get-MotWFile -Path $folder.FullName -WarningAction SilentlyContinue -WarningVariable skipped).Count | Should -Be 0
            "$skipped" | Should -Match 'Skipped 1 online-only'
            { Get-MotWFile -Path $file.FullName } | Should -Throw '*Online-only*'
        }
        It 'counts an unreadable child while keeping direct file errors visible' {
            $folder = New-Item -Path (Join-Path $TestDrive locked) -ItemType Directory
            $file = New-Item -Path (Join-Path $folder.FullName 'locked.txt') -ItemType File
            Mock Get-MotWRecord { throw [IO.IOException]::new('File busy') }
            @(Get-MotWFile -Path $folder.FullName -WarningAction SilentlyContinue -WarningVariable skipped).Count | Should -Be 0
            "$skipped" | Should -Match 'Skipped 1 unreadable'
            { Get-MotWFile -Path $file.FullName } | Should -Throw '*File busy*'
        }
        It 'accepts exactly 2000 files, rejects 2001 before returning results and handles overlaps' {
            $dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'limit')).FullName
            $literal = Join-Path $dir 'review[1].txt'
            [IO.File]::WriteAllText($literal,'test')
            Set-Content -LiteralPath $literal -Stream Zone.Identifier -Value 'ZoneId=3'
            for ($i = 1; $i -lt 2000; $i++) { [IO.File]::WriteAllText((Join-Path $dir "$i.txt"),'') }
            $rows = @(Get-MotWFile -Path @($dir,$literal,$dir))
            $rows.Count | Should -Be 1
            $rows[0].Path | Should -BeExactly $literal
            [IO.File]::WriteAllText((Join-Path $dir 'extra.txt'),'')
            $seen = [Collections.Generic.List[object]]::new()
            { Get-MotWFile -Path $dir | ForEach-Object { $seen.Add($_) } } | Should -Throw '*Scan limit*'
            $seen.Count | Should -Be 0
        }
        It 'leaves a marked file outside the tree untouched when reached by a file symlink' {
            $folder = (New-Item -Path (Join-Path $TestDrive 'symlinks') -ItemType Directory).FullName
            $outside = Join-Path $TestDrive 'outside.txt'
            [IO.File]::WriteAllText($outside,'outside')
            Set-Content -LiteralPath $outside -Stream Zone.Identifier -Value 'ZoneId=3'
            $link = Join-Path $folder 'linked.txt'
            try { $null = New-Item -ItemType SymbolicLink -Path $link -Target $outside -ErrorAction Stop }
            catch {
                if ($_.Exception.Message -notmatch 'privilege|elevat|administrator|permission|denied') { throw }
                Set-ItResult -Skipped -Because 'This host does not permit file symlinks.'
                return
            }
            try {
                { Get-MotWFile -Path $link } | Should -Throw '*Linked files*'
                @(Unblock-MotWFile -Path $folder -Confirm:$false -WarningAction SilentlyContinue).Count | Should -Be 0
                (Get-MotWFile $outside).ZoneId | Should -Be 3
                [IO.File]::ReadAllText($outside) | Should -Be 'outside'
            } finally { [IO.File]::Delete($link) }
        }
        It 'keeps files with multiple hard links out of the actionable selection' {
            $outside = Join-Path $TestDrive 'original.txt'
            [IO.File]::WriteAllText($outside,'outside')
            Set-Content -LiteralPath $outside -Stream Zone.Identifier -Value 'ZoneId=3'
            $link = Join-Path $TestDrive 'alias.txt'
            $null = New-Item -ItemType HardLink -Path $link -Target $outside -ErrorAction Stop
            $row = Get-MotWFile $link
            Add-Type -AssemblyName PresentationFramework
            Initialize-MotWRow $row
            $row.Available | Should -BeFalse
            $row.Selected | Should -BeFalse
            (Unblock-MotWFile $link -Confirm:$false).Status | Should -BeLike 'Failed -*'
            (Get-MotWFile $outside).ZoneId | Should -Be 3
        }
        It 'rechecks a selection after replacement, move or deletion and reports the same outcomes in the UI and CSV' {
            $dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'identity')).FullName
            $files = foreach ($name in 'replaced','moved','deleted','unchanged','replacement') {
                $file = Join-Path $dir "$name.txt"
                [IO.File]::WriteAllText($file,'same size')
                Set-Content -LiteralPath $file -Stream Zone.Identifier -Value 'ZoneId=3'
                $file
            }
            $selected = $files[0..3]
            $review = @(Get-MotWFile -Path $selected)
            $review.Count | Should -Be 4
            $view = Get-MotWWindow
            try {
                foreach ($row in $review) { Initialize-MotWRow $row }
                $hash = (Get-FileHash -LiteralPath $files[3]).Hash
                $backup = Join-Path $dir 'original.txt'
                $moved = Join-Path $dir 'renamed.txt'
                [IO.File]::Move($files[0],$backup)
                [IO.File]::Move($files[4],$files[0])
                [IO.File]::SetLastWriteTimeUtc($files[0],[IO.File]::GetLastWriteTimeUtc($backup))
                (Get-MotWFile $files[0]).ModifiedUtc | Should -Be $review[0].ModifiedUtc
                [IO.File]::Move($files[1],$moved)
                [IO.File]::Delete($files[2])
                $log = Join-Path $dir 'results.csv'
                $outcomes = @(Unblock-MotWFile -Path $selected -Reviewed $review -LogPath $log -Confirm:$false)
                $outcomes.Count | Should -Be 4
                $outcomes[0].Status | Should -Be 'Changed - rescan'
                $outcomes[1].Status | Should -Be 'Failed - missing file'
                $outcomes[2].Status | Should -Be 'Failed - missing file'
                $outcomes[3].Status | Should -Be 'Unblocked'
                (Get-FileHash -LiteralPath $files[3]).Hash | Should -Be $hash
                @(Get-MotWFile -Path @($files[0],$moved,$backup,$files[3])).Count | Should -Be 3
                $ui = @{Review=$view.FindName('Review'); Status=$view.FindName('Status')}
                $ui.Review.ItemsSource = $review
                Show-MotWResult $ui $outcomes
                $ui.Status.Text | Should -Match 'Unblocked 1 of 4'
                $written = @(Import-Csv -LiteralPath $log)
                ($written.Status -join '|') | Should -Be ($outcomes.Status -join '|')
                ($ui.Review.ItemsSource.Status -join '|') | Should -Be ($outcomes.Status -join '|')
                @($written | Where-Object ReportType -eq 'Action').Count | Should -Be 4
                @($review | Where-Object HasError).Count | Should -Be 3
            } finally { $view.Close() }
        }
        It 'classifies access errors without copying raw exceptions to results' {
            try { throw [UnauthorizedAccessException]::new('private detail') }
            catch { Get-MotWFailure $_ | Should -Be 'Failed - access denied' }
            try { throw [IO.IOException]::new('private detail') }
            catch { Get-MotWFailure $_ | Should -Be 'Failed - file in use or unreadable' }
        }
        It 'refuses invalid audit destinations before making changes and keeps previews write-free' {
            $sample = Join-Path $TestDrive 'audit.txt'
            [IO.File]::WriteAllText($sample,'audit')
            Set-Content -LiteralPath $sample -Stream Zone.Identifier -Value 'ZoneId=3'
            $existing = Join-Path $TestDrive 'existing.csv'
            [IO.File]::WriteAllText($existing,'original')
            foreach ($name in 'existing.csv','missing/report.csv','wrong.txt') {
                $dest = Join-Path $TestDrive $name
                { Unblock-MotWFile $sample -LogPath $dest -Confirm:$false } | Should -Throw
                (Get-MotWFile $sample).ZoneId | Should -Be 3
            }
            $dry = Join-Path $TestDrive 'dry.csv'
            (Unblock-MotWFile $sample -LogPath $dry -WhatIf).ReportType | Should -Be 'Preview'
            Test-Path -LiteralPath $dry | Should -BeFalse
            [IO.File]::ReadAllText($existing) | Should -Be 'original'
            (Get-MotWFile $sample).ZoneId | Should -Be 3
        }
        It 'stops on a failed entry, retains results and allows a private UTF-8 recovery export' {
            $dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'recovery')).FullName
            $files = foreach ($n in 1..3) {
                $file = Join-Path $dir ("report,$n-" + [char]0x00E9 + '.txt')
                [IO.File]::WriteAllText($file,'sample')
                Set-Content -LiteralPath $file -Stream Zone.Identifier -Value "ZoneId=3`nHostUrl=https://user:secret@example.org/path?token=private#fragment"
                $file
            }
            $log = Join-Path $dir 'partial.csv'
            $retry = Join-Path $dir 'recovered.csv'
            $scan = Join-Path $dir 'scan.csv'
            $null = Get-MotWFile $files -LogPath $scan
            (Import-Csv -LiteralPath $scan)[0].ReportType | Should -Be 'Scan'
            Mock Write-MotWLogEntry { throw [IO.IOException]::new('private') } -ParameterFilter {
                $Row.ReportType -eq 'Action' -and $Row.Path -like '*report,2-*' -and $Writer.BaseStream.Name -like '*partial.csv'
            }
            $outcomes = @(Unblock-MotWFile $files -LogPath $log -Confirm:$false -WarningAction SilentlyContinue -WarningVariable notice)
            "$notice" | Should -Match 'Audit log incomplete'
            "$notice" | Should -Not -Match 'private'
            $outcomes.Count | Should -Be 3
            $outcomes[0].Status | Should -Be 'Unblocked'
            $outcomes[1].Status | Should -Be 'Unblocked'
            $outcomes[2].Status | Should -Be 'Skipped - log failed'
            $saved = @(Import-Csv -LiteralPath $log)
            $saved.Count | Should -Be 1
            $saved[0].Status | Should -Be 'Unblocked'
            @($outcomes | Where-Object LogIncomplete).Count | Should -Be 3
            (Get-MotWFile $files).Path | Should -BeExactly $files[2]
            Write-MotWLog $outcomes $retry
            $rows = @(Import-Csv -LiteralPath $retry)
            ($rows.Status -join '|') | Should -Be ($outcomes.Status -join '|')
            $rows[0].Path | Should -BeExactly $files[0]
            $rows[0].SourceDomain | Should -Be 'example.org'
            [IO.File]::ReadAllText($retry) | Should -Not -Match 'private|token=|fragment|secret|user:|https://|ReviewId'
            ([IO.File]::ReadAllBytes($retry)[0..2] -join ',') | Should -Be '239,187,191'
        }
        It 'keeps the shield when branding is missing, corrupt or locked and releases loaded images' {
            $homeBefore = $script:MotWHome
            $script:MotWHome = (New-Item -Path (Join-Path $TestDrive 'art') -ItemType Directory).FullName
            try {
                foreach ($name in 'banner.jpg','logo.jpg') {
                    $path = Join-Path $script:MotWHome $name
                    foreach ($scenario in 'missing','corrupt','locked','valid') {
                        $lock = $window = $null
                        try {
                            if ($scenario -eq 'corrupt') { [IO.File]::WriteAllText($path,'invalid image') }
                            if ($scenario -in 'locked','valid') {
                                $source = Join-Path (Split-Path $homeBefore -Parent) 'Images/v2-scan-results.png'
                                [IO.File]::Copy($source,$path,$true)
                            }
                            if ($scenario -eq 'locked') { $lock = [IO.File]::Open($path,'Open','ReadWrite','None') }
                            $window = Get-MotWWindow
                            if ($scenario -eq 'valid') {
                                $window.FindName('Brand').Visibility | Should -Be 'Visible'
                                [IO.File]::Move($path,($path + '.loaded'))
                                $window.FindName('Brand').Source.PixelWidth | Should -BeGreaterThan 0
                            } else {
                                $window.FindName('Shield').Visibility | Should -Be 'Visible'
                                $window.FindName('Brand').Visibility | Should -Be 'Collapsed'
                            }
                        } finally {
                            if ($lock) { $lock.Dispose() }
                            if ($window) { $window.Close() }
                        }
                    }
                }
            } finally { $script:MotWHome = $homeBefore }
        }
        It 'resolves only the expected Windows tools from a valid system directory' {
            Get-MotWBinary Explorer | Should -Be (Join-Path ([Environment]::GetFolderPath('Windows')) 'explorer.exe')
            Get-MotWBinary PowerShell | Should -Be (Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe')
        }
        It 'requires protected selection and final confirmation and clears stale choices' {
            $files = foreach ($name in 'report.pdf','archive.zip','program.exe') {
                $file = Join-Path $TestDrive $name
                [IO.File]::WriteAllText($file,'inert')
                Set-Content -LiteralPath $file -Stream Zone.Identifier -Value 'ZoneId=3'
                $file
            }
            $script:answers = [Collections.Generic.Queue[bool]]::new()
            foreach ($answer in $false,$true,$false) { $script:answers.Enqueue($answer) }
            Mock Request-MotWConfirmation { $script:answers.Dequeue() }
            $checks = @{Rows=@(Get-MotWFile $files)}
            Show-MotWWindow -Path $files -MaxFiles 2000 -Ready {
                param($view)
                $view.Window.ShowActivated = $false
                $view.Window.ShowInTaskbar = $false
                $view.Window.WindowStartupLocation = 'Manual'
                $view.Window.Left = -12000
                $view.Window.Add_Loaded({
                    try {
                        $ui.Rows = $checks.Rows
                        foreach ($row in $ui.Rows) { Initialize-MotWRow $row }
                        $ui.Review.ItemsSource = $ui.Rows
                        Show-MotWReview $ui
                        $checks.Default = @($ui.Rows | Where-Object Selected).Count
                        $checks.Badge = $ui.Rows[0].Badge
                        $box = [Windows.Controls.CheckBox]::new()
                        $box.DataContext = $ui.Rows[1]
                        $click = [Windows.Controls.Primitives.ButtonBase]::ClickEvent
                        $box.IsChecked = $true
                        $ui.Review.RaiseEvent([Windows.RoutedEventArgs]::new($click,$box))
                        $checks.Declined = !$ui.Rows[1].Selected -and !$box.IsChecked
                        $ui.Protect.IsChecked = $false
                        $ui.Protect.RaiseEvent([Windows.RoutedEventArgs]::new($click))
                        $box.IsChecked = $true
                        $ui.Review.RaiseEvent([Windows.RoutedEventArgs]::new($click,$box))
                        $checks.Accepted = $ui.Rows[1].Selected
                        $ui.Apply.RaiseEvent([Windows.RoutedEventArgs]::new($click))
                        $checks.Cancelled = !$ui.Job -and $ui.Status.Text -like 'Cancelled*'
                        $ui.Protect.IsChecked = $true
                        $ui.Protect.RaiseEvent([Windows.RoutedEventArgs]::new($click))
                        $checks.Protected = !$ui.Rows[1].Selected -and $ui.Rows[1].Status -eq 'Protected'
                        $ui.Target.Text = 'C:\Example\Another folder'
                        $checks.Cleared = !$ui.Rows.Count -and !$ui.Apply.IsEnabled -and !$ui.Export.IsEnabled
                    } catch { $checks.Error = $_.Exception.Message }
                    finally { $ui.Window.Close() }
                })
            }
            $checks.Error | Should -BeNullOrEmpty
            $checks.Default | Should -Be 1
            $checks.Badge | Should -Be 'Standard document / media'
            foreach ($case in 'Declined','Accepted','Cancelled','Protected','Cleared') {
                $checks[$case] | Should -BeTrue -Because $case
            }
            Should -Invoke Request-MotWConfirmation -Times 2 -Exactly -ParameterFilter { $Title -eq 'Select protected file?' }
            Should -Invoke Request-MotWConfirmation -Times 1 -Exactly -ParameterFilter { $Title -eq 'Confirm unblock' }
            @(Get-MotWFile $files).Count | Should -Be 3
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
                { Get-MotWBinary Explorer } | Should -Throw
            } finally { $env:SystemRoot = $original }
        }
        It 'shows a red validation error and resets to normal when a target is chosen' {
            $view = Get-MotWWindow
            try {
                $ui = @{Window=$view; Limit=2000; Paths=@(); Rows=@()}
                foreach ($name in 'Review','Target','Warning','Notice','Status','Protect','Explore','Count','Empty','Apply','Export') {
                    $ui[$name] = $view.FindName($name)
                }
                Invoke-MotWTask $ui
                $ui.Status.Text | Should -Be 'Choose a file or folder first.'
                $ui.Status.Foreground | Should -Be $view.Resources['ErrorInk']
                $ui.Status.FontWeight.ToString() | Should -Be 'SemiBold'
                $ui.Blocked = 'Scan limit exceeded.'
                Show-MotWReview $ui
                $ui.Notice.Foreground | Should -Be $view.Resources['ErrorInk']
                $ui.Warning.Background | Should -Be $view.Resources['ErrorSurface']
                $ui.Protect.IsChecked = $false
                Show-MotWTarget $ui @('C:\Example')
                $ui.Status.Foreground | Should -Be $view.Resources['Muted']
                $ui.Notice.Foreground | Should -Be $view.Resources['AlertInk']
                $ui.Warning.Background | Should -Be $view.Resources['Alert']
            } finally { $view.Close() }
        }
        It 'highlights failures and changed files without colouring successful rows' {
            $view = Get-MotWWindow
            try {
                $ui = @{Review=$view.FindName('Review'); Status=$view.FindName('Status')}
                $rows = foreach ($status in 'Unblocked','Changed - rescan','Failed - IOException') {
                    $row = [pscustomobject]@{Risk='Standard'; Status=$status; Bytes=1024}
                    Initialize-MotWRow $row
                    $row
                }
                Show-MotWResult $ui $rows
                $ui.Status.Foreground | Should -Be $view.Resources['ErrorInk']
                $rows[0].HasError | Should -BeFalse
                $rows[1].HasError | Should -BeTrue
                $rows[2].HasError | Should -BeTrue
                Show-MotWResult $ui @($rows[0])
                $ui.Status.Foreground | Should -Be $view.Resources['Muted']
            } finally { $view.Close() }
        }
        It 'creates a multi-size shield and refreshes only a matching shortcut' {
            $link = Join-Path $TestDrive 'MotW test.lnk'
            $target = Get-MotWBinary PowerShell
            $icons = Join-Path $TestDrive 'icons'
            Set-MotWShortcut $link $target $icons -WhatIf
            Test-Path -LiteralPath $link | Should -BeFalse
            Test-Path -LiteralPath $icons | Should -BeFalse
            $shell = New-Object -ComObject WScript.Shell
            $original = $script:MotWEntry
            try {
                $null = Set-MotWShortcut $link $target $icons
                $saved = $shell.CreateShortcut($link)
                $saved.TargetPath | Should -Be $target
                $saved.Arguments | Should -Match 'Import-Module'
                $saved.IconLocation | Should -Match '\.ico,\s*0$'
                $icon = $saved.IconLocation -replace ',\s*0$',''
                $stream = [IO.File]::OpenRead($icon)
                try {
                    $frames = [Windows.Media.Imaging.IconBitmapDecoder]::new($stream,0,[Windows.Media.Imaging.BitmapCacheOption]::OnLoad).Frames
                    ($frames.PixelWidth -join ',') | Should -Be '16,20,24,32,40,48,64,96,128,256'
                } finally { $stream.Dispose() }
                $saved.IconLocation = $target + ',0'
                $saved.Save()
                $null = Set-MotWShortcut $link $target $icons
                $after = $shell.CreateShortcut($link)
                $after.IconLocation | Should -BeLike '*.ico,*'
                $after.Arguments | Should -BeExactly $saved.Arguments
                $script:MotWEntry = Join-Path $TestDrive 'Standalone.ps1'
                { Set-MotWShortcut $link $target $icons } | Should -Throw '*different installation*'
                $shell.CreateShortcut($link).Arguments | Should -BeExactly $saved.Arguments
                $second = Join-Path $TestDrive 'Standalone.lnk'
                $null = Set-MotWShortcut $second $target $icons
                $standalone = $shell.CreateShortcut($second)
                $standalone.Arguments | Should -Match '-File ".*Standalone.ps1"'
                $standalone.IconLocation | Should -BeExactly $after.IconLocation
            } finally {
                $script:MotWEntry = $original
                foreach ($com in $standalone,$after,$saved,$shell) {
                    if ($com) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($com) }
                }
            }
        }
        It 'loads the review surface with protection enabled' {
            $view = Get-MotWWindow
            try {
                $view.Icon | Should -Not -BeNullOrEmpty
                $view.FindName('Protect').IsChecked | Should -BeTrue
                $view.FindName('Review').Columns.Count | Should -Be 7
            } finally { $view.Close() }
        }
    }
}
