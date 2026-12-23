# Fixed combinations make failures reproducible on both .NET Framework and modern .NET.
# Use code points so Windows PowerShell can read this file without a UTF-8 BOM.
BeforeDiscovery {
    $root = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $root 'MotWRemover/MotWRemover.psd1') -Force -Global
}

Describe 'Generated review inputs' {
    InModuleScope MotWRemover {
        BeforeAll {
            $suite = @{
                BudgetSeconds = 30
                Clock = [Diagnostics.Stopwatch]::new()
                Names = @(
                    'review[1]'
                    'review1'
                    ('caf' + [char]0x00E9)
                    ('cafe' + [char]0x0301)
                    ([string][char]0x5831 + [char]0x544A)
                    ('notes-' + [char]::ConvertFromUtf32(0x1F4C4))
                    'review, [Q4]'
                    ('draft-' + [char]0x200B + 'copy')
                )
                Types = [ordered]@{
                    '.pdf' = 'Standard'
                    '.TxT' = 'Standard'
                    '.zIp' = 'Archive'
                    '.exe' = 'HighRisk'
                    '.ps1' = 'HighRisk'
                    '.unknown' = 'HighRisk'
                    '.exe.pdf' = 'HighRisk'
                    '.pdf.exe' = 'HighRisk'
                }
            }
            $suite.Clock.Start()
            Add-Type -AssemblyName PresentationFramework
        }

        It 'parses missing, invalid and private URL fields independently with LF and CRLF' {
            # Each input has an independent expected result, including the fallback domain.
            $urls = @(
                @{ Id='absent'; Expected=''; Domain='' }
                @{ Id='empty'; Value=''; Expected=''; Domain='' }
                @{ Id='relative'; Value='reports/file?privateQuery'; Expected=''; Domain='' }
                @{ Id='bad-host'; Value='https://[invalid/path'; Expected=''; Domain='' }
                @{ Id='bad-port'; Value='http://example.org:invalid/a'; Expected=''; Domain='' }
                @{ Id='non-web'; Value='ftp://example.org/a'; Expected=''; Domain='' }
                @{ Id='https'; Value='https://privateUser:privatePass@EXAMPLE.ORG/a?privateQuery#privatePart'; Expected='https://example.org/a'; Domain='example.org' }
                @{ Id='http'; Value='http://files.example.net:8080/b#privatePart'; Expected='http://files.example.net:8080/b'; Domain='files.example.net' }
            )
            $zones = [ordered]@{ absent=$null; empty=$null; invalid=$null; '0'=0; '3'=3; '4'=4 }
            $count = 0
            foreach ($nl in "`n","`r`n") {
                foreach ($z in $zones.Keys) {
                    foreach ($source in $urls) {
                        foreach ($ref in $urls) {
                            $case = "newline=$($nl.Length) zone=$z host=$($source.Id) referrer=$($ref.Id)"
                            $lines = @('[ZoneTransfer]')
                            if ($z -eq 'empty') { $lines += 'ZoneId=' }
                            elseif ($z -ne 'absent') { $lines += "ZoneId=$z" }
                            if ($source.ContainsKey('Value')) { $lines += 'HostUrl=' + $source.Value }
                            if ($ref.ContainsKey('Value')) { $lines += 'ReferrerUrl=' + $ref.Value }
                            $domain = if ($source.Domain) { $source.Domain } else { $ref.Domain }
                            try { $result = ConvertFrom-ZoneIdentifier ($lines -join $nl) }
                            catch { throw "Unexpected parser error for $case. $($_.Exception.Message)" }
                            if ($zones[$z] -ne $result.ZoneId -or $source.Expected -cne $result.HostUrl -or
                                $ref.Expected -cne $result.ReferrerUrl -or $domain -cne $result.SourceDomain) {
                                throw "Incorrect zone, sanitised URL or domain for $case."
                            }
                            $count++
                        }
                    }
                }
            }
            $count | Should -Be 768
        }

        It 'keeps protected names unchecked and rejects alternate streams on generated paths' {
            # Directional formatting stays in memory. Never create disguised files for these cases.
            $count = 0
            foreach ($stem in $suite.Names) {
                foreach ($suffix in $suite.Types.Keys) {
                    foreach ($cp in 0,0x202A,0x202B,0x202C,0x202D,0x202E,0x2066,0x2067,0x2068,0x2069) {
                        $prefix = if ($cp) { [string][char]$cp } else { '' }
                        $name = $prefix + $stem + $suffix
                        $path = 'C:\ReviewFixtures\[batch]\' + $name
                        $expected = if ($cp) { 'HighRisk' } else { $suite.Types[$suffix] }
                        $row = [pscustomobject]@{ Risk=Get-MotWRiskClassification $name; Bytes=10; Status='Marked' }
                        Initialize-MotWRow $row
                        $case = "stem=$stem suffix=$suffix codepoint=$cp"
                        if ($row.Risk -cne $expected -or $row.Selected -isnot [bool] -or
                            $row.Selected -ne ($expected -eq 'Standard') -or
                            ($expected -ne 'Standard' -and $row.Status -ne 'Protected')) {
                            throw "Unexpected risk or default selection for $case."
                        }
                        if ((Test-MotWProtectedPath $path) -or !(Test-MotWProtectedPath ($path + ':Zone.Identifier'))) {
                            throw "Incorrect path protection for $case."
                        }
                        $count++
                    }
                }
            }
            $count | Should -Be 640
        }

        It 'round-trips literal Unicode and bracketed filenames through NTFS scans and the CSV without URL secrets' {
            $dir = [IO.Directory]::CreateDirectory((Join-Path $TestDrive 'records[1]')).FullName
            $log = Join-Path $TestDrive 'generated[1].csv'
            $zone = "ZoneId=3`nHostUrl=https://privateUser:privatePass@example.org/privatePath?privateQuery#privatePart`nReferrerUrl=https://ref.example.org/privateRef"
            $files = foreach ($stem in $suite.Names) {
                $file = Join-Path $dir ($stem + '.txt')
                [IO.File]::WriteAllText($file,'inert fixture')
                Set-Content -LiteralPath $file -Stream Zone.Identifier -Encoding Ascii -NoNewline -Value $zone
                $file
            }
            $rows = @(Get-MotWFile -Path $files -LogPath $log)
            $csv = @(Import-Csv -LiteralPath $log)
            $rows.Count | Should -Be 8
            $csv.Count | Should -Be 8
            foreach ($file in $files) {
                foreach ($set in $rows,$csv) {
                    $found = @($set | Where-Object { [string]::Equals($_.Path,$file,[StringComparison]::Ordinal) })
                    $found.Count | Should -Be 1 -Because $file
                    $found[0].SourceDomain | Should -BeExactly 'example.org'
                    $found[0].Risk | Should -BeExactly 'Standard'
                }
                [IO.File]::ReadAllText($file) | Should -BeExactly 'inert fixture'
                (Get-Content -LiteralPath $file -Stream Zone.Identifier -Raw) | Should -BeExactly $zone
            }
            $private = 'private(User|Pass|Path|Query|Part|Ref)|https?://'
            ($rows | ConvertTo-Json -Compress) | Should -Not -Match $private
            (Get-Content -LiteralPath $log -Raw) | Should -Not -Match $private
        }

        It 'accepts zone streams through 64 KiB and rejects larger streams before emitting any rows' {
            $prefix = "ZoneId=3`nHostUrl=https://example.org/data?privateQuery="
            foreach ($size in 65535,65536,65537) {
                $file = Join-Path $TestDrive "boundary[$size].txt"
                $text = $prefix + ('x' * ($size - $prefix.Length))
                [IO.File]::WriteAllText($file,'inert fixture')
                Set-Content -LiteralPath $file -Stream Zone.Identifier -Encoding Ascii -NoNewline -Value $text
                (Get-Item -LiteralPath $file -Stream Zone.Identifier).Length | Should -Be $size
                if ($size -le 65536) {
                    $result = @(Get-MotWFile -Path $file)
                    $result.Count | Should -Be 1
                    $result[0].SourceDomain | Should -BeExactly 'example.org'
                    $result[0].ZoneId | Should -Be 3
                    ($result | ConvertTo-Json -Compress) | Should -Not -Match 'privateQuery'
                } else {
                    $seen = [Collections.Generic.List[object]]::new()
                    $good = Join-Path $TestDrive 'boundary[65536].txt'
                    { Get-MotWFile -Path @($good,$file) | ForEach-Object { $seen.Add($_) } } |
                        Should -Throw '*Oversized zone metadata*'
                    $seen.Count | Should -Be 0
                }
                (Get-Content -LiteralPath $file -Stream Zone.Identifier -Raw) | Should -BeExactly $text
                [IO.File]::ReadAllText($file) | Should -BeExactly 'inert fixture'
            }
        }

        AfterAll {
            $suite.Clock.Stop()
            Write-Information ("Generated inputs on PowerShell {0} took {1} ms (budget {2} s)." -f $PSVersionTable.PSVersion,$suite.Clock.ElapsedMilliseconds,$suite.BudgetSeconds) -InformationAction Continue
            $suite.Clock.Elapsed.TotalSeconds | Should -BeLessThan $suite.BudgetSeconds
        }
    }
}
