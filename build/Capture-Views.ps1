$ErrorActionPreference='Stop'
$root = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'MotWRemover/MotWRemover.psd1') -Force
$dir = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString()))).FullName
try {
    $names = 'Annual report.pdf','Budget [Q4].xlsx','Field notes.docx','Site photos.zip','Tools installer.exe'
    $domains = 'reports.example.org','finance.example.org','team.example.org','media.example.org','tools.example.org'
    for ($i=0;$i -lt $names.Count;$i++) {
        $file = Join-Path $dir $names[$i]
        [IO.File]::WriteAllBytes($file,[byte[]]::new(213104 + $i*92317))
        Set-Content -LiteralPath $file -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://$($domains[$i])/file?sig=private"
    }
    & (Get-Module MotWRemover) {
        param($Sample,$Output)
        if (!(Test-Path -LiteralPath $Output -PathType Container)) { throw 'Missing Images folder' }
        function Save-View($Controls,$Name) {
            $visual = $Controls.Window.Content
            $visual.UpdateLayout()
            $scale = 2
            $image = [Windows.Media.Imaging.RenderTargetBitmap]::new(1120*$scale,738*$scale,96*$scale,96*$scale,[Windows.Media.PixelFormats]::Pbgra32)
            $drawing = [Windows.Media.DrawingVisual]::new()
            $dc = $drawing.RenderOpen()
            $dc.DrawRectangle($Controls.Window.Background,$null,[Windows.Rect]::new(0,0,1120,738))
            $dc.DrawRectangle([Windows.Media.VisualBrush]::new($visual),$null,[Windows.Rect]::new(24,16,$visual.ActualWidth,$visual.ActualHeight))
            $dc.Close()
            $image.Render($drawing)
            $encoder = [Windows.Media.Imaging.PngBitmapEncoder]::new()
            $encoder.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($image))
            $outFile = [IO.File]::Create((Join-Path $Output "v2-$Name.png"))
            try { $encoder.Save($outFile) } finally { $outFile.Dispose() }
        }
        $state = @{Step=0; Deadline=[datetime]::Now.AddSeconds(35)}
        Show-MotWWindow -Path $Sample -MaxFiles 2000 -Ready {
            param($controls)
            $controls.Window.WindowStartupLocation = 'Manual'
            $controls.Window.Left = -12000
            $controls.Window.Top = 0
            $controls.Window.WindowStyle='None'
            $controls.Window.ShowInTaskbar=$false
            $controls.Window.Width=1120
            $controls.Window.Height=738
            $state.Tick = [Windows.Threading.DispatcherTimer]::new()
            $state.Tick.Interval = [timespan]::FromMilliseconds(500)
            $state.Tick.Add_Tick({
                try {
                    if ([datetime]::Now -gt $state.Deadline) { throw 'Window test timed out' }
                    if ($ui.Job) { return }
                    switch ($state.Step) {
                        0 { Invoke-MotWTask $ui }
                        1 {
                            if ($ui.Rows.Count -ne 5 -or @($ui.Rows | Where-Object Selected).Count -ne 3) { throw "Bad scan $($ui.Status.Text)" }
                            $ui.Updating = $true
                            $ui.Target.Text = 'C:\Users\Alex\Downloads\Quarterly review'
                            $ui.Updating = $false
                        }
                        2 {
                            Save-View $ui 'scan-results'
                            $zip = $ui.Rows | Where-Object Risk -eq Archive
                            $zip.Selected = $true
                            $zip.Status = 'Review'
                            $ui.Review.Items.Refresh()
                            Show-MotWReview $ui
                        }
                        3 {
                            if (!$ui.Warning.IsVisible) { throw 'Missing warning' }
                            Save-View $ui 'high-risk-warning'
                            $zip = $ui.Rows | Where-Object Risk -eq Archive
                            $zip.Selected = $false
                            $zip.Status = 'Protected'
                            Invoke-MotWTask $ui @($ui.Rows | Where-Object Selected)
                        }
                        4 {
                            if (@($ui.Rows | Where-Object Status -eq 'Unblocked').Count -ne 3) { throw "Wrong completion $($ui.Status.Text)" }
                            Save-View $ui 'unblocked-complete'
                            Show-MotWTarget $ui @('C:\')
                            Invoke-MotWTask $ui
                        }
                        5 {
                            if (!$ui.Warning.IsVisible -or $ui.Rows.Count) { throw "Root check failed $($ui.Status.Text)" }
                            Save-View $ui 'protected-location'
                            $state.Tick.Stop()
                            $ui.Window.Close()
                        }
                    }
                    $state.Step++
                } catch {
                    $state.Error = "$($_.Exception.Message) $($_.ScriptStackTrace)"
                    $state.Tick.Stop()
                    $ui.Window.Close()
                }
            })
            $state.Tick.Start()
        }
        if ($state.Error) { throw $state.Error }
        if ($state.Step -ne 6) { throw 'Incomplete UI test' }
    } $dir (Join-Path $root 'Images')
    Write-Output 'WPF states captured at 192 DPI'
} finally {
    if ($dir -and [IO.Path]::GetDirectoryName($dir) -eq [IO.Path]::GetTempPath().TrimEnd('\')) {
        Remove-Item -LiteralPath $dir -Recurse -Force
    }
}
