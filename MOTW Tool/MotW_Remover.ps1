Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# Enable modern Windows OS visual styles
[System.Windows.Forms.Application]::EnableVisualStyles()

# =========================
# BRANDING, COLORS & FONTS
# =========================
$ColorBrand = [System.Drawing.Color]::FromArgb(0, 120, 212)    # Fluent Blue
$ColorDisab = [System.Drawing.Color]::FromArgb(204, 204, 204)  # Disabled Grey
$ColorTerm  = [System.Drawing.Color]::FromArgb(30, 30, 30)     # Dark Console
$ColorText  = [System.Drawing.Color]::FromArgb(240, 240, 240)  # Light Text

# =========================
# FORM SETUP
# =========================
$form = New-Object System.Windows.Forms.Form
$form.Text = "Mark of the Web (Zone.Identifier) Remover"
$form.Size = New-Object System.Drawing.Size(720, 620)
$form.StartPosition = "CenterScreen"
$form.FormBorderStyle = "FixedDialog"
$form.MaximizeBox = $false
$form.BackColor = [System.Drawing.Color]::White
$form.AllowDrop = $true # Enables Drag & Drop

# =========================
# HEADER & BRANDING
# =========================
$header = New-Object System.Windows.Forms.Panel
$header.Dock = "Top"
$header.Height = 85
$header.BackColor = [System.Drawing.Color]::FromArgb(245, 245, 245)
$form.Controls.Add($header)

$sysIcon = [System.Drawing.SystemIcons]::Shield
$form.Icon = $sysIcon

# Custom Branding Logic
$bannerPath = Join-Path $PSScriptRoot "banner.jpg"
$logoPath = Join-Path $PSScriptRoot "logo.jpg"

if (Test-Path $bannerPath) {
    # If a banner exists, stretch it across the top
    $header.BackgroundImage = [System.Drawing.Image]::FromFile($bannerPath)
    $header.BackgroundImageLayout = "Zoom"
} else {
    # Fallback to Logo or Shield
    $logo = New-Object System.Windows.Forms.PictureBox
    $logo.Size = New-Object System.Drawing.Size(60,60)
    $logo.Location = New-Object System.Drawing.Point(20,12)
    
    if (Test-Path $logoPath) {
        $logo.Image = [System.Drawing.Image]::FromFile($logoPath)
    } else {
        $logo.Image = $sysIcon.ToBitmap()
    }
    $logo.SizeMode = "Zoom"
    $header.Controls.Add($logo)

    $title = New-Object System.Windows.Forms.Label
    $title.Text = "MotW Security Remover"
    $title.Font = New-Object System.Drawing.Font("Segoe UI", 15, [System.Drawing.FontStyle]::Bold)
    $title.ForeColor = [System.Drawing.Color]::FromArgb(30, 30, 30)
    $title.Location = New-Object System.Drawing.Point(90, 18)
    $title.AutoSize = $true
    $header.Controls.Add($title)

    $subtitle = New-Object System.Windows.Forms.Label
    $subtitle.Text = "Safely scan and remove Zone.Identifier blocks from downloaded files."
    $subtitle.Font = New-Object System.Drawing.Font("Segoe UI", 9)
    $subtitle.ForeColor = [System.Drawing.Color]::FromArgb(80, 80, 80)
    $subtitle.Location = New-Object System.Drawing.Point(94, 48)
    $subtitle.AutoSize = $true
    $header.Controls.Add($subtitle)
}

# =========================
# CONTROLS
# =========================
$pathLabel = New-Object System.Windows.Forms.Label
$pathLabel.Text = "Target Directory (Browse or Drag && Drop):"
$pathLabel.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
$pathLabel.Location = New-Object System.Drawing.Point(17, 105)
$pathLabel.AutoSize = $true
$form.Controls.Add($pathLabel)

$pathBox = New-Object System.Windows.Forms.TextBox
$pathBox.Location = New-Object System.Drawing.Point(20, 128)
$pathBox.Size = New-Object System.Drawing.Size(550, 25)
$pathBox.Font = New-Object System.Drawing.Font("Segoe UI", 9)
$form.Controls.Add($pathBox)

$browseButton = New-Object System.Windows.Forms.Button
$browseButton.Text = "Browse..."
$browseButton.Location = New-Object System.Drawing.Point(580, 127)
$browseButton.Size = New-Object System.Drawing.Size(100, 27)
$browseButton.Font = New-Object System.Drawing.Font("Segoe UI", 9)
$browseButton.FlatStyle = "Flat"
$browseButton.BackColor = [System.Drawing.Color]::FromArgb(240, 240, 240)
$browseButton.FlatAppearance.BorderColor = [System.Drawing.Color]::Gray
$form.Controls.Add($browseButton)

# HELPER: MODERN FLAT BUTTONS
function Set-ButtonStyle($btn, $text, $x) {
    $btn.Text = $text
    $btn.Location = New-Object System.Drawing.Point($x, 175)
    $btn.Size = New-Object System.Drawing.Size(210, 36)
    $btn.FlatStyle = "Flat"
    $btn.FlatAppearance.BorderSize = 0
    $btn.BackColor = $ColorDisab
    $btn.ForeColor = [System.Drawing.Color]::White
    $btn.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
    $btn.Cursor = [System.Windows.Forms.Cursors]::Hand
    $btn.Enabled = $false
}

[int]$btnWidth = 210
[int]$gap = 15
[int]$startX = 20

$analyseButton = New-Object System.Windows.Forms.Button
Set-ButtonStyle $analyseButton "1. Analyse Folder" $startX
$form.Controls.Add($analyseButton)

$scanButton = New-Object System.Windows.Forms.Button
Set-ButtonStyle $scanButton "2. Check Files" ($startX + $btnWidth + $gap)
$form.Controls.Add($scanButton)

$fixButton = New-Object System.Windows.Forms.Button
Set-ButtonStyle $fixButton "3. Fix Files" ($startX + ($btnWidth + $gap)*2)
$form.Controls.Add($fixButton)

# RESULT BOX (Dark Mode Terminal)
$resultBox = New-Object System.Windows.Forms.TextBox
$resultBox.Multiline = $true
$resultBox.ReadOnly = $true
$resultBox.ScrollBars = "Vertical"
$resultBox.Font = New-Object System.Drawing.Font("Consolas", 10)
$resultBox.BackColor = $ColorTerm
$resultBox.ForeColor = $ColorText
$resultBox.Location = New-Object System.Drawing.Point(20, 230)
$resultBox.Size = New-Object System.Drawing.Size(660, 290)
$form.Controls.Add($resultBox)

# PROGRESS BAR
$progressBar = New-Object System.Windows.Forms.ProgressBar
$progressBar.Location = New-Object System.Drawing.Point(20, 535)
$progressBar.Size = New-Object System.Drawing.Size(660, 15)
$progressBar.Visible = $false
$form.Controls.Add($progressBar)

# =========================
# LOGIC & STATE
# =========================
$script:maxFiles = 2000
$script:totalFolders = 0
$script:totalFiles = 0
$script:scanned = 0
$script:issues = 0
$script:fixed = 0
$script:accessIssues = 0
$script:files = @()
$script:affectedFiles = @()
$script:analysisPowerShell = $null
$script:analysisAsyncResult = $null

$analysisTimer = New-Object System.Windows.Forms.Timer
$analysisTimer.Interval = 100

# BULLETPROOF OUTPUT FORMATTING
function Update-Output($a,$s,$f,$msg){
    $lines = @(
        "",
        " > TARGET DIRECTORY:",
        "   $($pathBox.Text)",
        "",
        " > SUMMARY:",
        "   Total Folders        : $script:totalFolders",
        "   Total Files          : $script:totalFiles",
        "",
        " > STAGE STATUS:",
        "   [1] Analysis         : $a",
        "   [2] Scan             : $s",
        "   [3] Fix              : $f",
        "",
        " > SYSTEM MESSAGE:",
        "   $msg"
    )
    
    # Joins the array using the native OS carriage return + line feed
    $resultBox.Text = $lines -join [Environment]::NewLine
}

function Set-ButtonState($btn, $enabled, $highlight = $false) {
    $btn.Enabled = $enabled
    if ($enabled) { 
        $btn.BackColor = if ($highlight) { [System.Drawing.Color]::FromArgb(40, 167, 69) } else { $ColorBrand }
    } else { 
        $btn.BackColor = $ColorDisab 
    }
}

function Test-IsFileSystemRoot($path) {
    try {
        $resolvedPath = (Resolve-Path -LiteralPath $path -ErrorAction Stop).ProviderPath
        $rootPath = [System.IO.Path]::GetPathRoot($resolvedPath)
        $separators = [char[]]@(
            [System.IO.Path]::DirectorySeparatorChar,
            [System.IO.Path]::AltDirectorySeparatorChar
        )

        return $resolvedPath.TrimEnd($separators) -eq $rootPath.TrimEnd($separators)
    } catch {
        return $false
    }
}

Update-Output "Waiting" "Waiting" "Waiting" "Select or drag & drop a folder to begin."

$pathBox.Add_TextChanged({
    $script:files = @()
    $script:affectedFiles = @()
    $script:totalFolders = 0
    $script:totalFiles = 0
    $script:scanned = 0
    $script:issues = 0
    $script:fixed = 0
    $script:accessIssues = 0

    Set-ButtonState $scanButton $false
    Set-ButtonState $fixButton $false

    $path = $pathBox.Text.Trim()
    $isValidFolder = -not [string]::IsNullOrWhiteSpace($path) -and
        (Test-Path -LiteralPath $path -PathType Container) -and
        -not (Test-IsFileSystemRoot $path)

    Set-ButtonState $analyseButton $isValidFolder
})

# DRAG & DROP EVENTS
$form.Add_DragEnter({
    if ($_.Data.GetDataPresent([System.Windows.Forms.DataFormats]::FileDrop)) {
        $_.Effect = [System.Windows.Forms.DragDropEffects]::Copy
    }
})

$form.Add_DragDrop({
    $dropped = $_.Data.GetData([System.Windows.Forms.DataFormats]::FileDrop)
    if (Test-Path -LiteralPath $dropped[0] -PathType Container) {
        $pathBox.Text = $dropped[0]
        if (Test-IsFileSystemRoot $pathBox.Text) {
            Set-ButtonState $analyseButton $false
            Update-Output "Blocked" "Waiting" "Waiting" "Root drive scanning is disabled for safety."
        } else {
            Set-ButtonState $analyseButton $true
            Update-Output "Ready" "Waiting" "Waiting" "Ready to analyse dropped folder."
        }
        Set-ButtonState $scanButton $false
        Set-ButtonState $fixButton $false
    }
})

# BROWSE ACTION
$browseButton.Add_Click({
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
    $dlg.Description = "Select a folder to scan"
    if ($dlg.ShowDialog() -eq "OK") {
        $pathBox.Text = $dlg.SelectedPath

        if (Test-IsFileSystemRoot $pathBox.Text) {
            Set-ButtonState $analyseButton $false
            Update-Output "Blocked" "Waiting" "Waiting" "Root drive scanning is disabled for safety."
        } else {
            Set-ButtonState $analyseButton $true
            Update-Output "Ready" "Waiting" "Waiting" "Ready to analyse folder limits."
        }
        Set-ButtonState $scanButton $false
        Set-ButtonState $fixButton $false
    }
})

$analysisTimer.Add_Tick({
    if (-not $script:analysisAsyncResult -or -not $script:analysisAsyncResult.IsCompleted) {
        return
    }

    $analysisTimer.Stop()

    try {
        $results = $script:analysisPowerShell.EndInvoke($script:analysisAsyncResult)
        $analysisResult = $results | Select-Object -Last 1

        if (-not $analysisResult) {
            throw "Folder analysis did not return a result."
        }

        $script:totalFolders = $analysisResult.TotalFolders
        $script:totalFiles = $analysisResult.TotalFiles
        $script:accessIssues = $analysisResult.AccessIssues

        if ($analysisResult.TooLarge) {
            $script:files = @()
            $errorMsg = "Folder contains more than $script:maxFiles files." + [Environment]::NewLine + "   Please select a more specific sub-directory."
            Update-Output "Blocked" "Waiting" "Waiting" $errorMsg
            Set-ButtonState $scanButton $false
        } else {
            $script:files = @($analysisResult.Files)
            Update-Output "Completed" "Ready" "Waiting" "Ready to check files for Zone.Identifier blocks."
            Set-ButtonState $scanButton $true
        }
    } catch {
        $script:files = @()
        Update-Output "Failed" "Waiting" "Waiting" "The folder could not be analysed. Please choose another folder and try again."
        Set-ButtonState $analyseButton $true
    } finally {
        if ($script:analysisPowerShell) {
            $script:analysisPowerShell.Dispose()
        }

        $script:analysisPowerShell = $null
        $script:analysisAsyncResult = $null
        $pathBox.Enabled = $true
        $browseButton.Enabled = $true
        $form.AllowDrop = $true
    }
})

# ANALYSE ACTION
$analyseButton.Add_Click({
    Set-ButtonState $analyseButton $false
    $path = $pathBox.Text.Trim()

    if (Test-IsFileSystemRoot $path) {
        Update-Output "Blocked" "Waiting" "Waiting" "Please select a folder (not the root drive)"
        return
    }

    Update-Output "Processing..." "Waiting" "Waiting" "Counting files in directory tree..."
    $pathBox.Enabled = $false
    $browseButton.Enabled = $false
    $form.AllowDrop = $false

    $script:analysisPowerShell = [System.Management.Automation.PowerShell]::Create()
    [void]$script:analysisPowerShell.AddScript({
        param($targetPath, $maxFiles)

        $enumerationErrors = @()
        $files = @(
            Get-ChildItem -LiteralPath $targetPath -Recurse -File -ErrorAction SilentlyContinue -ErrorVariable enumerationErrors |
                Select-Object -First ($maxFiles + 1)
        )
        $tooLarge = $files.Count -gt $maxFiles
        $totalFolders = 0

        if (-not $tooLarge) {
            $totalFolders = (Get-ChildItem -LiteralPath $targetPath -Recurse -Directory -ErrorAction SilentlyContinue -ErrorVariable +enumerationErrors).Count
        }

        [PSCustomObject]@{
            Files = $files
            TotalFiles = $files.Count
            TotalFolders = $totalFolders
            AccessIssues = $enumerationErrors.Count
            TooLarge = $tooLarge
        }
    }).AddArgument($path).AddArgument($script:maxFiles)

    $script:analysisAsyncResult = $script:analysisPowerShell.BeginInvoke()
    $analysisTimer.Start()
})

# SCAN ACTION
$scanButton.Add_Click({
    Set-ButtonState $scanButton $false
    $pathBox.Enabled = $false
    $browseButton.Enabled = $false
    $form.AllowDrop = $false
    $script:scanned = $script:files.Count

    $progressBar.Visible = $true
    $progressBar.Maximum = [Math]::Max($script:scanned, 1)
    $progressBar.Value = 0

    $script:issues = 0
    $script:affectedFiles = @()
    $count = 0

    foreach ($file in $script:files) {
        $count++
        # Used -LiteralPath to prevent script crashing on files with [] brackets
        $stream = Get-Item -LiteralPath $file.FullName -Stream "Zone.Identifier" -ErrorAction SilentlyContinue
        
        if ($stream) {
            $script:issues++
            $script:affectedFiles += $file
        }

        if ($count % 50 -eq 0 -or $count -eq $script:scanned) {
            $progressBar.Value = [Math]::Min($count,$progressBar.Maximum)
            Update-Output "Completed" "Scanning ($count / $script:scanned)" "Waiting" "Analyzing file metadata..."
            [System.Windows.Forms.Application]::DoEvents()
        }
    }

    Start-Sleep -Milliseconds 300
    $progressBar.Visible = $false

    if ($script:issues -gt 0) {
        $message = if ($script:accessIssues -gt 0) { "Click '3. Fix Files' to remove blocks. Some items could not be accessed." } else { "Click '3. Fix Files' to remove blocks." }
        Update-Output "Completed" "Found $script:issues blocked files" "Ready" $message
        Set-ButtonState $fixButton $true $true # Highlight button green
    } else {
        $message = if ($script:accessIssues -gt 0) { "No blocked files found in accessible items. Some items could not be accessed." } else { "No blocked files found. No action required." }
        Update-Output "Completed" "Clear ($script:scanned files)" "Not Required" $message
        Set-ButtonState $analyseButton $true
    }

    $pathBox.Enabled = $true
    $browseButton.Enabled = $true
    $form.AllowDrop = $true
})

# FIX ACTION
$fixButton.Add_Click({
    Set-ButtonState $fixButton $false
    $pathBox.Enabled = $false
    $browseButton.Enabled = $false
    $form.AllowDrop = $false
    $progressBar.Visible = $true
    $progressBar.Maximum = [Math]::Max($script:affectedFiles.Count,1)
    $progressBar.Value = 0

    $count = 0
    $script:fixed = 0

    foreach ($file in $script:affectedFiles) {
        $count++
        try {
            Unblock-File -LiteralPath $file.FullName -ErrorAction Stop
            $script:fixed++
        } catch {}

        if ($count % 50 -eq 0 -or $count -eq $script:affectedFiles.Count) {
            $progressBar.Value = [Math]::Min($count,$progressBar.Maximum)
            Update-Output "Completed" "Completed" "Fixing ($count / $($script:affectedFiles.Count))" "Removing security blocks..."
            [System.Windows.Forms.Application]::DoEvents()
        }
    }

    Start-Sleep -Milliseconds 300
    $progressBar.Visible = $false

    Update-Output "Completed" "Completed" "$script:fixed of $($script:affectedFiles.Count) files fixed" "Fix operation completed."
    Set-ButtonState $analyseButton $true
    $pathBox.Enabled = $true
    $browseButton.Enabled = $true
    $form.AllowDrop = $true
})

$form.Add_FormClosing({
    $analysisTimer.Stop()

    if ($script:analysisPowerShell) {
        $script:analysisPowerShell.Stop()
        $script:analysisPowerShell.Dispose()
        $script:analysisPowerShell = $null
        $script:analysisAsyncResult = $null
    }
})

[void]$form.ShowDialog()