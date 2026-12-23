<#PSScriptInfo

.VERSION 2.0.0
.DESCRIPTION Audit Mark of the Web (Zone.Identifier) and bulk unblock trusted PDF and Office downloads for Windows 11 File Explorer Preview Pane. Review source domains, protect scripts and archives, and export CSV logs with WPF or PowerShell.
.GUID 70b8bca9-044a-4a12-8bf6-a9a36306bb80
.AUTHOR CtrlAltDarren
.COPYRIGHT (c) 2026 CtrlAltDarren. MIT License.
.TAGS Windows Windows11 Windows10 FileExplorer PreviewPane PDF Office Unblock-File MarkOfTheWeb MotW ZoneIdentifier WPF Sysadmin Security Audit
.LICENSEURI https://github.com/CtrlAltDarren/MotW-Remover/blob/main/LICENSE
.PROJECTURI https://github.com/CtrlAltDarren/MotW-Remover
#>
#Requires -Version 5.1

<#
.DESCRIPTION
Audit Mark of the Web (Zone.Identifier) and bulk unblock trusted PDF and Office downloads for Windows 11 File Explorer Preview Pane. Review source domains, protect scripts and archives, and export CSV logs with WPF or PowerShell.
#>

[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param(
    [Parameter(Position=0)][string[]]$Path,
    [switch]$AuditOnly,
    [switch]$Cli,
    [switch]$IncludeHighRisk,
    [ValidateRange(1,100000)][int]$MaxFiles = 2000,
    [string]$LogPath,
    [switch]$CreateShortcut
)
$ErrorActionPreference = 'Stop'
$script:MotWHome = $PSScriptRoot
$script:MotWEntry = $PSCommandPath

$script:MotWVersion = '2.0.0'

function Get-MotWRiskClassification {
    param([string]$Name)
    $ext = [IO.Path]::GetExtension($Name).ToLowerInvariant()
    if ($Name -match '[\u202a-\u202e\u2066-\u2069]' -or
        $Name -match '\.(pdf|docx?|xlsx?|pptx?|png|jpe?g|txt|csv|exe|msi|ps1|bat|cmd|vbs|js|hta|scr|lnk|iso|vhd|chm|docm|xlsm|pptm)\s*\.[^.]+$') {
        return 'HighRisk'
    }
    if ($ext -in '.zip','.7z','.rar','.cab') { return 'Archive' }
    if ($ext -in '.pdf','.docx','.xlsx','.pptx','.png','.jpg','.jpeg','.txt','.csv') { return 'Standard' }
    # Unknown types require the same explicit review as programs and scripts.
    return 'HighRisk'
}

function ConvertFrom-ZoneIdentifier {
    param([string]$Text)
    $data = @{ ZoneId = $null; HostUrl = ''; ReferrerUrl = ''; SourceDomain = '' }
    foreach ($line in ($Text -split '\r?\n')) {
        if ($line -match '^\s*ZoneId\s*=\s*([0-4])\s*$') { $data.ZoneId = [int]$Matches[1] }
        if ($line -match '^\s*(HostUrl|ReferrerUrl)\s*=\s*(\S+)\s*$') {
            $key = $Matches[1]
            $url = $null
            if ([Uri]::TryCreate(($Matches[2] -split '[?#]',2)[0], [UriKind]::Absolute, [ref]$url) -and
                $url.Scheme -in 'http','https' -and $url.Host) {
                $data[$key] = $url.GetComponents([UriComponents]::SchemeAndServer -bor [UriComponents]::Path, [UriFormat]::UriEscaped)
            }
        }
    }
    foreach ($key in 'HostUrl','ReferrerUrl') {
        if ($data[$key]) { $data.SourceDomain = ([uri]$data[$key]).IdnHost.ToLowerInvariant(); break }
    }
    [pscustomobject]$data
}

function Test-MotWProtectedPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -match '^[\\/]{2}[?.][\\/]' -or
        $Path -match '^(?![A-Za-z]:[\\/]).*:' -or $Path -match '^.:.*:' -or
        $Path -match '(^|[\\/])[^\\/]*[ .]([\\/]|$)') { return $true }
    try {
        $full = [IO.Path]::GetFullPath($Path).TrimEnd('\','/')
        $root = [IO.Path]::GetPathRoot($full + '\').TrimEnd('\','/')
        if (!$root -or $root -eq $full) { return $true }
        foreach ($system in @($env:SystemRoot,$env:ProgramFiles,$env:ProgramW6432,${env:ProgramFiles(x86)},$env:ProgramData,
            "$env:SystemDrive\Windows","$env:SystemDrive\Program Files","$env:SystemDrive\Program Files (x86)","$env:SystemDrive\ProgramData")) {
            if ($system -and ($full -eq $system -or $full.StartsWith($system + '\',[StringComparison]::OrdinalIgnoreCase))) { return $true }
        }
        if ($full -eq $env:USERPROFILE -or $full -match '^[A-Za-z]:\\Users(\\[^\\]+)?$') { return $true }
        return $false
    } catch { return $true }
}

function Get-MotWTarget {
    param([string]$Path)
    if ($Path -notmatch '^(?:[A-Za-z]:[\\/]|\\\\[^\\]+\\[^\\]+)' -or (Test-MotWProtectedPath $Path)) {
        throw 'Protected location. Choose an absolute path inside a working folder, such as Downloads.'
    }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSProvider.Name -ne 'FileSystem' -or (Test-MotWProtectedPath $item.FullName)) { throw 'Protected location.' }
    $ancestor = $item
    while ($ancestor) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked files and folders are protected.' }
        if ($ancestor -is [IO.FileInfo]) { $ancestor = $ancestor.Directory } else { $ancestor = $ancestor.Parent }
    }
    return $item
}

function Get-MotWRecord {
    param([IO.FileInfo]$File, [string]$RelativePath)
    $streams = @(Get-Item -LiteralPath $File.FullName -Stream * -ErrorAction Stop)
    $zone = $streams | Where-Object Stream -eq 'Zone.Identifier' | Select-Object -First 1
    if (!$zone) { return }
    if ($zone.Length -gt 65536) { throw 'Oversized zone metadata.' }
    $metadata = ConvertFrom-ZoneIdentifier (Get-Content -LiteralPath $File.FullName -Stream Zone.Identifier -Raw -ErrorAction Stop)
    [pscustomobject]@{
        Path = $File.FullName
        RelativePath = $RelativePath
        Extension = $File.Extension
        Risk = Get-MotWRiskClassification $File.Name
        ZoneId = $metadata.ZoneId
        SourceDomain = $metadata.SourceDomain
        Bytes = $File.Length
        ModifiedUtc = $File.LastWriteTimeUtc.Ticks
        Status = 'Marked'
    }
}

function Write-MotWLog {
    param([object[]]$Rows,[string]$LogPath)
    if (!$LogPath) { return }
    if ([IO.Path]::GetExtension($LogPath) -ne '.csv' -or $LogPath -match '^.:.*:|^(?![A-Za-z]:).*:') { throw 'Choose a new .csv file.' }
    $utc = [datetime]::UtcNow.ToString('o')
    $format = @{}
    if ($PSVersionTable.PSVersion.Major -lt 6) { $format.NoTypeInformation = $true }
    $csv = @($Rows | Select-Object @{n='TimestampUtc';e={$utc}},Path,Extension,Risk,ZoneId,SourceDomain,Bytes,Status |
        ConvertTo-Csv @format)
    if (!$csv.Count) { $csv = @('"TimestampUtc","Path","Extension","Risk","ZoneId","SourceDomain","Bytes","Status"') }
    # Never replace a selected document or an earlier audit.
    $dest = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LogPath)
    $stream = [IO.File]::Open($dest,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
    try {
        $writer = [IO.StreamWriter]::new($stream,[Text.UTF8Encoding]::new($true))
        try { foreach ($line in $csv) { $writer.WriteLine($line) } } finally { $writer.Dispose() }
    } finally { $stream.Dispose() }
}

function Get-MotWFile {
    <#
    .SYNOPSIS
    Lists marked files under absolute paths, without changing the files.
    .EXAMPLE
    Get-MotWFile -Path "$HOME\Downloads" -LogPath .\audit.csv
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory,Position=0)][Alias('LiteralPath')][string[]]$Path,
        [ValidateRange(1,100000)][int]$MaxFiles = 2000,
        [string]$LogPath
    )
    $queue = [Collections.Generic.Queue[object]]::new()
    $files = [Collections.Generic.List[object]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $Path) {
        $item = Get-MotWTarget $p
        $base = if ($item.PSIsContainer) { $item.FullName.TrimEnd('\') } else { $item.DirectoryName.TrimEnd('\') }
        $queue.Enqueue(@{Item=$item; Base=$base})
    }
    while ($queue.Count) {
        $next = $queue.Dequeue()
        $item = $next.Item
        if (!$seen.Add($item.FullName)) { continue }
        if ($item.PSIsContainer) {
            Get-ChildItem -LiteralPath $item.FullName -Force -ErrorAction Stop | ForEach-Object {
                if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint -or (Test-MotWProtectedPath $_.FullName)) {
                    Write-Warning 'Skipped a protected or linked item.'
                } elseif ($_.PSIsContainer) {
                    $queue.Enqueue(@{Item=$_; Base=$next.Base})
                } elseif ($seen.Add($_.FullName)) {
                    $files.Add(@{Item=$_; Base=$next.Base})
                    if ($files.Count -gt $MaxFiles) { throw "Scan limit exceeded ($MaxFiles files). Choose a smaller folder." }
                }
            }
        } else { $files.Add($next) }
        if ($files.Count -gt $MaxFiles) { throw "Scan limit exceeded ($MaxFiles files). Choose a smaller folder." }
    }
    $rows = @(foreach ($candidate in $files) {
        $file = $candidate.Item
        $relative = if ($Path.Count -gt 1) { $file.FullName } else { $file.FullName.Substring($candidate.Base.Length + 1) }
        Get-MotWRecord $file $relative
    })
    Write-MotWLog $rows $LogPath
    $rows
}

function Unblock-MotWFile {
    <#
    .SYNOPSIS
    Review marked files and remove the zone stream from explicitly trusted files.
    .EXAMPLE
    Unblock-MotWFile -Path "$HOME\Downloads\Report.pdf" -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
    param(
        [Parameter(Mandatory,Position=0)][Alias('LiteralPath')][string[]]$Path,
        [ValidateRange(1,100000)][int]$MaxFiles = 2000,
        [switch]$IncludeHighRisk,
        [string]$LogPath,
        [Parameter(DontShow)][object[]]$Reviewed
    )
    $rows = @(Get-MotWFile -Path $Path -MaxFiles $MaxFiles)
    $index = @{}
    foreach ($row in $rows) { $index[$row.Path] = $row }
    if ($Reviewed) { $rows = $Reviewed }
    foreach ($row in $rows) {
        $current = $index[$row.Path]
        if (!$current -or $current.ModifiedUtc -ne $row.ModifiedUtc -or $current.Bytes -ne $row.Bytes -or
            $current.SourceDomain -ne $row.SourceDomain -or $current.ZoneId -ne $row.ZoneId -or $current.Risk -ne $row.Risk) {
            $row.Status = 'Changed - rescan'
        } elseif ($current.Risk -ne 'Standard' -and !$IncludeHighRisk) {
            $row.Status = 'Protected'
        } elseif ($PSCmdlet.ShouldProcess($current.Path, "Remove Mark of the Web ($($current.Risk))")) {
            try {
                $file = Get-MotWTarget $current.Path
                if ($file.PSIsContainer -or $file.LastWriteTimeUtc.Ticks -ne $current.ModifiedUtc -or $file.Length -ne $current.Bytes) {
                    throw 'File changed.'
                }
                Unblock-File -LiteralPath $file.FullName -ErrorAction Stop -Confirm:$false
                if (Get-MotWRecord $file $current.RelativePath) { throw 'Zone stream still exists.' }
                $row.Status = 'Unblocked'
            } catch {
                $row.Status = 'Failed - ' + $_.Exception.GetType().Name
            }
        } else { $row.Status = 'Skipped' }
    }
    if ($LogPath -and !$WhatIfPreference) { Write-MotWLog $rows $LogPath }
    $rows
}

function Get-MotWBinary {
    param([ValidateSet('Explorer','PowerShell')][string]$Name)
    if (!$env:SystemRoot -or $env:SystemRoot -notmatch '^[A-Za-z]:\\' -or
        [IO.Path]::GetFullPath($env:SystemRoot).TrimEnd('\') -ne [Environment]::GetFolderPath('Windows')) {
        throw 'Windows directory unavailable or inconsistent.'
    }
    $relative = if ($Name -eq 'Explorer') { 'explorer.exe' } else { 'System32\WindowsPowerShell\v1.0\powershell.exe' }
    $exe = Join-Path $env:SystemRoot $relative
    if (!(Test-Path -LiteralPath $exe -PathType Leaf)) { throw "Required Windows binary missing: $Name" }
    $exe
}

function Install-MotWShortcut {
    <#
    .SYNOPSIS
    Creates a desktop shortcut to this module or standalone script for the current user.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param()
    $target = Get-MotWBinary PowerShell
    $desktop = [Environment]::GetFolderPath('DesktopDirectory')
    if (!$desktop -or !(Test-Path -LiteralPath $script:MotWEntry -PathType Leaf)) { throw 'Desktop or application unavailable.' }
    $link = Join-Path $desktop 'MotW Remover.lnk'
    if (Test-Path -LiteralPath $link) { throw 'A MotW Remover shortcut already exists.' }
    if ($PSCmdlet.ShouldProcess($link,'Create desktop shortcut')) {
        $shell = New-Object -ComObject WScript.Shell
        try {
            $shortcut = $shell.CreateShortcut($link)
            $shortcut.TargetPath = $target
            $shortcut.WorkingDirectory = $env:SystemRoot
            if ($script:MotWEntry.EndsWith('.ps1')) {
                $shortcut.Arguments = '-NoProfile -STA -File "' + $script:MotWEntry + '"'
            } else {
                $quoted = $script:MotWEntry.Replace("'","''")
                $shortcut.Arguments = "-NoProfile -STA -Command `"Import-Module -Name '$quoted' -ErrorAction Stop; MotWRemover\Start-MotWRemover`""
            }
            $shortcut.Save()
            $link
        } finally {
            if ($shortcut) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shortcut) }
            [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
        }
    }
}

function Select-MotWFolder {
    param($Owner)
    if (!('MotW.Folders' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace MotW {
    [ComImport, Guid("42f85136-db7e-439c-85f1-e4075d135fc8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IFileOpenDialog {
        [PreserveSig] int Show(IntPtr owner);
        void SetFileTypes(uint count, IntPtr filters);
        void SetFileTypeIndex(uint index);
        void GetFileTypeIndex(out uint index);
        void Advise(IntPtr events, out uint cookie);
        void Unadvise(uint cookie);
        void SetOptions(uint flags);
        void GetOptions(out uint flags);
        void SetDefaultFolder(IShellItem item);
        void SetFolder(IShellItem item);
        void GetFolder(out IShellItem item);
        void GetCurrentSelection(out IShellItem item);
        void SetFileName([MarshalAs(UnmanagedType.LPWStr)]string name);
        void GetFileName(out IntPtr name);
        void SetTitle([MarshalAs(UnmanagedType.LPWStr)]string title);
        void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)]string label);
        void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)]string label);
        void GetResult(out IShellItem item);
    }
    [ComImport, Guid("43826d1e-e718-42ee-bc55-a1e261c37bfe"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IShellItem {
        void BindToHandler(IntPtr context, ref Guid id, ref Guid iid, out IntPtr result);
        void GetParent(out IShellItem parent);
        void GetDisplayName(uint format, [MarshalAs(UnmanagedType.LPWStr)]out string name);
    }
    public static class Folders {
        public static string Pick(IntPtr owner) {
            var dialog = (IFileOpenDialog)Activator.CreateInstance(Type.GetTypeFromCLSID(
                new Guid("dc1c5a9c-e88a-4dde-a5a1-60f82a20aef7")));
            IShellItem item = null;
            try {
                uint flags;
                dialog.GetOptions(out flags);
                dialog.SetOptions(flags | 0x20 | 0x40 | 0x800); // PICKFOLDERS, FORCEFILESYSTEM, PATHMUSTEXIST
                dialog.SetTitle("Choose a folder to scan");
                int hr = dialog.Show(owner);
                if (hr == unchecked((int)0x800704C7)) return null;
                Marshal.ThrowExceptionForHR(hr);
                dialog.GetResult(out item);
                string path;
                item.GetDisplayName(0x80058000, out path);
                return path;
            } finally {
                if (item != null) Marshal.ReleaseComObject(item);
                Marshal.ReleaseComObject(dialog);
            }
        }
    }
}
'@
    }
    [MotW.Folders]::Pick([Windows.Interop.WindowInteropHelper]::new($Owner).Handle)
}

function Get-MotWWindow {
    Add-Type -AssemblyName PresentationFramework,PresentationCore,WindowsBase
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
 xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml" Title="MotW Remover"
 Width="1120" Height="738" MinWidth="760" MinHeight="540" WindowStartupLocation="CenterScreen"
 Background="{DynamicResource Canvas}" Foreground="{DynamicResource Ink}" FontFamily="Segoe UI"
 FontSize="14" UseLayoutRounding="True" AllowDrop="True" TextOptions.TextFormattingMode="Display">
 <Window.Resources>
  <SolidColorBrush x:Key="Canvas" Color="#F3F6FA"/>
  <SolidColorBrush x:Key="Surface" Color="White"/>
  <SolidColorBrush x:Key="Line" Color="#D9E1EB"/>
  <SolidColorBrush x:Key="Ink" Color="#182C43"/>
  <SolidColorBrush x:Key="Muted" Color="#465C73"/>
  <SolidColorBrush x:Key="Accent" Color="#075EB7"/>
  <SolidColorBrush x:Key="Pale" Color="#E5F1FF"/>
  <SolidColorBrush x:Key="Alert" Color="#FFF0CD"/>
  <SolidColorBrush x:Key="AlertInk" Color="#764200"/>
  <Style TargetType="Button">
   <Setter Property="Background" Value="{DynamicResource Surface}"/>
   <Setter Property="Foreground" Value="{DynamicResource Ink}"/>
   <Setter Property="BorderBrush" Value="{DynamicResource Line}"/>
   <Setter Property="Padding" Value="15,8"/>
   <Setter Property="FontWeight" Value="SemiBold"/>
   <Setter Property="Cursor" Value="Hand"/>
   <Setter Property="Template">
    <Setter.Value><ControlTemplate TargetType="Button">
     <Border x:Name="Box" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" CornerRadius="6" Padding="{TemplateBinding Padding}">
      <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center" RecognizesAccessKey="True"/>
     </Border>
     <ControlTemplate.Triggers>
      <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Box" Property="BorderBrush" Value="{DynamicResource Accent}"/><Setter TargetName="Box" Property="Opacity" Value="0.84"/></Trigger>
      <Trigger Property="IsPressed" Value="True"><Setter TargetName="Box" Property="Opacity" Value="0.68"/></Trigger>
      <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Box" Property="BorderBrush" Value="{DynamicResource Ink}"/></Trigger>
      <Trigger Property="IsEnabled" Value="False"><Setter TargetName="Box" Property="Opacity" Value="0.55"/></Trigger>
     </ControlTemplate.Triggers>
    </ControlTemplate></Setter.Value>
   </Setter>
  </Style>
  <Style x:Key="Primary" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
   <Setter Property="Background" Value="{DynamicResource Accent}"/><Setter Property="BorderBrush" Value="{DynamicResource Accent}"/>
   <Setter Property="Foreground" Value="{DynamicResource Surface}"/>
  </Style>
  <Style x:Key="Chip" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
   <Setter Property="Padding" Value="12,5"/><Setter Property="FontSize" Value="13"/>
   <Setter Property="Margin" Value="0,0,8,5"/><Setter Property="Background" Value="{DynamicResource Canvas}"/>
  </Style>
  <Style x:Key="Card" TargetType="Border">
   <Setter Property="CornerRadius" Value="10"/><Setter Property="Background" Value="{DynamicResource Surface}"/>
   <Setter Property="BorderBrush" Value="{DynamicResource Line}"/><Setter Property="BorderThickness" Value="1"/>
  </Style>
  <Style TargetType="DataGridColumnHeader">
   <Setter Property="Background" Value="{DynamicResource Canvas}"/><Setter Property="Foreground" Value="{DynamicResource Muted}"/>
   <Setter Property="FontSize" Value="13"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Padding" Value="8,9"/>
  </Style>
  <Style TargetType="DataGridCell">
   <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="DataGridCell">
    <Border Padding="8,0" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1">
     <ContentPresenter VerticalAlignment="Center"/>
    </Border>
   </ControlTemplate></Setter.Value></Setter>
   <Style.Triggers>
    <Trigger Property="IsSelected" Value="True"><Setter Property="Background" Value="{DynamicResource Pale}"/><Setter Property="Foreground" Value="{DynamicResource Ink}"/><Setter Property="BorderBrush" Value="Transparent"/></Trigger>
    <Trigger Property="IsKeyboardFocused" Value="True"><Setter Property="BorderBrush" Value="{DynamicResource Accent}"/></Trigger>
   </Style.Triggers>
  </Style>
  <Style x:Key="Clip" TargetType="TextBlock"><Setter Property="TextTrimming" Value="CharacterEllipsis"/><Setter Property="ToolTip" Value="{Binding Text, RelativeSource={RelativeSource Self}}"/></Style>
 </Window.Resources>
 <Grid Margin="24,16,24,20">
  <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
  <DockPanel Margin="0,0,0,16">
   <Button DockPanel.Dock="Right" Name="Shortcut" Content="Add Desktop Shortcut" VerticalAlignment="Center"/>
   <Grid Width="48" Height="48" Margin="0,0,12,0">
    <Viewbox Name="Shield"><Canvas Width="42" Height="46">
     <Path Fill="{DynamicResource Accent}" Data="M21,1 L40,8 V20 Q40,36 21,45 Q2,36 2,20 V8 Z"/>
     <Path Stroke="{DynamicResource Surface}" StrokeThickness="3.5" StrokeLineJoin="Round" Data="M11,22 L18,29 L31,15"/>
    </Canvas></Viewbox>
    <Image Name="Brand" Visibility="Collapsed"/>
   </Grid>
   <StackPanel VerticalAlignment="Center">
    <StackPanel Orientation="Horizontal">
     <TextBlock Text="MotW Remover" FontSize="25" FontWeight="SemiBold"/>
     <Border Background="{DynamicResource Pale}" CornerRadius="5" Padding="8,2" Margin="10,4,0,2" VerticalAlignment="Center"><TextBlock Name="Version" Foreground="{DynamicResource Accent}" FontWeight="SemiBold" FontSize="12"/></Border>
    </StackPanel>
    <TextBlock Foreground="{DynamicResource Muted}" Text="Review the Mark of the Web before unblocking trusted files." TextWrapping="Wrap"/>
   </StackPanel>
  </DockPanel>
  <Border Grid.Row="1" Style="{StaticResource Card}" Padding="18,14" Name="Targets">
   <StackPanel>
    <DockPanel Margin="0,0,0,10">
     <TextBlock Text="Files or folder" FontSize="16" FontWeight="SemiBold"/>
     <TextBlock Text="Drop files or a folder here" Foreground="{DynamicResource Muted}" HorizontalAlignment="Right" VerticalAlignment="Center" FontSize="13"/>
    </DockPanel>
    <DockPanel>
     <Button DockPanel.Dock="Right" Name="Scan" Content="_Scan" MinWidth="104" Style="{StaticResource Primary}"/>
     <Button DockPanel.Dock="Right" Name="Browse" Content="_Browse..." Margin="10,0"/>
     <TextBox Name="Target" Padding="10,5" VerticalContentAlignment="Center" AutomationProperties.Name="Files or folder path" BorderBrush="{DynamicResource Line}"/>
    </DockPanel>
    <WrapPanel Margin="0,10,0,5">
     <Button Name="Downloads" Content="Downloads" Style="{StaticResource Chip}"/>
     <Button Name="Desktop" Content="Desktop" Style="{StaticResource Chip}"/>
     <Button Name="Documents" Content="Documents" Style="{StaticResource Chip}"/>
     <Button Name="Files" Content="Pick Individual Files..." Style="{StaticResource Chip}"/>
    </WrapPanel>
    <CheckBox Name="Protect" IsChecked="True" Content="Protect executables, scripts &amp; archives (Recommended)" VerticalContentAlignment="Center" Foreground="{DynamicResource Ink}"/>
   </StackPanel>
  </Border>
  <Border Name="Warning" Grid.Row="2" Visibility="Collapsed" Margin="0,12,0,0" Background="{DynamicResource Alert}" CornerRadius="7" Padding="15,10">
   <TextBlock Name="Notice" TextWrapping="Wrap" Foreground="{DynamicResource AlertInk}" FontWeight="SemiBold"/>
  </Border>
  <Border Grid.Row="3" Style="{StaticResource Card}" Margin="0,14,0,0" Padding="1,0,1,6">
   <DockPanel>
    <DockPanel DockPanel.Dock="Top" Margin="16,11">
     <TextBlock FontSize="16" FontWeight="SemiBold" Text="File review"/>
     <TextBlock Name="Count" Foreground="{DynamicResource Muted}" HorizontalAlignment="Right" VerticalAlignment="Center"/>
    </DockPanel>
    <Grid>
     <DataGrid Name="Review" AutoGenerateColumns="False" IsReadOnly="True" CanUserAddRows="False" CanUserReorderColumns="False"
      RowHeight="40" HeadersVisibility="Column" Background="{DynamicResource Surface}" RowBackground="{DynamicResource Surface}" Foreground="{DynamicResource Ink}" BorderThickness="0" GridLinesVisibility="Horizontal" HorizontalGridLinesBrush="{DynamicResource Line}" AutomationProperties.Name="Marked files">
      <DataGrid.Columns>
       <DataGridTemplateColumn Width="46"><DataGridTemplateColumn.CellTemplate><DataTemplate>
        <CheckBox IsChecked="{Binding Selected, Mode=OneWay}" IsEnabled="{Binding Available}" HorizontalAlignment="Center" AutomationProperties.Name="{Binding Path}" />
       </DataTemplate></DataGridTemplateColumn.CellTemplate></DataGridTemplateColumn>
       <DataGridTextColumn Header="File path" Width="*" MinWidth="184" Binding="{Binding RelativePath}" ElementStyle="{StaticResource Clip}"/>
       <DataGridTextColumn Header="Type" Width="70" Binding="{Binding Extension}" ElementStyle="{StaticResource Clip}"/>
       <DataGridTemplateColumn Header="Safety" Width="186" SortMemberPath="Risk"><DataGridTemplateColumn.CellTemplate><DataTemplate>
        <Border Background="{Binding Tint}" HorizontalAlignment="Left" CornerRadius="5" Padding="8,3">
         <TextBlock Text="{Binding Badge}" Foreground="{Binding Tone}" FontSize="12" FontWeight="SemiBold"/>
        </Border>
       </DataTemplate></DataGridTemplateColumn.CellTemplate></DataGridTemplateColumn>
       <DataGridTextColumn Header="Source domain" Width="165" Binding="{Binding SourceDomain}" ElementStyle="{StaticResource Clip}"/>
       <DataGridTextColumn Header="Size" Width="92" Binding="{Binding DisplaySize}" SortMemberPath="Bytes"/>
       <DataGridTextColumn Header="Status" Width="134" Binding="{Binding Status}" ElementStyle="{StaticResource Clip}"/>
      </DataGrid.Columns>
     </DataGrid>
     <TextBlock Name="Empty" Text="Scan to review files marked by Windows." HorizontalAlignment="Center" VerticalAlignment="Center" Foreground="{DynamicResource Muted}" Margin="0,34,0,0"/>
    </Grid>
   </DockPanel>
  </Border>
  <StackPanel Grid.Row="4">
   <TextBlock Name="Status" Margin="2,10,2,8" TextWrapping="Wrap" Foreground="{DynamicResource Muted}" AutomationProperties.LiveSetting="Polite"/>
   <ProgressBar Name="Progress" Height="4" Margin="0,0,0,10" Visibility="Collapsed" IsIndeterminate="True"/>
   <DockPanel>
    <Button Name="Apply" DockPanel.Dock="Right" Style="{StaticResource Primary}"/>
    <Button Name="Explore" Content="Open in Explorer" Margin="0,0,10,0"/>
    <Button Name="Export" Content="Export CSV Log" HorizontalAlignment="Left"/>
   </DockPanel>
  </StackPanel>
 </Grid>
</Window>
'@
    $window = [Windows.Markup.XamlReader]::Parse($xaml)
    $area = [Windows.SystemParameters]::WorkArea
    $window.MinWidth = [Math]::Min($window.MinWidth,$area.Width)
    $window.MinHeight = [Math]::Min($window.MinHeight,$area.Height)
    $window.Width = [Math]::Min($window.Width,$area.Width)
    $window.Height = [Math]::Min($window.Height,$area.Height)
    if ([Windows.SystemParameters]::HighContrast) {
        foreach ($name in 'Canvas','Surface','Alert','Pale') { $window.Resources[$name] = [Windows.SystemColors]::WindowBrush }
        foreach ($name in 'Ink','Muted','AlertInk','Line','Accent') { $window.Resources[$name] = [Windows.SystemColors]::WindowTextBrush }
    }
    $window.FindName('Version').Text = 'v' + ([version]$script:MotWVersion).ToString(2)
    foreach ($name in 'banner.jpg','logo.jpg') {
        $image = Join-Path $script:MotWHome $name
        if (!(Test-Path -LiteralPath $image -PathType Leaf)) { continue }
        try {
            $bitmap = [Windows.Media.Imaging.BitmapImage]::new()
            $bitmap.BeginInit()
            $bitmap.CacheOption = 'OnLoad'
            $bitmap.UriSource = [uri]$image
            $bitmap.EndInit()
            $bitmap.Freeze()
            $brand = $window.FindName('Brand')
            $brand.Source = $bitmap
            if ($name -eq 'banner.jpg') { $brand.Parent.Width = 128 }
            $brand.Visibility = 'Visible'
            $window.FindName('Shield').Visibility = 'Collapsed'
            break
        } catch { Write-Verbose "Could not load optional $name" }
    }
    $window
}

function Get-MotWWorkerCode {
    param([switch]$Desktop)
    $names = @('Test-MotWProtectedPath','Get-MotWTarget','Get-MotWRiskClassification','ConvertFrom-ZoneIdentifier',
        'Get-MotWRecord','Write-MotWLog','Get-MotWFile','Unblock-MotWFile')
    if ($Desktop) {
        $names += 'Get-MotWWorkerCode','Get-MotWBinary','Install-MotWShortcut','Select-MotWFolder','Get-MotWWindow',
            'Show-MotWWindow','Initialize-MotWRow','Show-MotWReview','Invoke-MotWTask','Show-MotWTarget'
    }
    # Only known function definitions cross the runspace boundary. Inputs are passed as parameters.
    $definitions = foreach ($name in $names) {
        $fn = Get-Command -Name $name -CommandType Function -ErrorAction Stop
        "function $name {`n$($fn.Definition)`n}"
    }
    $definitions -join "`n"
}

function Initialize-MotWRow {
    param($Row)
    $badge,$tone,$tint = switch ($Row.Risk) {
        Standard { 'Safe Document / Media'; '#126244'; '#DFF5EB' }
        Archive { 'Archive (Caution)'; '#7D4800'; '#FFF0CD' }
        default { 'High-Risk (Protected)'; '#9D2538'; '#FDE7EB' }
    }
    if ([Windows.SystemParameters]::HighContrast) {
        $tone = [Windows.SystemColors]::WindowTextBrush
        $tint = [Windows.SystemColors]::WindowBrush
    }
    $size = if ($Row.Bytes -ge 1MB) { '{0:N1} MB' -f ($Row.Bytes/1MB) }
        elseif ($Row.Bytes -ge 1KB) { '{0:N1} KB' -f ($Row.Bytes/1KB) } else { "$($Row.Bytes) B" }
    $Row | Add-Member -NotePropertyMembers @{
        Selected=($Row.Risk -eq 'Standard'); Available=$true; Badge=$badge; Tone=$tone; Tint=$tint; DisplaySize=$size
    }
    if ($Row.Risk -ne 'Standard') { $Row.Status = 'Protected' }
}

function Show-MotWReview {
    param($Ui)
    $selected = @($Ui.Rows | Where-Object Selected)
    $protected = @($selected | Where-Object Risk -ne 'Standard')
    $Ui.Apply.Content = "Unblock Selected Files ($($selected.Count))"
    $Ui.Apply.IsEnabled = $selected.Count -gt 0 -and !$Ui.Job
    $Ui.Export.IsEnabled = $Ui.Rows.Count -gt 0 -and !$Ui.Job
    $Ui.Explore.IsEnabled = $Ui.Paths.Count -gt 0 -and !$Ui.Job
    $Ui['Count'].Text = "$($Ui.Rows.Count) marked   /   $($selected.Count) selected"
    $Ui.Empty.Visibility = if ($Ui.Rows.Count) { 'Collapsed' } else { 'Visible' }
    $Ui.Warning.Visibility = if ($protected.Count -or !$Ui.Protect.IsChecked) { 'Visible' } else { 'Collapsed' }
    $Ui.Notice.Text = if ($protected.Count) {
        "$($protected.Count) protected file(s) selected. Programs can run code. Extracted files may lose internet warnings. Verify each source first."
    } else { 'Protection is off. Programs and archives still require individual selection and confirmation.' }
}

function Show-MotWTarget {
    param($Ui,[string[]]$Paths)
    $Ui.Paths = @($Paths | Where-Object { $_ })
    $Ui.Rows = @()
    $Ui.Review.ItemsSource = $null
    $Ui.Updating = $true
    $Ui.Target.Text = $Paths -join ' | '
    $Ui.Updating = $false
    $Ui.Status.Text = "Scan up to $($Ui.Limit) files. Scanning does not change files."
    $Ui.Empty.Text = 'Scan to review files marked by Windows.'
    Show-MotWReview $Ui
}

function Invoke-MotWTask {
    param($Ui,[object[]]$Selected)
    if ($Ui.Job) { return }
    $Ui.Warning.Visibility = 'Collapsed'
    $Ui.Fixing = $Selected.Count -gt 0
    if (!$Ui.Fixing) {
        Show-MotWTarget $Ui $Ui.Paths
        if (!$Ui.Paths.Count) { $Ui.Status.Text = 'Choose a file or folder first.'; return }
    }
    $ps = [PowerShell]::Create()
    try {
        [void]$ps.AddScript($Ui.Code).AddStatement()
        if ($Ui.Fixing) {
            $Ui.Status.Text = 'Checking the reviewed files and removing their marks...'
            [void]$ps.AddCommand('Unblock-MotWFile').AddParameter('Path',[string[]]$Selected.Path).
                AddParameter('Reviewed',$Selected).AddParameter('IncludeHighRisk',$true).AddParameter('Confirm',$false)
        } else {
            $Ui.Status.Text = 'Scanning for Zone.Identifier streams...'
            [void]$ps.AddCommand('Get-MotWFile').AddParameter('Path',[string[]]$Ui.Paths)
        }
        [void]$ps.AddParameter('MaxFiles',$Ui.Limit).AddParameter('ErrorAction','Stop')
        $Ui.Handle = $ps.BeginInvoke()
        $Ui.Job = $ps
        $Ui.Targets.IsEnabled = $Ui.Review.IsEnabled = $Ui.Shortcut.IsEnabled = $Ui.Window.AllowDrop = $false
        $Ui.Progress.Visibility = 'Visible'
        Show-MotWReview $Ui
        $Ui.Timer.Start()
    } catch {
        $ps.Dispose()
        $Ui.Job = $null
        $Ui.Status.Text = "Could not start operation. $($_.Exception.Message)"
    }
}

function Show-MotWWindow {
    param([string[]]$Path,[int]$MaxFiles,[string]$LogPath,[scriptblock]$Ready)
    $window = Get-MotWWindow
    $ui = @{Window=$window; Rows=@(); Paths=@(); Limit=$MaxFiles; Code=Get-MotWWorkerCode; Log=$LogPath}
    foreach ($name in 'Scan','Apply','Export','Explore','Progress','Count','Review','Target','Targets','Notice','Warning',
        'Status','Empty','Shortcut','Browse','Downloads','Desktop','Documents','Protect','Files') {
        $ui[$name] = $window.FindName($name)
    }
    $ui.Timer = [Windows.Threading.DispatcherTimer]::new()
    $ui.Timer.Interval = [TimeSpan]::FromMilliseconds(100)
    $ui.Timer.Add_Tick({
        if (!$ui.Handle.IsCompleted) { return }
        $ui.Timer.Stop()
        try {
            $records = @($ui.Job.EndInvoke($ui.Handle))
            if ($ui.Job.HadErrors) { throw $ui.Job.Streams.Error[0] }
            if ($ui.Fixing) {
                foreach ($r in $records) { $r.Selected = $false; $r.Available = $false }
                $done = @($records | Where-Object Status -eq 'Unblocked').Count
                $ui.Status.Text = "Unblocked $done of $($records.Count) selected files. Review the status column before rescanning."
                $ui.Review.Items.Refresh()
            } else {
                foreach ($r in $records) { Initialize-MotWRow $r }
                $ui.Rows = $records
                $ui.Review.ItemsSource = $records
                $ui.Empty.Text = 'No marked files found in the scanned items.'
                $ui.Status.Text = "Scan complete. Review every selected file. File type does not establish trust."
            }
            if ($ui.Job.Streams.Warning.Count) { $ui.Status.Text += ' Some linked or protected items were skipped.' }
            if ($ui.Log) {
                try { Write-MotWLog $records $ui.Log; $ui.Log = $null }
                catch { $ui.Status.Text += ' Log not saved. Export to a new CSV file.' }
            }
        } catch {
            $ui.Status.Text = $_.Exception.GetBaseException().Message
            if ($ui.Fixing) { $ui.Status.Text += ' Rescan before retrying.' }
            else { $ui.Empty.Text = 'Choose another location and scan again.' }
        } finally {
            $ui.Job.Dispose()
            $ui.Job = $null
            $ui.Handle = $null
            $ui.Progress.Visibility = 'Collapsed'
            $ui.Targets.IsEnabled = $ui.Review.IsEnabled = $ui.Shortcut.IsEnabled = $window.AllowDrop = $true
            Show-MotWReview $ui
            if ($ui.Status.Text -match 'Protected location|Scan limit|Linked files') {
                $ui.Warning.Visibility = 'Visible'
                $ui.Notice.Text = $ui.Status.Text
                $ui.Status.Text = 'No files changed.'
            }
            if ($ui.Closing) { $window.Close() }
        }
    })
    $window.Add_Closing({
        if ($ui.Job) {
            $_.Cancel = $true
            $ui.Closing = $true
            $ui.Status.Text = 'Waiting for the current operation to finish before closing...'
        }
    })
    $ui.Target.Add_TextChanged({
        if (!$ui.Updating) {
            $ui.Paths = @($ui.Target.Text.Split('|') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $ui.Rows = @()
            $ui.Review.ItemsSource = $null
            $ui.Status.Text = 'Scan the new location to review marked files.'
            Show-MotWReview $ui
        }
    })
    $ui.Target.Add_PreviewDragOver({ $_.Handled = $true; $_.Effects = 'Copy' })
    $window.Add_PreviewDrop({
        if (!$ui.Job -and $_.Data.GetDataPresent([Windows.DataFormats]::FileDrop)) {
            $_.Handled = $true
            Show-MotWTarget $ui ($_.Data.GetData([Windows.DataFormats]::FileDrop))
        }
    })
    $ui.Browse.Add_Click({
        try {
            $folder = Select-MotWFolder $window
            if ($folder) { Show-MotWTarget $ui @($folder) }
        } catch { $ui.Status.Text = 'Folder picker unavailable. Enter an absolute path or drop a folder.' }
    })
    $ui.Files.Add_Click({
        $dialog = [Microsoft.Win32.OpenFileDialog]::new()
        $dialog.Multiselect = $true
        if ($dialog.ShowDialog($window)) { Show-MotWTarget $ui $dialog.FileNames }
    })
    $ui.Downloads.Add_Click({
        $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
        $downloads = Get-ItemPropertyValue -LiteralPath $key -Name '{374DE290-123F-4565-9164-39C4925E467B}' -ErrorAction SilentlyContinue
        if (!$downloads) { $downloads = Join-Path $env:USERPROFILE 'Downloads' }
        Show-MotWTarget $ui @($downloads)
    })
    $ui.Desktop.Add_Click({ Show-MotWTarget $ui @([Environment]::GetFolderPath('DesktopDirectory')) })
    $ui.Documents.Add_Click({ Show-MotWTarget $ui @([Environment]::GetFolderPath('MyDocuments')) })
    $ui.Scan.Add_Click({ Invoke-MotWTask $ui })
    $ui.Target.Add_KeyDown({ if ($_.Key -eq 'Return') { Invoke-MotWTask $ui } })
    $ui.Protect.Add_Click({
        foreach ($r in $ui.Rows) {
            if ($r.Available -and $r.Risk -ne 'Standard') {
                if ($ui.Protect.IsChecked) { $r.Selected = $false; $r.Status = 'Protected' }
                else { $r.Status = 'Review' }
            }
        }
        $ui.Review.Items.Refresh()
        Show-MotWReview $ui
    })
    $ui.Review.AddHandler([Windows.Controls.Primitives.ButtonBase]::ClickEvent,[Windows.RoutedEventHandler]{
        $box = $_.OriginalSource
        if ($box -isnot [Windows.Controls.CheckBox]) { return }
        $r = $box.DataContext
        $r.Selected = [bool]$box.IsChecked
        Show-MotWReview $ui
        if ($r.Risk -ne 'Standard') {
            if ($r.Selected) {
                $reason = if ($r.Risk -eq 'Archive') { 'Extracted files may lose internet warnings.' } else { 'This file may run code.' }
                $question = "$($r.Path)`n`n$reason Select this file only if you trust it and its source."
                $r.Selected = [Windows.MessageBox]::Show($window,$question,'Select protected file?','YesNo','Warning','No') -eq 'Yes'
            }
            $r.Status = if ($r.Selected) { 'Review' } elseif ($ui.Protect.IsChecked) { 'Protected' } else { 'Marked' }
        }
        $ui.Review.Items.Refresh()
        Show-MotWReview $ui
    })
    $ui.Apply.Add_Click({
        $selected = @($ui.Rows | Where-Object Selected)
        if (!$selected.Count) { return }
        $question = "Remove the Mark of the Web from $($selected.Count) selected file(s)?`n`nWindows may show fewer warnings. Continue only if you trust every selected file."
        if ($selected | Where-Object Risk -ne 'Standard') { $question += "`n`nIncludes protected files or archives." }
        if ([Windows.MessageBox]::Show($window,$question,'Confirm unblock','YesNo','Warning','No') -eq 'Yes') {
            Invoke-MotWTask $ui $selected
        }
    })
    $ui.Export.Add_Click({
        $dialog = [Microsoft.Win32.SaveFileDialog]::new()
        $dialog.Filter = 'CSV log (*.csv)|*.csv'
        $dialog.FileName = 'MotW-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.csv'
        if ($dialog.ShowDialog($window)) {
            try { Write-MotWLog $ui.Rows $dialog.FileName; $ui.Status.Text = 'Audit saved to ' + $dialog.FileName }
            catch { $ui.Status.Text = 'Could not save log. Choose a new writable CSV path.' }
        }
    })
    $ui.Shortcut.Add_Click({
        try { $ui.Status.Text = 'Shortcut created at ' + (Install-MotWShortcut -ErrorAction Stop) }
        catch { $ui.Status.Text = $_.Exception.Message }
    })
    $ui.Explore.Add_Click({
        try {
            $item = Get-MotWTarget $ui.Paths[0]
            $dir = if ($item.PSIsContainer) { $item.FullName } else { $item.DirectoryName }
            Start-Process -FilePath (Get-MotWBinary Explorer) -ArgumentList ('"' + $dir + '"') -ErrorAction Stop
        } catch { $ui.Status.Text = $_.Exception.Message }
    })
    Show-MotWTarget $ui $Path
    if ($Ready) { & $Ready $ui }
    try { [void]$window.ShowDialog() } finally { $ui.Timer.Stop() }
}

function Start-MotWRemover {
    <#
    .SYNOPSIS
    Opens the Windows file review window. Supply an optional absolute path to prefill the target.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([string[]]$Path,[ValidateRange(1,100000)][int]$MaxFiles=2000,[string]$LogPath)
    if (!$PSCmdlet.ShouldProcess('MotW Remover','Open review window')) { return }
    if ([Threading.Thread]::CurrentThread.GetApartmentState() -eq 'STA') {
        Show-MotWWindow $Path $MaxFiles $LogPath
        return
    }
    $runspace = [RunspaceFactory]::CreateRunspace()
    $runspace.ApartmentState = 'STA'
    $runspace.ThreadOptions = 'ReuseThread'
    $ps = [PowerShell]::Create()
    try {
        $runspace.Open()
        $ps.Runspace = $runspace
        foreach ($key in 'MotWHome','MotWEntry','MotWVersion') {
            $runspace.SessionStateProxy.SetVariable($key,(Get-Variable -Name $key -Scope Script -ValueOnly))
        }
        [void]$ps.AddScript((Get-MotWWorkerCode -Desktop)).AddStatement().AddCommand('Show-MotWWindow').
            AddParameter('Path',$Path).AddParameter('MaxFiles',$MaxFiles).AddParameter('LogPath',$LogPath)
        [void]$ps.Invoke()
        if ($ps.HadErrors) { throw $ps.Streams.Error[0] }
    } finally { $ps.Dispose(); $runspace.Dispose() }
}

if ($CreateShortcut) {
    if ($AuditOnly -or $Cli -or $Path) { throw 'Run -CreateShortcut separately.' }
    Install-MotWShortcut
} elseif ($Cli -or $AuditOnly -or $WhatIfPreference) {
    if (!$Path) { throw 'Supply -Path with an absolute file or folder path.' }
    if ($AuditOnly) {
        Get-MotWFile -Path $Path -MaxFiles $MaxFiles -LogPath $LogPath
    } else {
        $options = @{}
        foreach ($key in 'WhatIf','Confirm') {
            if ($PSBoundParameters.ContainsKey($key)) { $options[$key] = $PSBoundParameters[$key] }
        }
        Unblock-MotWFile -Path $Path -MaxFiles $MaxFiles -LogPath $LogPath -IncludeHighRisk:$IncludeHighRisk @options
    }
} else {
    Start-MotWRemover -Path $Path -MaxFiles $MaxFiles -LogPath $LogPath
}
