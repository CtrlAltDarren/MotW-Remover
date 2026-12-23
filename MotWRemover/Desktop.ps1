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

function Get-MotWIcon {
    # Same geometry and colours as docs/shield.svg. Keep the standalone app self-contained.
    Add-Type -AssemblyName PresentationFramework,PresentationCore,WindowsBase
    $icon = [Windows.Markup.XamlReader]::Parse(@"
<DrawingImage xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation">
 <DrawingImage.Drawing>
  <DrawingGroup>
   <GeometryDrawing Brush="Transparent" Geometry="M-2,0 H42 V44 H-2 Z"/>
   <GeometryDrawing Geometry="M20,1 L38,7 V19 C38,30 30,38 20,43 C10,38 2,30 2,19 V7 Z">
    <GeometryDrawing.Brush>
     <LinearGradientBrush StartPoint="0,0" EndPoint="0.4,1">
      <GradientStop Color="#179AFF" Offset="0"/>
      <GradientStop Color="#0744C1" Offset="1"/>
     </LinearGradientBrush>
    </GeometryDrawing.Brush>
   </GeometryDrawing>
   <GeometryDrawing Brush="#7A0A43BD" Geometry="M20,1 L38,7 V19 C38,30 30,38 20,43 Z"/>
   <GeometryDrawing Geometry="M11,21 L17,27 L29,14">
    <GeometryDrawing.Pen>
     <Pen Brush="White" Thickness="3.8" StartLineCap="Round" EndLineCap="Round" LineJoin="Round"/>
    </GeometryDrawing.Pen>
   </GeometryDrawing>
  </DrawingGroup>
 </DrawingImage.Drawing>
</DrawingImage>
"@)
    $icon.Freeze()
    $icon
}

function Save-MotWIcon {
    param([string]$Directory)
    $image = Get-MotWIcon
    $sizes = 16,20,24,32,40,48,64,96,128,256
    $buffer = [IO.MemoryStream]::new()
    $writer = [IO.BinaryWriter]::new($buffer)
    try {
        # ICO header, then a 16-byte directory entry for each PNG frame.
        $writer.Write([uint16]0)
        $writer.Write([uint16]1)
        $writer.Write([uint16]$sizes.Count)
        $offset = 6 + 16 * $sizes.Count
        foreach ($size in $sizes) {
            $visual = [Windows.Media.DrawingVisual]::new()
            $context = $visual.RenderOpen()
            try { $context.DrawImage($image,[Windows.Rect]::new(0,0,$size,$size)) }
            finally { $context.Close() }
            $bitmap = [Windows.Media.Imaging.RenderTargetBitmap]::new($size,$size,96,96,[Windows.Media.PixelFormats]::Pbgra32)
            $bitmap.Render($visual)
            $png = [Windows.Media.Imaging.PngBitmapEncoder]::new()
            $png.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
            $entry = $buffer.Position
            $buffer.Position = $offset
            $png.Save($buffer)
            $end = $buffer.Position
            $buffer.Position = $entry
            # The ICO format encodes 256 pixels as zero.
            $writer.Write([byte]($size % 256))
            $writer.Write([byte]($size % 256))
            $writer.Write([uint16]0)
            $writer.Write([uint16]1)
            $writer.Write([uint16]32)
            $writer.Write([uint32]($end - $offset))
            $writer.Write([uint32]$offset)
            $offset = $end
        }
        $bytes = $buffer.ToArray()
    } finally { $writer.Dispose() }

    $null = [IO.Directory]::CreateDirectory($Directory)
    $path = Join-Path $Directory 'MotW-Remover-shield-v1.ico'
    if ([IO.File]::Exists($path)) {
        if (![Linq.Enumerable]::SequenceEqual([IO.File]::ReadAllBytes($path),$bytes)) {
            throw 'The existing MotW icon differs. Move it aside and try again.'
        }
    } else {
        $file = [IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
        try { $file.Write($bytes,0,$bytes.Length) } finally { $file.Dispose() }
    }
    $path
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
    if ($PSCmdlet.ShouldProcess($link,'Create desktop shortcut or refresh its icon')) {
        $local = [Environment]::GetFolderPath('LocalApplicationData')
        if (!$local) { throw 'Local application folder unavailable.' }
        Set-MotWShortcut -Link $link -Target $target -IconDirectory (Join-Path $local 'MotWRemover') -Confirm:$false
    }
}

function Set-MotWShortcut {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Link,[string]$Target,[string]$IconDirectory)
    if (!$PSCmdlet.ShouldProcess($Link,'Save the MotW Remover shortcut and icon')) { return }
    if ($script:MotWEntry.EndsWith('.ps1')) {
        $arguments = '-NoProfile -STA -File "' + $script:MotWEntry + '"'
    } else {
        $quoted = $script:MotWEntry.Replace("'","''")
        $arguments = "-NoProfile -STA -Command `"Import-Module -Name '$quoted' -ErrorAction Stop; MotWRemover\Start-MotWRemover`""
    }
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $null
    try {
        $exists = Test-Path -LiteralPath $Link
        $shortcut = $shell.CreateShortcut($Link)
        if ($exists) {
            if ($shortcut.TargetPath -ne $Target -or $shortcut.Arguments -cne $arguments) {
                throw 'A shortcut for a different installation already exists. Rename it before adding this one.'
            }
        } else {
            $shortcut.TargetPath = $Target
            $shortcut.WorkingDirectory = $env:SystemRoot
            $shortcut.Arguments = $arguments
        }
        $shortcut.IconLocation = (Save-MotWIcon -Directory $IconDirectory) + ',0'
        $shortcut.Save()
        $Link
    } finally {
        if ($shortcut) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shortcut) }
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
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
  <SolidColorBrush x:Key="ErrorInk" Color="#B4232D"/>
  <SolidColorBrush x:Key="ErrorSurface" Color="#FDE8EA"/>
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
  <Style x:Key="FileStatus" TargetType="TextBlock" BasedOn="{StaticResource Clip}">
   <Style.Triggers>
    <DataTrigger Binding="{Binding HasError}" Value="True">
     <Setter Property="Foreground" Value="{DynamicResource ErrorInk}"/>
     <Setter Property="FontWeight" Value="SemiBold"/>
    </DataTrigger>
   </Style.Triggers>
  </Style>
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
       <DataGridTemplateColumn Header="File category" Width="198" SortMemberPath="Risk"><DataGridTemplateColumn.CellTemplate><DataTemplate>
        <Border Background="{Binding Tint}" HorizontalAlignment="Left" CornerRadius="5" Padding="8,3">
         <TextBlock Text="{Binding Badge}" Foreground="{Binding Tone}" FontSize="12" FontWeight="SemiBold"/>
        </Border>
       </DataTemplate></DataGridTemplateColumn.CellTemplate></DataGridTemplateColumn>
       <DataGridTextColumn Header="Source domain" Width="165" Binding="{Binding SourceDomain}" ElementStyle="{StaticResource Clip}"/>
       <DataGridTextColumn Header="Size" Width="92" Binding="{Binding DisplaySize}" SortMemberPath="Bytes"/>
       <DataGridTextColumn Header="Status" Width="Auto" MinWidth="176" MaxWidth="270" Binding="{Binding Status}" ElementStyle="{StaticResource FileStatus}"/>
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
    $window.Icon = Get-MotWIcon
    $area = [Windows.SystemParameters]::WorkArea
    $window.MinWidth = [Math]::Min($window.MinWidth,$area.Width)
    $window.MinHeight = [Math]::Min($window.MinHeight,$area.Height)
    $window.Width = [Math]::Min($window.Width,$area.Width)
    $window.Height = [Math]::Min($window.Height,$area.Height)
    if ([Windows.SystemParameters]::HighContrast) {
        foreach ($name in 'Canvas','Surface','Alert','Pale','ErrorSurface') { $window.Resources[$name] = [Windows.SystemColors]::WindowBrush }
        foreach ($name in 'Ink','Muted','AlertInk','Line','Accent','ErrorInk') { $window.Resources[$name] = [Windows.SystemColors]::WindowTextBrush }
    }
    $window.FindName('Version').Text = 'v' + ([version]$script:MotWVersion).ToString(2)
    foreach ($name in 'banner.jpg','logo.jpg') {
        $image = Join-Path $script:MotWHome $name
        if (!(Test-Path -LiteralPath $image -PathType Leaf)) { continue }
        try {
            $stream = [IO.File]::OpenRead($image)
            try {
                $bitmap = [Windows.Media.Imaging.BitmapImage]::new()
                $bitmap.BeginInit()
                $bitmap.CacheOption = 'OnLoad'
                $bitmap.DecodePixelWidth = 256
                $bitmap.StreamSource = $stream
                $bitmap.EndInit()
                $bitmap.Freeze()
            } finally { $stream.Dispose() }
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
    $names = @('Test-MotWProtectedPath','Initialize-MotWNative','Get-MotWItemState','Get-MotWTarget','Get-MotWRiskClassification','ConvertFrom-ZoneIdentifier',
        'Get-MotWRecord','Open-MotWLog','Write-MotWLogEntry','Write-MotWLog','Get-MotWFile',
        'Get-MotWFailure','Invoke-MotWReviewedFile','Unblock-MotWFile')
    if ($Desktop) {
        $names += 'Get-MotWWorkerCode','Get-MotWBinary','Get-MotWIcon','Save-MotWIcon','Set-MotWShortcut','Install-MotWShortcut','Select-MotWFolder','Get-MotWWindow',
            'Show-MotWWindow','Initialize-MotWRow','Show-MotWReview','Invoke-MotWTask','Show-MotWTarget',
            'Show-MotWStatus','Show-MotWResult','Request-MotWConfirmation'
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
        Standard { 'Standard document / media'; '#126244'; '#DFF5EB' }
        Archive { 'Archive (Caution)'; '#7D4800'; '#FFF0CD' }
        default { 'High-Risk (Protected)'; '#9D2538'; '#FDE7EB' }
    }
    if ([Windows.SystemParameters]::HighContrast) {
        $tone = [Windows.SystemColors]::WindowTextBrush
        $tint = [Windows.SystemColors]::WindowBrush
    }
    $size = if ($Row.Bytes -ge 1MB) { '{0:N1} MB' -f ($Row.Bytes/1MB) }
        elseif ($Row.Bytes -ge 1KB) { '{0:N1} KB' -f ($Row.Bytes/1KB) } else { "$($Row.Bytes) B" }
    $failed = $Row.Status -like 'Failed -*'
    $Row | Add-Member -NotePropertyMembers @{
        Selected=(!$failed -and $Row.Risk -eq 'Standard'); Available=(!$failed); HasError=$failed; Badge=$badge; Tone=$tone; Tint=$tint; DisplaySize=$size
    }
    if (!$failed -and $Row.Risk -ne 'Standard') { $Row.Status = 'Protected' }
}

function Show-MotWStatus {
    param($Ui,[string]$Message,[switch]$IsError)
    $ink = if ($IsError) { 'ErrorInk' } else { 'Muted' }
    $Ui.Status.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty,$ink)
    $Ui.Status.FontWeight = if ($IsError) { 'SemiBold' } else { 'Normal' }
    $Ui.Status.Text = $Message
}

function Show-MotWResult {
    param($Ui,[object[]]$Records)
    $done = 0
    $hasErrors = $false
    foreach ($r in $Records) {
        $r.Selected = $false
        $r.Available = $false
        $r.HasError = $r.Status -like 'Failed -*' -or $r.Status -eq 'Changed - rescan' -or $r.Status -eq 'Skipped - log failed'
        if ($r.HasError) { $hasErrors = $true }
        if ($r.Status -eq 'Unblocked') { $done++ }
    }
    Show-MotWStatus $Ui "Unblocked $done of $($Records.Count) selected files. Review the status column before rescanning." -IsError:$hasErrors
    $Ui.Review.Items.Refresh()
}

function Show-MotWReview {
    param($Ui)
    $selected = @($Ui.Rows | Where-Object Selected)
    $protected = @($selected | Where-Object Risk -ne 'Standard')
    $Ui.Apply.Content = "Unblock Selected Files ($($selected.Count))"
    $Ui.Apply.IsEnabled = $selected.Count -gt 0 -and !$Ui.Job
    $Ui.Export.IsEnabled = $Ui.Rows.Count -gt 0 -and !$Ui.Job
    $Ui.Explore.IsEnabled = $Ui.Paths.Count -gt 0 -and !$Ui.Job
    $completed = @($Ui.Rows | Where-Object ReportType -eq 'Action').Count
    $label = if ($completed) { 'reviewed' } else { 'marked' }
    $Ui['Count'].Text = "$($Ui.Rows.Count) $label   /   $($selected.Count) selected"
    $Ui.Empty.Visibility = if ($Ui.Rows.Count) { 'Collapsed' } else { 'Visible' }
    if ($Ui.Blocked) {
        $Ui.Warning.SetResourceReference([Windows.Controls.Border]::BackgroundProperty,'ErrorSurface')
        $Ui.Notice.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty,'ErrorInk')
        $Ui.Notice.Text = $Ui.Blocked
        $Ui.Warning.Visibility = 'Visible'
        return
    }
    $Ui.Warning.SetResourceReference([Windows.Controls.Border]::BackgroundProperty,'Alert')
    $Ui.Notice.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty,'AlertInk')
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
    $Ui.Blocked = $null
    Show-MotWStatus $Ui "Scan up to $($Ui.Limit) files. Scanning does not change files."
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
        if (!$Ui.Paths.Count) { Show-MotWStatus $Ui 'Choose a file or folder first.' -IsError; return }
    }
    $ps = [PowerShell]::Create()
    try {
        [void]$ps.AddScript($Ui.Code).AddStatement()
        if ($Ui.Fixing) {
            Show-MotWStatus $Ui 'Checking the reviewed files and removing their marks...'
            [void]$ps.AddCommand('Unblock-MotWFile').AddParameter('Path',[string[]]$Selected.Path).
                AddParameter('Reviewed',$Selected).AddParameter('IncludeHighRisk',$true).AddParameter('Confirm',$false)
        } else {
            Show-MotWStatus $Ui 'Scanning for Zone.Identifier streams...'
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
        Show-MotWStatus $Ui "Could not start operation. $($_.Exception.Message)" -IsError
    }
}

function Request-MotWConfirmation {
    param($Owner,[string]$Question,[string]$Title)
    [Windows.MessageBox]::Show($Owner,$Question,$Title,'YesNo','Warning','No') -eq 'Yes'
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
                Show-MotWResult $ui $records
            } else {
                foreach ($r in $records) { Initialize-MotWRow $r }
                $ui.Rows = $records
                $ui.Review.ItemsSource = $records
                $ui.Empty.Text = 'No marked files found in the scanned items.'
                $errorsFound = @($records | Where-Object HasError).Count
                if ($errorsFound) {
                    Show-MotWStatus $ui "Scan complete. Cannot verify $errorsFound file(s). Review their status before rescanning." -IsError
                } else {
                    Show-MotWStatus $ui "Scan complete. Review every selected file. File type does not establish trust."
                }
            }
            if ($ui.Job.Streams.Warning.Count) { $ui.Status.Text += ' ' + ($ui.Job.Streams.Warning.Message -join ' ') }
            if ($ui.Log -and !$ui.Fixing) {
                try { Write-MotWLog $records $ui.Log }
                catch { Show-MotWStatus $ui ($ui.Status.Text + ' Scan log not saved. Export to a new CSV file.') -IsError }
                finally { $ui.Log = $null }
            }
        } catch {
            $message = $_.Exception.GetBaseException().Message
            if ($ui.Fixing) { $message += ' Rescan before retrying.' }
            else {
                $ui.Empty.Text = 'Choose another location and scan again.'
                if ($message -match 'Protected location|Scan limit|Linked files') {
                    $ui.Blocked = $message
                    $message = 'No files changed.'
                }
            }
            Show-MotWStatus $ui $message -IsError
        } finally {
            $ui.Job.Dispose()
            $ui.Job = $null
            $ui.Handle = $null
            $ui.Progress.Visibility = 'Collapsed'
            $ui.Targets.IsEnabled = $ui.Review.IsEnabled = $ui.Shortcut.IsEnabled = $window.AllowDrop = $true
            Show-MotWReview $ui
            if ($ui.Closing) { $window.Close() }
        }
    })
    $window.Add_Closing({
        if ($ui.Job) {
            $_.Cancel = $true
            $ui.Closing = $true
            Show-MotWStatus $ui 'Waiting for the current operation to finish before closing...'
        }
    })
    $ui.Target.Add_TextChanged({
        if (!$ui.Updating) {
            $ui.Paths = @($ui.Target.Text.Split('|') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $ui.Rows = @()
            $ui.Review.ItemsSource = $null
            $ui.Blocked = $null
            $ui.Empty.Text = 'Scan to review files marked by Windows.'
            Show-MotWStatus $ui 'Scan the new location to review marked files.'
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
        } catch { Show-MotWStatus $ui 'Folder picker unavailable. Enter an absolute path or drop a folder.' -IsError }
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
        if (!$r.Available -or $ui.Job) { return }
        $choice = [bool]$box.IsChecked
        if ($r.Risk -ne 'Standard') {
            if ($choice) {
                $reason = if ($r.Risk -eq 'Archive') { 'Extracted files may lose internet warnings.' } else { 'This file may run code.' }
                $question = "$($r.Path)`n`n$reason Select this file only if you trust it and its source."
                $choice = Request-MotWConfirmation $window $question 'Select protected file?'
            }
            $r.Status = if ($choice) { 'Review' } elseif ($ui.Protect.IsChecked) { 'Protected' } else { 'Marked' }
        }
        $r.Selected = $choice
        $box.SetCurrentValue([Windows.Controls.Primitives.ToggleButton]::IsCheckedProperty,$choice)
        $ui.Review.Items.Refresh()
        Show-MotWReview $ui
    })
    $ui.Apply.Add_Click({
        $selected = @($ui.Rows | Where-Object Selected)
        if (!$selected.Count) { return }
        $question = "Remove the Mark of the Web from $($selected.Count) selected file(s)?`n`nWindows may show fewer warnings. Continue only if you trust every selected file."
        if ($selected | Where-Object Risk -ne 'Standard') { $question += "`n`nIncludes protected files or archives." }
        if (Request-MotWConfirmation $window $question 'Confirm unblock') {
            Invoke-MotWTask $ui $selected
        } else {
            Show-MotWStatus $ui 'Cancelled. No files changed.'
        }
    })
    $ui.Export.Add_Click({
        $dialog = [Microsoft.Win32.SaveFileDialog]::new()
        $dialog.Filter = 'CSV log (*.csv)|*.csv'
        $kind = if ($ui.Rows | Where-Object ReportType -eq 'Action') { 'Results' } else { 'Scan' }
        $dialog.FileName = "MotW-$kind-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.csv'
        if ($dialog.ShowDialog($window)) {
            try { Write-MotWLog $ui.Rows $dialog.FileName; Show-MotWStatus $ui ('Audit saved to ' + $dialog.FileName) }
            catch { Show-MotWStatus $ui 'Could not save log. Choose a new writable CSV path.' -IsError }
        }
    })
    $ui.Shortcut.Add_Click({
        try { Show-MotWStatus $ui ('Desktop shortcut ready at ' + (Install-MotWShortcut -ErrorAction Stop)) }
        catch { Show-MotWStatus $ui $_.Exception.Message -IsError }
    })
    $ui.Explore.Add_Click({
        try {
            $item = Get-MotWTarget $ui.Paths[0]
            $dir = if ($item.PSIsContainer) { $item.FullName } else { $item.DirectoryName }
            Start-Process -FilePath (Get-MotWBinary Explorer) -ArgumentList ('"' + $dir + '"') -ErrorAction Stop
        } catch { Show-MotWStatus $ui $_.Exception.Message -IsError }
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
