@{
    RootModule = 'MotWRemover.psm1'
    ModuleVersion = '2.0.1'
    GUID = '8190cb26-dd8d-4ed9-ae55-e77b973b65e3'
    Author = 'CtrlAltDarren'
    CompanyName = 'CtrlAltDarren'
    Copyright = '(c) 2026 CtrlAltDarren. MIT License.'
    Description = 'Audit Mark of the Web (Zone.Identifier) and bulk unblock trusted PDF and Office downloads for Windows 11 File Explorer Preview Pane. Review source domains, protect scripts and archives, and export CSV logs with WPF or PowerShell.'
    PowerShellVersion = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport = @('Start-MotWRemover','Get-MotWFile','Unblock-MotWFile','Install-MotWShortcut')
    CmdletsToExport = @()
    VariablesToExport = @()
    AliasesToExport = @()
    PrivateData = @{
        PSData = @{
            Tags = @('Windows','Windows11','Windows10','FileExplorer','PreviewPane','PDF','Office','Unblock-File','MarkOfTheWeb','MotW','ZoneIdentifier','WPF','Sysadmin','Security','Audit')
            LicenseUri = 'https://github.com/CtrlAltDarren/MotW-Remover/blob/main/LICENSE'
            ProjectUri = 'https://github.com/CtrlAltDarren/MotW-Remover'
            ReleaseNotes = 'https://github.com/CtrlAltDarren/MotW-Remover/blob/main/CHANGELOG.md'
        }
    }
}
