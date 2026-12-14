<#
.SYNOPSIS  Roll back Apply-NemesIISMitigation.ps1 using the backup it made.
.DESCRIPTION
  Restores applicationHost.config through "appcmd restore backup" (falls back to the file copy), then puts every
  site web.config back exactly as it was (deletes web.config files the mitigation created). Verifies SHA-256 hashes
  against the manifest. Supports -WhatIf. Prints no secrets.
.EXAMPLE  .\Remove-NemesIISMitigation.ps1 -BackupPath C:\ProgramData\NemesIISMitigation\backups\20261214-090000
.EXAMPLE  .\Remove-NemesIISMitigation.ps1 -Latest
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'Path')]
param(
    [Parameter(ParameterSetName = 'Path', Mandatory = $true)][string]$BackupPath,
    [Parameter(ParameterSetName = 'Latest', Mandatory = $true)][switch]$Latest,
    [string]$BackupRoot = (Join-Path $env:ProgramData 'NemesIISMitigation\backups')
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'This script must run on Windows with IIS.' }
if ($Latest) { $BackupPath = (Get-ChildItem $BackupRoot -Directory | Sort-Object Name -Descending | Select-Object -First 1).FullName }
$mf = Join-Path $BackupPath 'manifest.json'
if (-not (Test-Path $mf)) { throw ('No manifest.json in ' + $BackupPath) }
$m = Get-Content $mf -Raw | ConvertFrom-Json
$inetsrv = Join-Path $env:windir 'System32\inetsrv'
$appcmd = Join-Path $inetsrv 'appcmd.exe'
$ahc = Join-Path $inetsrv 'config\applicationHost.config'
Write-Output ('Rolling back from ' + $BackupPath + ' (created ' + $m.created + ' on ' + $m.computer + ')')
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Restore IIS configuration from NemesIIS mitigation backup')) { Write-Output 'WhatIf/declined: no changes made.'; return }
& $appcmd restore backup $m.appcmdBackup | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Warning 'appcmd restore failed; restoring applicationHost.config from file copy.'; Copy-Item (Join-Path $BackupPath 'applicationHost.config') $ahc -Force }
$ok = $true
if ((Get-FileHash $ahc -Algorithm SHA256).Hash -ne $m.applicationHost) {
    Copy-Item (Join-Path $BackupPath 'applicationHost.config') $ahc -Force
    if ((Get-FileHash $ahc -Algorithm SHA256).Hash -ne $m.applicationHost) { Write-Warning 'applicationHost.config hash does not match the backup.'; $ok = $false }
}
foreach ($w in @($m.webConfigs)) {
    if ($w.existed) {
        Copy-Item (Join-Path $BackupPath $w.copy) $w.path -Force
        if ((Get-FileHash $w.path -Algorithm SHA256).Hash -ne $w.sha256) { Write-Warning ('Hash mismatch after restore: ' + $w.path); $ok = $false }
    } elseif (Test-Path $w.path) { Remove-Item $w.path -Force }
}
if ($ok) { Write-Output 'Rollback complete; all hashes match the pre-mitigation state.' } else { Write-Output 'Rollback finished WITH WARNINGS (see above).'; exit 2 }
