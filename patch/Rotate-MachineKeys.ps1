<#
.SYNOPSIS  Rotate ASP.NET machine keys for IIS sites after NemesIIS (CVE-2026-142748) exposure. Never prints secrets.
.DESCRIPTION
  For each target site: backs up the site web.config ENCRYPTED with Windows DPAPI (LocalMachine scope) into a folder
  only Administrators and SYSTEM can read, generates new keys with a cryptographic RNG (64-byte HMACSHA256 validation
  key, 32-byte AES decryption key), writes an explicit <machineKey> to the site web.config, and prints only short
  SHA-256 fingerprints of old and new values. Microsoft, CISA, Sophos and Huntress all advise rotating keys on any
  exposed server, after patching. Rotation signs out users and invalidates existing ViewState/forms tickets: plan it.
  Web farms: every server in the farm must get the SAME new key (use -KeyFile to share one generated set securely).
  -Restore puts back a DPAPI backup (same machine only). Supports -WhatIf.
.EXAMPLE  .\Rotate-MachineKeys.ps1 -Site 'Default Web Site' -WhatIf
.EXAMPLE  .\Rotate-MachineKeys.ps1 -All
.EXAMPLE  .\Rotate-MachineKeys.ps1 -Restore C:\ProgramData\NemesIISMitigation\keybackups\20261214-090000
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'Sites')]
param(
    [Parameter(ParameterSetName = 'Sites')][string[]]$Site,
    [Parameter(ParameterSetName = 'Sites')][switch]$All,
    [Parameter(ParameterSetName = 'Sites')][string]$KeyFile,     # optional DPAPI-protected key set to reuse across a farm (created if missing)
    [Parameter(ParameterSetName = 'Restore', Mandatory = $true)][string]$Restore,
    [string]$BackupRoot = (Join-Path $env:ProgramData 'NemesIISMitigation\keybackups')
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'This script must run on Windows with IIS.' }
Add-Type -AssemblyName System.Security
function ToHex([byte[]]$b) { ($b | ForEach-Object { $_.ToString('X2') }) -join '' }
function Fp([string]$s) { if (-not $s) { return '(none)' }; $h = [Security.Cryptography.SHA256]::Create(); try { (ToHex $h.ComputeHash([Text.Encoding]::UTF8.GetBytes($s))).Substring(0,12) } finally { $h.Dispose() } }
function Protect([byte[]]$b) { [Security.Cryptography.ProtectedData]::Protect($b, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine) }
function Unprotect([byte[]]$b) { [Security.Cryptography.ProtectedData]::Unprotect($b, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine) }
function Initialize-SecureDir([string]$p) {
    New-Item -ItemType Directory -Path $p -Force | Out-Null
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($id in @('BUILTIN\Administrators','NT AUTHORITY\SYSTEM')) { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($id,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))) }
    Set-Acl -Path $p -AclObject $acl
}
$inetsrv = Join-Path $env:windir 'System32\inetsrv'
[void][Reflection.Assembly]::LoadFrom((Join-Path $inetsrv 'Microsoft.Web.Administration.dll'))
$sm = New-Object Microsoft.Web.Administration.ServerManager

if ($PSCmdlet.ParameterSetName -eq 'Restore') {
    $idx = Get-Content (Join-Path $Restore 'index.json') -Raw | ConvertFrom-Json
    foreach ($e in @($idx)) {
        if ($PSCmdlet.ShouldProcess($e.path, 'Restore web.config from DPAPI backup')) {
            if ($e.existed) { [IO.File]::WriteAllBytes($e.path, (Unprotect ([IO.File]::ReadAllBytes((Join-Path $Restore $e.blob))))) } elseif (Test-Path $e.path) { Remove-Item $e.path -Force }
            Write-Output ('Restored ' + $e.site)
        }
    }
    return
}
if (-not $All -and -not $Site) { throw 'Specify -Site <name[]> or -All.' }
$targets = @($sm.Sites | Where-Object { $All -or $Site -contains $_.Name })
if ($targets.Count -eq 0) { throw 'No matching sites.' }

$rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
function Get-RandomKeySet { $v = New-Object byte[] 64; $d = New-Object byte[] 32; $rng.GetBytes($v); $rng.GetBytes($d); @{ v = (ToHex $v); d = (ToHex $d) } }
$shared = $null
if ($KeyFile) {
    if (Test-Path $KeyFile) { $parts = [Text.Encoding]::UTF8.GetString((Unprotect ([IO.File]::ReadAllBytes($KeyFile)))).Split('|'); $shared = @{ v = $parts[0]; d = $parts[1] } }
    elseif ($PSCmdlet.ShouldProcess($KeyFile, 'Create DPAPI-protected shared key file')) { $shared = Get-RandomKeySet; [IO.File]::WriteAllBytes($KeyFile, (Protect ([Text.Encoding]::UTF8.GetBytes($shared.v + '|' + $shared.d)))) }
}
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$bdir = Join-Path $BackupRoot $stamp
$index = @()
$n = 0
foreach ($s in $targets) {
    $root = [Environment]::ExpandEnvironmentVariables($s.Applications['/'].VirtualDirectories['/'].PhysicalPath)
    $wc = Join-Path $root 'web.config'
    $wcfg = $sm.GetWebConfiguration($s.Name)
    $mk = $wcfg.GetSection('system.web/machineKey')
    $oldV = [string]$mk['validationKey']; $oldD = [string]$mk['decryptionKey']
    if (-not $PSCmdlet.ShouldProcess($s.Name, 'Back up (DPAPI) and rotate machine keys')) { Write-Output ('WhatIf: would rotate ' + $s.Name + ' (current fp v=' + (Fp $oldV) + ' d=' + (Fp $oldD) + ')'); continue }
    if ($n -eq 0) { Initialize-SecureDir $bdir }
    $n++
    $e = [ordered]@{ site = $s.Name; path = $wc; existed = (Test-Path $wc); blob = $null }
    if ($e.existed) { $e.blob = ('site{0}.dpapi' -f $n); [IO.File]::WriteAllBytes((Join-Path $bdir $e.blob), (Protect ([IO.File]::ReadAllBytes($wc)))) }
    $index += New-Object PSObject -Property $e
    $k = if ($shared) { $shared } else { Get-RandomKeySet }
    $mk['validationKey'] = $k.v; $mk['decryptionKey'] = $k.d; $mk['validation'] = 'HMACSHA256'; $mk['decryption'] = 'AES'
    $sm.CommitChanges()
    Write-Output ('Rotated {0}: validation fp {1} -> {2}; decryption fp {3} -> {4}' -f $s.Name, (Fp $oldV), (Fp $k.v), (Fp $oldD), (Fp $k.d))
    $k = $null
}
if ($n -gt 0) { $index | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $bdir 'index.json') -Encoding UTF8; Write-Output ('Encrypted backups: ' + $bdir + ' (restore with -Restore; same machine only)') }
$rng.Dispose()
Write-Output 'Next: recycle the app pools (or iisreset), confirm the sites work, and keep hunting for web shells; a stolen key used BEFORE rotation may have planted persistence.'
