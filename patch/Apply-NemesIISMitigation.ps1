<#
.SYNOPSIS
  Community stopgap ("virtual patch") for NemesIIS (CVE-2026-142748) and the related CVE-2026-105519 on IIS.
  NOT a replacement for Microsoft's Dec 8, 2026 .NET Framework update and Dec 10, 2026 out-of-band Windows update.

.DESCRIPTION
  Layers (each is reversible; see patch/README_PATCH.md for the source behind every setting):
    1. IIS Request Filtering (built into IIS, server level): deny cookieless-token and triple-dot URL sequences,
       optionally refuse high-bit (non-ASCII) characters, and cap maxUrl.
    2. IIS URL Rewrite global rules (only if the URL Rewrite module is installed): regex on the raw URL for the
       published request shapes; matching requests get 404 before ASP.NET compiles anything.
    3. Per-site web.config hardening: cookieless="UseCookies" for session state, forms auth and anonymous
       identification; httpRuntime maxUrlLength no higher than 260; optional AppContext switch to turn off legacy
       path handling (-DisableLegacyPathHandling, off by default: app-compatibility risk).
  Before changing anything it saves: an appcmd configuration backup, a copy of applicationHost.config, a copy of
  every touched web.config, and a manifest.json that Remove-NemesIISMitigation.ps1 uses to roll back.
  Supports -WhatIf and -Confirm. Prints no secrets. Runs on Windows PowerShell 4.0+ (Server 2012 R2 and later) (not yet run on 2012 R2).

.EXAMPLE
  .\Apply-NemesIISMitigation.ps1 -WhatIf
  .\Apply-NemesIISMitigation.ps1
  .\Apply-NemesIISMitigation.ps1 -Site 'Default Web Site' -AllowNonAsciiPath -SkipRewrite
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string[]]$Site,                       # default: all sites
    [string]$BackupRoot = (Join-Path $env:ProgramData 'NemesIISMitigation\backups'),
    [int]$MaxUrl = 260,
    [switch]$AllowNonAsciiPath,            # keep high-bit characters allowed (international URLs)
    [switch]$AllowCookieless,              # skip cookieless blocks (only if an app truly uses cookieless sessions)
    [switch]$SkipRequestFiltering,
    [switch]$SkipRewrite,
    [switch]$SkipWebConfig,
    [switch]$DisableLegacyPathHandling     # EXPERIMENTAL for your apps: test before production
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$RuleTag = 'NemesIIS-'
$Patterns = [ordered]@{
    'cookieless_token'   = '/\([A-Za-z]\([^)/]*\)\)'
    'triple_dot_segment' = '(^|[/\\])(\.|%2e){3,}([/\\?]|$)'
    'dangerous_unicode'  = '%e2%80%a8|%e2%80%a9|%e2%80%9c|%e2%80%9d|%ef%bc%82|\u2028|\u2029|\u201c|\u201d|\uff02'
    'winsxs_path'        = 'winsxs|aspnet_webadmin'
    'nonascii_path'      = '%[89a-f][0-9a-f]|[^\x00-\x7f]'
}
$PathOnly = @('triple_dot_segment','winsxs_path','nonascii_path')
$DenySequences = @('...')
# IIS treats denyUrlSequences as case-insensitive unique keys, so one case per token is enough (verified on windows-2022 CI).
if (-not $AllowCookieless) { $DenySequences += @('(X(','(S(','(A(','(F(') }

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
if ($env:OS -ne 'Windows_NT') { throw 'This script must run on Windows with IIS.' }
if (-not (Test-Admin)) { throw 'Run from an elevated (Administrator) PowerShell.' }
$inetsrv = Join-Path $env:windir 'System32\inetsrv'
$appcmd = Join-Path $inetsrv 'appcmd.exe'
$mwa = Join-Path $inetsrv 'Microsoft.Web.Administration.dll'
if (-not (Test-Path $appcmd) -or -not (Test-Path $mwa)) { throw 'IIS management components not found (appcmd.exe / Microsoft.Web.Administration.dll).' }
[void][Reflection.Assembly]::LoadFrom($mwa)
$sm = New-Object Microsoft.Web.Administration.ServerManager
$rewriteInstalled = Test-Path (Join-Path $inetsrv 'rewrite.dll')

$targetSites = @($sm.Sites | Where-Object { -not $Site -or $Site -contains $_.Name })
if ($Site -and $targetSites.Count -ne $Site.Count) { throw ('Site(s) not found: ' + (($Site | Where-Object { $n = $_; -not ($targetSites | Where-Object { $_.Name -eq $n }) }) -join ', ')) }

Write-Output '== NemesIIS community mitigation (stopgap, not a patch) =='
Write-Output ('Sites: ' + (($targetSites | ForEach-Object { $_.Name }) -join ', '))
Write-Output ('Layer 1 Request Filtering : ' + $(if ($SkipRequestFiltering) { 'skip' } else { 'deny ' + ($DenySequences -join ' ') + '; maxUrl=' + $MaxUrl + '; allowHighBitCharacters=' + [bool]$AllowNonAsciiPath }))
Write-Output ('Layer 2 URL Rewrite       : ' + $(if ($SkipRewrite) { 'skip' } elseif (-not $rewriteInstalled) { 'URL Rewrite module NOT installed - skipped (install URL Rewrite 2.1 from Microsoft to enable)' } else { (($Patterns.Keys | Where-Object { -not (($_ -eq 'nonascii_path' -and $AllowNonAsciiPath) -or ($_ -eq 'cookieless_token' -and $AllowCookieless)) }) -join ', ') }))
Write-Output ('Layer 3 web.config        : ' + $(if ($SkipWebConfig) { 'skip' } else { 'cookieless=UseCookies; maxUrlLength<=260' + $(if ($DisableLegacyPathHandling) { '; UseLegacyPathHandling=false (EXPERIMENTAL)' } else { '' }) }))

if (-not $PSCmdlet.ShouldProcess(('IIS configuration on ' + $env:COMPUTERNAME), 'Back up, then apply NemesIIS mitigation')) { Write-Output 'WhatIf/declined: no changes made.'; return }

# ---------- Backup ----------
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$bdir = Join-Path $BackupRoot $stamp
New-Item -ItemType Directory -Path $bdir -Force | Out-Null
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
foreach ($p in @('BUILTIN\Administrators','NT AUTHORITY\SYSTEM')) { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($p,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))) }
Set-Acl -Path $bdir -AclObject $acl
$appcmdBackup = 'NemesIIS-' + $stamp
& $appcmd add backup $appcmdBackup | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'appcmd add backup failed; nothing changed.' }
$ahc = Join-Path $inetsrv 'config\applicationHost.config'
Copy-Item $ahc (Join-Path $bdir 'applicationHost.config') -Force
$manifest = [ordered]@{ created = (Get-Date).ToUniversalTime().ToString('o'); computer = $env:COMPUTERNAME; appcmdBackup = $appcmdBackup; applicationHost = (Get-FileHash $ahc -Algorithm SHA256).Hash; webConfigs = @() }
$i = 0
foreach ($s in $targetSites) {
    $root = [Environment]::ExpandEnvironmentVariables($s.Applications['/'].VirtualDirectories['/'].PhysicalPath)
    $wc = Join-Path $root 'web.config'
    $entry = [ordered]@{ site = $s.Name; path = $wc; existed = (Test-Path $wc); copy = $null; sha256 = $null }
    if ($entry.existed) { $i++; $entry.copy = ('web.config.{0}' -f $i); Copy-Item $wc (Join-Path $bdir $entry.copy) -Force; $entry.sha256 = (Get-FileHash $wc -Algorithm SHA256).Hash }
    $manifest.webConfigs += New-Object PSObject -Property $entry
}
$manifest | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $bdir 'manifest.json') -Encoding UTF8
Write-Output ('Backup saved: ' + $bdir + ' (appcmd backup ' + $appcmdBackup + ')')

try {
# ---------- Layer 1: Request Filtering ----------
if (-not $SkipRequestFiltering) {
    $cfg = $sm.GetApplicationHostConfiguration()
    $rf = $cfg.GetSection('system.webServer/security/requestFiltering')
    if (-not $AllowNonAsciiPath) { $rf['allowHighBitCharacters'] = $false }
    $lim = $rf.GetChildElement('requestLimits')
    if ([int64]$lim['maxUrl'] -gt $MaxUrl) { $lim['maxUrl'] = [int64]$MaxUrl }
    $deny = $rf.GetCollection('denyUrlSequences')
    foreach ($seq in $DenySequences) {
        if (-not ($deny | Where-Object { $_['sequence'] -ieq $seq })) { $e = $deny.CreateElement('add'); $e['sequence'] = $seq; [void]$deny.Add($e) }
    }
}
# ---------- Layer 2: URL Rewrite global rules ----------
if (-not $SkipRewrite -and $rewriteInstalled) {
    $cfg = $sm.GetApplicationHostConfiguration()
    $rules = $cfg.GetSection('system.webServer/rewrite/globalRules').GetCollection()
    foreach ($k in $Patterns.Keys) {
        if ($k -eq 'nonascii_path' -and $AllowNonAsciiPath) { continue }
        if ($k -eq 'cookieless_token' -and $AllowCookieless) { continue }
        $name = $RuleTag + $k
        $old = $rules | Where-Object { $_['name'] -eq $name }
        if ($old) { $rules.Remove($old) }
        $r = $rules.CreateElement('rule'); $r['name'] = $name; $r['stopProcessing'] = $true; $r['patternSyntax'] = 'ECMAScript'
        $r.GetChildElement('match')['url'] = '.*'
        $conds = $r.GetChildElement('conditions').GetCollection()
        $c = $conds.CreateElement('add')
        if ($PathOnly -contains $k) { $c['input'] = '{UNENCODED_URL}'; $c['pattern'] = '^[^?]*(' + $Patterns[$k] + ')' } else { $c['input'] = '{UNENCODED_URL}'; $c['pattern'] = $Patterns[$k] }
        $c['ignoreCase'] = $true
        [void]$conds.Add($c)
        $a = $r.GetChildElement('action'); $a['type'] = 'CustomResponse'; $a['statusCode'] = 404; $a['statusReason'] = 'Not Found'; $a['statusDescription'] = 'Blocked by NemesIIS community mitigation'
        [void]$rules.AddAt(0, $r)
    }
    # The ASP.NET ISAPI filter (aspnet_filter.dll) strips cookieless tokens such as /(X(..))/ from the URL BEFORE Request
    # Filtering and URL Rewrite see it, and passes the token on in the AspFilterSessionId request header (found in our
    # windows-2022/2025 CI runs: URL-based cookieless rules never fired). So block on that header instead.
    if (-not $AllowCookieless) {
        $name = $RuleTag + 'cookieless_header'
        $old = $rules | Where-Object { $_['name'] -eq $name }
        if ($old) { $rules.Remove($old) }
        $r = $rules.CreateElement('rule'); $r['name'] = $name; $r['stopProcessing'] = $true; $r['patternSyntax'] = 'ECMAScript'
        $r.GetChildElement('match')['url'] = '.*'
        $conds = $r.GetChildElement('conditions').GetCollection()
        $c = $conds.CreateElement('add'); $c['input'] = '{HTTP_ASPFILTERSESSIONID}'; $c['pattern'] = '.+'; [void]$conds.Add($c)
        $a = $r.GetChildElement('action'); $a['type'] = 'CustomResponse'; $a['statusCode'] = 404; $a['statusReason'] = 'Not Found'; $a['statusDescription'] = 'Blocked by NemesIIS community mitigation'
        [void]$rules.AddAt(0, $r)
    }
}
# ---------- Layer 3: per-site web.config ----------
if (-not $SkipWebConfig) {
    foreach ($s in $targetSites) {
        $wcfg = $sm.GetWebConfiguration($s.Name)
        $ss = $wcfg.GetSection('system.web/sessionState'); $ss['cookieless'] = 'UseCookies'
        $fa = $wcfg.GetSection('system.web/authentication').GetChildElement('forms'); $fa['cookieless'] = 'UseCookies'
        $ai = $wcfg.GetSection('system.web/anonymousIdentification'); $ai['cookieless'] = 'UseCookies'
        $hr = $wcfg.GetSection('system.web/httpRuntime'); if ([int]$hr['maxUrlLength'] -gt 260) { $hr['maxUrlLength'] = 260 }
        if ($DisableLegacyPathHandling) {
            $as = $wcfg.GetSection('appSettings').GetCollection()
            $key = 'AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling'
            $old = $as | Where-Object { $_['key'] -eq $key }
            if ($old) { $old['value'] = 'false' } else { $e = $as.CreateElement('add'); $e['key'] = $key; $e['value'] = 'false'; [void]$as.Add($e) }
        }
    }
}
$sm.CommitChanges()
} catch {
    Write-Error ('Mitigation NOT applied (no changes were committed): ' + $_.Exception.Message + ' Backup kept at ' + $bdir)
    exit 1
}
Write-Output 'Applied. Test your sites now. Roll back with: .\Remove-NemesIISMitigation.ps1 -BackupPath "<backup folder above>"'
Write-Output 'REMINDER: this is a stopgap. Install the Dec 8 .NET Framework update and Dec 10 Windows OOB update, restart, and rotate machine keys.'
