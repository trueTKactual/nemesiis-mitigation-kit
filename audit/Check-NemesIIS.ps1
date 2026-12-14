<#
.SYNOPSIS
    Read-only NemesIIS (CVE-2026-142748) exposure and compromise audit for a Windows IIS server.

.DESCRIPTION
    Checks, without changing anything on the server:
      1. OS version (flags Windows Server 2012 / 2012 R2 as UNPATCHABLE - Microsoft ships no NemesIIS fix for them).
      2. System.Web.dll file versions (Framework, Framework64 and GAC copies) against the first fixed builds from
         Microsoft's CVE-2026-142748 update matrix (Dec 8, 2026 .NET Framework updates).
      3. Pending reboot, and whether System.Web.dll changed after the last boot (update installed but not in effect),
         plus the System.Web version actually loaded inside running w3wp.exe processes.
      4. Per-application exposure factors: targetFramework / legacy path handling, urlLinePragmas, .NET CLR v2.0 pools,
         app-pool identity (LocalSystem / custom accounts), IIS on a domain controller.
      5. Machine keys: explicit (hardcoded) keys in machine.config / web.config vs auto-generated (AutoGenKeys).
         Key VALUES ARE NEVER PRINTED; only an 8-character SHA-256 fingerprint so you can spot the same key on many servers.
      6. Signs of compromise from published indicators (Sophos, Huntress, Microsoft, Infrawatch, SOCRadar, Acronis,
         Threatray, Elastic): read-back output files, loader folders, Weaxor/.sorry artifacts, web shells, masquerading
         scheduled tasks, IFEO backup-agent sabotage, malicious IIS modules, ASP.NET exception events, IIS log request shapes,
         Temporary ASP.NET Files compile records with the Unicode breakout, and optional SHA-256 matching.

    The script writes ONE file: the JSON report (use -NoReport to skip it). It never modifies configuration, services,
    tasks, registry, keys or files. Run it in an elevated PowerShell 5.1+ session for complete results.

.PARAMETER OutputPath   Where to write the JSON report. Default: %TEMP%\NemesIIS-Audit-<host>-<time>.json
.PARAMETER IisLogDays   How many days of IIS logs / events to scan. Default 14.
.PARAMETER MaxLogMBPerFile  Skip IIS log files larger than this (MB). Default 512.
.PARAMETER IocCsv       Path to nemesiis_iocs_curated.csv for SHA-256 matching of suspicious files. Default: kit copy if present.
.PARAMETER SkipLogScan / SkipFileHunt / NoReport

.NOTES
    Kit: NemesIIS countermeasure kit (Researchy, 2026-12-14). Defensive use only.
    Fixed-build table cross-checked against Microsoft Learn (Dec 2026 .NET Framework cumulative update), Rapid7 and Helios.
    Exit codes: 0 = no High/Critical findings, 1 = High findings, 2 = Critical findings.
#>
[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path $env:TEMP ("NemesIIS-Audit-{0}-{1}.json" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))),
    [int]$IisLogDays = 14,
    [int]$MaxLogMBPerFile = 512,
    [string]$IocCsv = (Join-Path $PSScriptRoot '..\detections\iocs\nemesiis_iocs_curated.csv'),
    [switch]$SkipLogScan,
    [switch]$SkipFileHunt,
    [switch]$NoReport
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'
$PatchDate = Get-Date '2026-12-08'
$Findings = New-Object System.Collections.Generic.List[object]
$SuspectFiles = New-Object System.Collections.Generic.List[string]

function Add-Finding {
    param([string]$Area, [ValidateSet('Critical','High','Medium','Info','OK')][string]$Severity, [string]$Check, [string]$Detail)
    $Findings.Add([pscustomobject]@{ Area = $Area; Severity = $Severity; Check = $Check; Detail = $Detail })
}
function Get-Fingerprint([string]$Secret) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Secret)) | ForEach-Object { $_.ToString('x2') }) -join '' | ForEach-Object { $_.Substring(0, 8) } }
    finally { $sha.Dispose() }
}
function Test-IsAdmin {
    try { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { $false }
}
function Get-ItemListSafe([string]$Path, [string]$Filter = '*', [switch]$Recurse, [switch]$Directory) {
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    $p = @{ LiteralPath = $Path; Filter = $Filter; Force = $true; ErrorAction = 'SilentlyContinue' }
    if ($Recurse) { $p.Recurse = $true }
    if ($Directory) { $p.Directory = $true }
    @(Get-ChildItem @p)
}

Write-Host ('NemesIIS (CVE-2026-142748) read-only audit - {0} - {1}' -f $env:COMPUTERNAME, (Get-Date))
if (-not (Test-IsAdmin)) { Add-Finding 'Run' 'Medium' 'Elevation' 'Not running elevated: some registry, task, process-module and log checks may be incomplete.' }

# ---------------------------------------------------------------- 1. OS
$os = $null; $cs = $null; $w3svc = $null; $ndp = $null
$os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
$cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
$osBuild = 0; $lastBoot = $null
if ($os) {
    $osBuild = [int]$os.BuildNumber; $lastBoot = $os.LastBootUpTime
    Add-Finding 'OS' 'Info' 'Operating system' ('{0} (version {1}, build {2}); last boot {3}' -f $os.Caption, $os.Version, $os.BuildNumber, $lastBoot)
    if ($os.Version -like '6.2.*' -or $os.Version -like '6.3.*') {
        Add-Finding 'OS' 'Critical' 'Unpatchable OS' 'Windows Server 2012 / 2012 R2 (or Windows 8.x): Microsoft ships NO NemesIIS fix. Isolate from the internet now (VPN-only or offline), rebuild from a known-good backup if exposed after Dec 8, 2026, and migrate to a supported Windows Server.'
    } elseif ($osBuild -lt 14393) {
        Add-Finding 'OS' 'Critical' 'Unsupported OS' 'Windows build older than 14393 (Server 2016 / Win10 1607): not in Microsoft''s CVE-2026-142748 update matrix. Treat as vulnerable.'
    }
}
if ($cs -and $cs.DomainRole -ge 4) { Add-Finding 'OS' 'Critical' 'IIS host is a domain controller' 'Code running under an app pool on a DC can act as the DC computer account (directory replication rights). Move IIS off domain controllers (Acronis TRU).' }

# ---------------------------------------------------------------- 2. IIS / ASP.NET presence
$w3svc = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
if (-not $w3svc) { Add-Finding 'IIS' 'Info' 'IIS (W3SVC)' 'W3SVC service not found - IIS is not installed; NemesIIS is reachable only through IIS-hosted ASP.NET.' }
else { Add-Finding 'IIS' 'Info' 'IIS (W3SVC)' ('W3SVC present, status {0}, start type {1}' -f $w3svc.Status, $w3svc.StartType) }
$ndp = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
if ($ndp) { Add-Finding 'NET' 'Info' '.NET Framework 4.x' ('Release {0}, version {1}' -f $ndp.Release, $ndp.Version) }

# ---------------------------------------------------------------- 3. System.Web.dll versions vs first fixed builds
function Get-FixedVersion([System.Diagnostics.FileVersionInfo]$vi) {
    # Returns a [version] for the first fixed build of this branch, or $null if unknown.
    $maj = $vi.FileMajorPart; $min = $vi.FileMinorPart; $bld = $vi.FileBuildPart
    if ($maj -eq 2 -and $min -eq 0 -and $bld -eq 50727) {
        if ($osBuild -eq 14393) { return [version]'2.0.50727.8990' }
        if ($osBuild -eq 17763) { return [version]'2.0.50727.9077' }
        return [version]'2.0.50727.9192'
    }
    if ($maj -eq 4 -and $min -eq 8 -and $bld -ge 10000) { return [version]'4.8.10011.0' }   # Windows 11 26H2 (4.8.1)
    if ($maj -eq 4 -and $min -eq 8 -and $bld -ge 9000)  { return [version]'4.8.9366.0' }    # 4.8.1
    if ($maj -eq 4 -and $min -eq 8)                     { return [version]'4.8.4813.0' }    # 4.8
    if ($maj -eq 4 -and $min -eq 7)                     { return [version]'4.7.4152.0' }    # 4.6.2 - 4.7.2
    return $null
}
$webDlls = @(
    "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll",
    "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\System.Web.dll",
    "$env:WINDIR\Microsoft.NET\assembly\GAC_64\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll",
    "$env:WINDIR\Microsoft.NET\assembly\GAC_32\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll",
    "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll",
    "$env:WINDIR\Microsoft.NET\Framework\v2.0.50727\System.Web.dll"
)
$anyVulnerableDll = $false; $newestDllWrite = $null
foreach ($dll in $webDlls) {
    if (-not (Test-Path -LiteralPath $dll)) { continue }
    $item = Get-Item -LiteralPath $dll -ErrorAction SilentlyContinue
    $vi = $item.VersionInfo
    $have = New-Object System.Version($vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart)
    if (-not $newestDllWrite -or $item.LastWriteTime -gt $newestDllWrite) { $newestDllWrite = $item.LastWriteTime }
    $fixed = Get-FixedVersion $vi
    if ($os -and ($os.Version -like '6.2.*' -or $os.Version -like '6.3.*')) {
        Add-Finding 'Patch' 'Critical' 'System.Web.dll' ('{0} = {1}: no fix exists for this OS.' -f $dll, $have); $anyVulnerableDll = $true
    } elseif ($null -eq $fixed) {
        Add-Finding 'Patch' 'High' 'System.Web.dll' ('{0} = {1}: branch not in Microsoft''s fixed-build table; verify manually.' -f $dll, $have); $anyVulnerableDll = $true
    } elseif ($have -lt $fixed) {
        Add-Finding 'Patch' 'Critical' 'System.Web.dll' ('{0} = {1} is BELOW first fixed build {2}: install the Dec 8, 2026 .NET Framework update, then reboot.' -f $dll, $have, $fixed); $anyVulnerableDll = $true
    } else {
        Add-Finding 'Patch' 'OK' 'System.Web.dll' ('{0} = {1} (fixed from {2}).' -f $dll, $have, $fixed)
    }
}
$kbs = @('KB5137299','KB5137297','KB5137282','KB5137287','KB5137284','KB5137288','KB5137285','KB5137290','KB5137289','KB5134786','KB5137295','KB5138063')
$hot = @(Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $kbs -contains $_.HotFixID })
if ($hot.Count -gt 0) { Add-Finding 'Patch' 'Info' 'Dec 8, 2026 .NET KBs listed by Get-HotFix' (($hot | ForEach-Object { '{0} ({1})' -f $_.HotFixID, $_.InstalledOn }) -join ', ') }
else { Add-Finding 'Patch' 'Info' 'Dec 8, 2026 .NET KBs listed by Get-HotFix' 'None listed. Not conclusive: .NET updates often do not appear in Get-HotFix; the System.Web.dll versions above are authoritative.' }

# ---------------------------------------------------------------- 4. Reboot state and in-memory version
$pending = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'CBS RebootPending' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'WindowsUpdate RebootRequired' }
$pfro = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue)
if ($pfro) { $pending += 'PendingFileRenameOperations' }
if ($pending.Count -gt 0) { Add-Finding 'Reboot' 'High' 'Pending reboot' ('Reboot pending ({0}). A NemesIIS fix is NOT in effect until the server itself reboots (recycling IIS/app pools is not enough).' -f ($pending -join ', ')) }
else { Add-Finding 'Reboot' 'OK' 'Pending reboot' 'No pending-reboot markers found.' }
if ($lastBoot -and $newestDllWrite -and $newestDllWrite -gt $lastBoot) { Add-Finding 'Reboot' 'High' 'System.Web.dll newer than last boot' ('System.Web.dll last written {0}, after last boot {1}: running IIS workers may still hold the old code.' -f $newestDllWrite, $lastBoot) }
$w3 = @(Get-Process -Name w3wp -ErrorAction SilentlyContinue)
foreach ($p in $w3) {
    try {
        $mods = @($p.Modules | Where-Object { $_.ModuleName -match '^System\.Web(\.ni)?\.dll$' })
        foreach ($m in $mods) {
            $mv = $m.FileVersionInfo
            $fx = Get-FixedVersion $mv
            $hv = New-Object System.Version($mv.FileMajorPart, $mv.FileMinorPart, $mv.FileBuildPart, $mv.FilePrivatePart)
            if ($m.ModuleName -eq 'System.Web.dll' -and $fx -and $hv -lt $fx) { Add-Finding 'Reboot' 'Critical' 'Vulnerable System.Web loaded in w3wp' ('PID {0} has {1} {2} loaded (< {3}). Reboot the server.' -f $p.Id, $m.FileName, $hv, $fx) }
            else { Add-Finding 'Reboot' 'Info' 'System.Web loaded in w3wp' ('PID {0}: {1} {2}' -f $p.Id, $m.FileName, $hv) }
        }
    } catch { Add-Finding 'Reboot' 'Info' 'w3wp module check' ('PID {0}: cannot read modules ({1}).' -f $p.Id, $_.Exception.Message) }
}

# ---------------------------------------------------------------- 5. IIS configuration, exposure factors, machine keys
$ahcPath = "$env:WINDIR\System32\inetsrv\config\applicationHost.config"
$apps = New-Object System.Collections.Generic.List[object]
$logDir = "$env:SystemDrive\inetpub\logs\LogFiles"
$ahc = $null
if (Test-Path -LiteralPath $ahcPath) {
    try { [xml]$ahc = Get-Content -LiteralPath $ahcPath -Raw -ErrorAction Stop } catch { Add-Finding 'IIS' 'Medium' 'applicationHost.config' ('Cannot read: {0}' -f $_.Exception.Message) }
}
if ($ahc) {
    $pools = @{}
    foreach ($ap in @($ahc.configuration.'system.applicationHost'.applicationPools.add)) {
        if (-not $ap) { continue }
        $clr = $ap.GetAttribute('managedRuntimeVersion'); if (-not $ap.HasAttribute('managedRuntimeVersion')) { $clr = 'v4.0' }
        $idt = 'ApplicationPoolIdentity'; $user = ''
        if ($ap.processModel) { if ($ap.processModel.GetAttribute('identityType')) { $idt = $ap.processModel.GetAttribute('identityType') }; $user = $ap.processModel.GetAttribute('userName') }
        $pools[$ap.name] = [pscustomobject]@{ Clr = $clr; Identity = $idt; User = $user }
        if ($idt -eq 'LocalSystem') { Add-Finding 'Exposure' 'High' 'App pool runs as LocalSystem' ('Pool "{0}": exploitation gives SYSTEM immediately. Use ApplicationPoolIdentity.' -f $ap.name) }
        elseif ($idt -eq 'SpecificUser') { Add-Finding 'Exposure' 'Medium' 'App pool runs as a custom account' ('Pool "{0}" runs as "{1}": confirm it is not a local or domain admin (Acronis saw EDR removal under admin pools).' -f $ap.name, $user) }
    }
    $sd = $ahc.configuration.'system.applicationHost'.sites.siteDefaults
    if ($sd -and $sd.logFile -and $sd.logFile.GetAttribute('directory')) { $logDir = [Environment]::ExpandEnvironmentVariables($sd.logFile.GetAttribute('directory')) }
    foreach ($site in @($ahc.configuration.'system.applicationHost'.sites.site)) {
        if (-not $site) { continue }
        foreach ($app in @($site.application)) {
            if (-not $app) { continue }
            $vd = @($app.virtualDirectory | Where-Object { $_.path -eq '/' })[0]
            if (-not $vd) { continue }
            $pool = $app.GetAttribute('applicationPool'); if (-not $pool) { $pool = 'DefaultAppPool' }
            $apps.Add([pscustomobject]@{ Site = $site.name; App = $app.path; Path = [Environment]::ExpandEnvironmentVariables($vd.physicalPath); Pool = $pool })
        }
    }
    $mods = @($ahc.SelectNodes('//globalModules/add | //modules/add'))
    foreach ($m in $mods) { if ($m.name -match 'FmMod' -or $m.GetAttribute('type') -match 'FmMod') { Add-Finding 'Compromise' 'Critical' 'Malicious IIS module' ('Module "{0}" ({1}) matches SOCRadar''s FmMod HttpModule IOC.' -f $m.name, $m.GetAttribute('type')) } }
}
$legacyReg = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\.NETFramework\AppContext' -Name 'Switch.System.IO.UseLegacyPathHandling' -ErrorAction SilentlyContinue)
if ($legacyReg) { Add-Finding 'Exposure' 'Medium' 'Registry AppContext switch' ('HKLM\SOFTWARE\Microsoft\.NETFramework\AppContext Switch.System.IO.UseLegacyPathHandling = {0}' -f $legacyReg.'Switch.System.IO.UseLegacyPathHandling') }

function Test-MachineKeyNode($node, [string]$where) {
    if (-not $node) { return }
    $vk = $node.GetAttribute('validationKey'); $dk = $node.GetAttribute('decryptionKey')
    $explicit = @()
    if ($vk -and $vk -notmatch '^AutoGenerate') { $explicit += ('validationKey fp={0}' -f (Get-Fingerprint $vk)) }
    if ($dk -and $dk -notmatch '^AutoGenerate') { $explicit += ('decryptionKey fp={0}' -f (Get-Fingerprint $dk)) }
    if ($explicit.Count -gt 0) {
        Add-Finding 'MachineKey' 'High' 'Explicit (hardcoded) machine key' ('{0}: {1}; validation={2}. If this server was reachable and unpatched after Dec 8, 2026, treat the key as stolen: generate a NEW pair and deploy it to every node of the app (Microsoft Dec 11 guidance). Same fingerprint on several servers = shared key.' -f $where, ($explicit -join ', '), $node.GetAttribute('validation'))
    }
}
foreach ($mc in @("$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config", "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Config\machine.config", "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Config\web.config", "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Config\web.config")) {
    if (Test-Path -LiteralPath $mc) { try { [xml]$x = Get-Content -LiteralPath $mc -Raw; Test-MachineKeyNode $x.SelectSingleNode('//system.web/machineKey') $mc } catch { Write-Verbose $_.Exception.Message } }
}
$agk = 'HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys'
if (Test-Path $agk) {
    $n = @(Get-ChildItem -Path $agk -ErrorAction SilentlyContinue).Count
    Add-Finding 'MachineKey' 'Info' 'Auto-generated machine keys' ('{0} identity key store(s) under AutoGenKeys. Attackers read these (reg query / reflection). If exposure is suspected, replace keys with the application''s supported procedure and invalidate sessions; patching does not change them.' -f $n)
}
foreach ($a in $apps) {
    $wc = Join-Path $a.Path 'web.config'
    $poolInfo = $null; if ($ahc -and $pools.ContainsKey($a.Pool)) { $poolInfo = $pools[$a.Pool] }
    $label = '{0}{1} ({2})' -f $a.Site, $a.App, $a.Path
    if ($poolInfo -and $poolInfo.Clr -eq 'v2.0') { Add-Finding 'Exposure' 'High' '.NET CLR v2.0 application' ('{0}: legacy path handling cannot be turned off for 2.0-3.5 apps; restrict access and patch (Microsoft step 4a/4b).' -f $label) }
    if (-not (Test-Path -LiteralPath $wc)) { Add-Finding 'Exposure' 'Medium' 'No web.config' ('{0}: no targetFramework declared, so legacy path handling is ON (exposed if unpatched).' -f $label); continue }
    try { [xml]$x = Get-Content -LiteralPath $wc -Raw -ErrorAction Stop } catch { Add-Finding 'Exposure' 'Info' 'web.config unreadable' ('{0}: {1}' -f $label, $_.Exception.Message); continue }
    $hr = $x.SelectSingleNode('//system.web/httpRuntime'); $tf = $null; if ($hr) { $tf = $hr.GetAttribute('targetFramework') }
    $sw = $x.SelectSingleNode("//appSettings/add[@key='AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling']")
    $ov = $x.SelectSingleNode('//runtime/AppContextSwitchOverrides')
    $legacyOff = ($sw -and $sw.GetAttribute('value') -eq 'false') -or ($ov -and $ov.GetAttribute('value') -match 'UseLegacyPathHandling=false')
    $tfOk = $false; if ($tf) { try { $tfOk = ([version]$tf -ge [version]'4.6.2') } catch { Write-Verbose $_.Exception.Message } }
    if ($legacyOff -or $tfOk) { Add-Finding 'Exposure' 'OK' 'Legacy path handling' ('{0}: off (targetFramework={1}).' -f $label, $tf) }
    else { Add-Finding 'Exposure' 'Medium' 'Legacy path handling ON' ('{0}: httpRuntime targetFramework="{1}" (missing or < 4.6.2) and no override; this is the NemesIIS precondition on unpatched servers.' -f $label, $tf) }
    $comp = $x.SelectSingleNode('//system.web/compilation')
    if ($comp -and $comp.GetAttribute('urlLinePragmas') -eq 'true') { Add-Finding 'Exposure' 'Medium' 'urlLinePragmas=true' ('{0}: set to false (Microsoft step 4c).' -f $label) }
    Test-MachineKeyNode $x.SelectSingleNode('//system.web/machineKey') $wc
    $raw = Get-Content -LiteralPath $wc -Raw
    if ($raw -match '\.q7x') { Add-Finding 'Compromise' 'Critical' 'Suspicious handler mapping' ('{0}: registers the .q7x extension as an ASP.NET page (SOCRadar IOC).' -f $wc) }
    if ($raw -match 'FmMod') { Add-Finding 'Compromise' 'Critical' 'Suspicious module' ('{0}: references FmMod (SOCRadar IOC).' -f $wc) }
}

# ---------------------------------------------------------------- 6. Compromise hunt (files, tasks, registry, events, logs)
if (-not $SkipFileHunt) {
    $tempDirs = @("$env:WINDIR\Temp", "$env:WINDIR\ServiceProfiles\NetworkService\AppData\Local\Temp", "$env:WINDIR\ServiceProfiles\LocalService\AppData\Local\Temp", "$env:SystemDrive\Users\Public\Music")
    $tempRx = '^(o_[a-z0-9]{6}\.txt|o|e|nmx_[0-9a-f]{8}\.txt|nem_[0-9a-f]{8}\.txt|gp\.exe|gp\.txt|svchost\.exe|KB\.tmp|iis2\.exe|conhost\.exe|main\.exe|rns\.exe|psp2\.bin|e4241\.dll|w1|drv\d{4}\.log|mrsx\d{4}\.logs?|tdrv\d{4}\.log|mrsx\.log|sysout4400\.txt|GodPotato.*\.exe|PrintSpoofer.*\.exe|ps64\.exe|svc64\.exe)$'
    foreach ($d in $tempDirs) {
        foreach ($f in (Get-ItemListSafe $d)) {
            if ($f.Name -match $tempRx -and -not $f.PSIsContainer) { Add-Finding 'Compromise' 'High' 'Published NemesIIS artifact in temp folder' ('{0} ({1:u})' -f $f.FullName, $f.LastWriteTime); $SuspectFiles.Add($f.FullName) }
        }
    }
    foreach ($f in (Get-ItemListSafe "$env:ProgramData")) {
        if ($f.Name -match '^DeviceHealth_[0-9a-f]{10}$|^DeviceHealth_marker_[0-9a-f]{10}\.txt$') { Add-Finding 'Compromise' 'Critical' '.sorry ransomware loader artifact' $f.FullName }
        elseif ($f.Name -match '^\.k-.+_80$') { Add-Finding 'Compromise' 'High' 'Miner folder (Weaxor chain stage 2)' ('{0} - the IP in the name is this server''s own public IP; do not block it.' -f $f.FullName) }
        elseif ($f.Name -match '^(netsvc|svcd|svcnet\.exe|d\.bat|e4241\.dll)$' -or $f.Name -match '^MsEdge\d+$') { Add-Finding 'Compromise' 'High' 'Published post-exploitation artifact in ProgramData' $f.FullName; if (-not $f.PSIsContainer) { $SuspectFiles.Add($f.FullName) } }
    }
    foreach ($f in (Get-ItemListSafe "$env:WINDIR\System32" 'svchost.*.exe')) { if ($f.Name -match '^svchost\.[A-Za-z0-9]{5}\.exe$') { Add-Finding 'Compromise' 'Critical' 'Weaxor encryptor drop' $f.FullName; $SuspectFiles.Add($f.FullName) } }
    if (Test-Path -LiteralPath "$env:SystemDrive\bootmgr.rox") { Add-Finding 'Compromise' 'Critical' 'Weaxor encrypted boot manager' "$env:SystemDrive\bootmgr.rox" }

    # Web roots: new script pages since the patch date, keyed shells, encrypted files
    $roots = @($apps | ForEach-Object { $_.Path }) + @("$env:SystemDrive\inetpub\wwwroot") | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique
    foreach ($r in $roots) {
        foreach ($f in (Get-ItemListSafe $r '*' -Recurse)) {
            if ($f.PSIsContainer) { continue }
            if ($f.Name -match '\.(aspx|ashx|asmx|q7x)$' -and ($f.CreationTime -ge $PatchDate -or $f.LastWriteTime -ge $PatchDate)) {
                $sev = 'Medium'
                if ($f.Name -match '^g[0-9a-f]{10}\.aspx$|^z[0-9a-f]{10}\.aspx$|\.q7x$|^_vti_[0-9a-f]' -or ($f.Attributes -band [IO.FileAttributes]::Hidden)) { $sev = 'Critical' }
                Add-Finding 'Compromise' $sev 'Script page created/changed since Dec 8, 2026' ('{0} (created {1:u}, modified {2:u}, {3} bytes, attrs {4}). Review; note timestomping is common.' -f $f.FullName, $f.CreationTime, $f.LastWriteTime, $f.Length, $f.Attributes)
                $SuspectFiles.Add($f.FullName)
            }
            if ($f.Name -match '\.(sorry|rox|tmpab|tmpac)$') { Add-Finding 'Compromise' 'Critical' 'Ransomware-encrypted file' $f.FullName }
        }
    }

    # Temporary ASP.NET Files: compile records with the Unicode breakout (Elastic / Microsoft approach)
    $u201D = [string][char]0x201D; $u201C = [string][char]0x201C; $uFF02 = [string][char]0xFF02; $u2028 = [string][char]0x2028
    $tmpRoots = @("$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files", "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files", "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files", "$env:WINDIR\Microsoft.NET\Framework\v2.0.50727\Temporary ASP.NET Files")
    $appWebCount = 0
    foreach ($t in $tmpRoots) {
        foreach ($f in (Get-ItemListSafe $t '*' -Recurse)) {
            if ($f.PSIsContainer) { continue }
            if ($f.Name -like 'App_Web_default.aspx.*.dll' -and $f.CreationTime -ge $PatchDate) { $appWebCount++ }
            if (($f.Extension -in @('.compiled', '.vb', '.cmdline')) -and $f.Length -lt 2MB) {
                $txt = $null; try { $txt = [IO.File]::ReadAllText($f.FullName) } catch { Write-Verbose $_.Exception.Message }
                if ($txt -and ($txt.Contains($u201D) -or $txt.Contains($u201C) -or $txt.Contains($uFF02)) -and ($txt.Contains($u2028) -or $txt -match 'Shared Sub New|aspnet_webadmin_b03f5f7f11d50a3a|\\\.\.\.\\')) {
                    Add-Finding 'Compromise' 'Critical' 'NemesIIS compile record' ('{0} ({1:u}) contains the Unicode quote/line-separator breakout. Preserve it before clearing the cache.' -f $f.FullName, $f.CreationTime); $SuspectFiles.Add($f.FullName)
                }
            }
        }
    }
    if ($appWebCount -gt 0) { Add-Finding 'Compromise' 'Medium' 'App_Web_default.aspx.*.dll compiled since Dec 8' ('{0} assemblies. Expected once per app; bursts or WinSxS-derived paths indicate exploit compiles (Microsoft).' -f $appWebCount) }

    # SQL Server data/backup folders: .sorry notes and encrypted files
    $sqlDirs = New-Object System.Collections.Generic.List[string]
    foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server' -ErrorAction SilentlyContinue)) {
        $mss = Join-Path $k.PSPath 'MSSQLServer'
        $v = Get-ItemProperty -Path $mss -ErrorAction SilentlyContinue
        if ($v) { foreach ($nm in 'DefaultData','DefaultLog','BackupDirectory') { if ($v.PSObject.Properties[$nm] -and $v.$nm) { $sqlDirs.Add($v.$nm) } } }
        $setup = Get-ItemProperty -Path (Join-Path $k.PSPath 'Setup') -ErrorAction SilentlyContinue
        if ($setup -and $setup.PSObject.Properties['SQLDataRoot'] -and $setup.SQLDataRoot) { $sqlDirs.Add((Join-Path $setup.SQLDataRoot 'DATA')); $sqlDirs.Add((Join-Path $setup.SQLDataRoot 'Backup')) }
    }
    foreach ($sd2 in ($sqlDirs | Sort-Object -Unique)) {
        foreach ($f in (Get-ItemListSafe $sd2)) {
            if ($f.Name -eq 'README.md' -or $f.Name -match '\.(sorry|tmpab|tmpac|rox)$') { Add-Finding 'Compromise' 'Critical' 'Ransomware artifact in SQL Server folder' $f.FullName }
        }
    }
}

# Scheduled tasks
$tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue)
foreach ($t in $tasks) {
    $full = '{0}{1}' -f $t.TaskPath, $t.TaskName
    $acts = (@($t.Actions) | ForEach-Object { '{0} {1}' -f $_.Execute, $_.Arguments }) -join ' | '
    if ($t.TaskPath -like '\Microsoft\Windows\DeviceHealth\*') {
        $sev = 'Medium'; if ($acts -match 'MSBuild' -or $t.TaskName -match '^D[0-9a-f]{10}$') { $sev = 'Critical' }
        Add-Finding 'Compromise' $sev 'Task under \Microsoft\Windows\DeviceHealth\' ('{0} -> {1}' -f $full, $acts)
    }
    elseif ($t.TaskName -match '^MicrosoftEdgeUpdateTask[0-9a-f]{4}$') { Add-Finding 'Compromise' 'High' 'Miner persistence task (fake Edge update)' ('{0} -> {1}' -f $full, $acts) }
    elseif ($t.TaskPath -eq '\' -and $t.TaskName -match '^(WinComponent|WinUpdate|WinWatchdog)$') { Add-Finding 'Compromise' 'High' 'WinWatchdog EDR-killer task name' ('{0} -> {1}' -f $full, $acts) }
    elseif ($t.TaskName -match '^winnetcachesvc(boot)?$') { Add-Finding 'Compromise' 'High' 'TDGate persistence task' ('{0} -> {1}' -f $full, $acts) }
    elseif ($full -eq '\Microsoft\Network\svcn') { Add-Finding 'Compromise' 'High' 'chisel relaunch task' ('{0} -> {1}' -f $full, $acts) }
    elseif ($acts -match 'MSBuild\.exe' -and $acts -match 'ProgramData|\\Temp\\|Users\\Public') { Add-Finding 'Compromise' 'Critical' 'Task runs MSBuild from an unusual folder' ('{0} -> {1}' -f $full, $acts) }
}

# IFEO sabotage and Run keys
$ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
foreach ($k in @(Get-ChildItem -Path $ifeo -ErrorAction SilentlyContinue)) {
    $p = Get-ItemProperty -Path $k.PSPath -ErrorAction SilentlyContinue
    if (-not $p) { continue }
    foreach ($nm in 'MinimumStackCommitInBytes','Debugger') {
        if ($p.PSObject.Properties[$nm]) {
            if ($nm -eq 'MinimumStackCommitInBytes' -and $k.PSChildName -ieq 'svchost.exe' -and [int64]$p.$nm -eq 32768) { Add-Finding 'Compromise' 'Info' 'IFEO svchost.exe MinimumStackCommitInBytes' 'Value 32768 is the Windows default (seen on clean Windows Server 2022/2025 images); not a Weaxor indicator.'; continue }
            $sev = 'Medium'; if ($k.PSChildName -match 'Synology|ActiveBackup|Baidu|Aliyun|Veeam|backup|Drive' -or $nm -eq 'MinimumStackCommitInBytes') { $sev = 'High' }
            Add-Finding 'Compromise' $sev 'IFEO value that can stop a program starting' ('{0}\{1} = {2} (Weaxor set MinimumStackCommitInBytes on backup agents).' -f $k.PSChildName, $nm, $p.$nm)
        }
    }
}
foreach ($rk in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') {
    $p = Get-ItemProperty -Path $rk -ErrorAction SilentlyContinue
    if ($p) { foreach ($nm in 'WinNetCacheSvc','WinComponent') { if ($p.PSObject.Properties[$nm]) { Add-Finding 'Compromise' 'High' 'Run-key persistence' ('{0}\{1} = {2}' -f $rk, $nm, $p.$nm) } } }
}

# ASP.NET exception events thrown after the injected code runs
try {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = (Get-Date).AddDays(-$IisLogDays) } -MaxEvents 20000 -ErrorAction Stop | Where-Object { $_.ProviderName -like 'ASP.NET*' -and $_.Message -match 'Cannot use a leading \.\. to exit above the top directory' })
    if ($ev.Count -gt 0) { Add-Finding 'Compromise' 'High' 'ASP.NET "leading .." exceptions' ('{0} events since {1:u}; first {2:u}, last {3:u}. This exception follows NemesIIS requests (Searchlight, Veeam case). Check the client IPs in the event text.' -f $ev.Count, (Get-Date).AddDays(-$IisLogDays), ($ev | Sort-Object TimeCreated | Select-Object -First 1).TimeCreated, ($ev | Sort-Object TimeCreated | Select-Object -Last 1).TimeCreated) }
    else { Add-Finding 'Compromise' 'OK' 'ASP.NET "leading .." exceptions' ('None in the last {0} days.' -f $IisLogDays) }
} catch { Add-Finding 'Compromise' 'Info' 'Application event log' ('Not readable: {0}' -f $_.Exception.Message) }

# IIS logs
if (-not $SkipLogScan -and (Test-Path -LiteralPath $logDir)) {
    $rx = @(
        '(/\.\.\.){7,8}/Windows/WinSxS/[^/ ]*aspnet_webadmin_b03f5f7f11d50a3a',
        'Shared[+\s]Sub[+\s]New',
        'Sub[+\s]R\(__ctrl\)',
        '(?i)%E2%80%A8',
        '(?i)/:%E2%80%9D,1\)',
        'nemesiis-cve-2026-142748-poc',
        'artex-enrich/',
        '(?i)/o_[a-z0-9]{6}\.txt'
    )
    $big = New-Object System.Text.RegularExpressions.Regex (($rx -join '|'))
    $hits = 0; $ok200 = 0; $ips = @{}; $first = $null
    $files = @(Get-ChildItem -LiteralPath $logDir -Recurse -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge (Get-Date).AddDays(-$IisLogDays) -and $_.Length -le ($MaxLogMBPerFile * 1MB) })
    foreach ($lf in $files) {
        $fields = $null
        try {
            foreach ($line in [IO.File]::ReadLines($lf.FullName)) {
                if ($line.StartsWith('#Fields:')) { $fields = $line.Substring(9).Split(' '); continue }
                if ($line.StartsWith('#')) { continue }
                if (-not $big.IsMatch($line)) { continue }
                $hits++
                $parts = $line.Split(' ')
                if ($fields) {
                    $ci = [array]::IndexOf($fields, 'c-ip'); $si = [array]::IndexOf($fields, 'sc-status')
                    if ($ci -ge 0 -and $ci -lt $parts.Length) { $ips[$parts[$ci]] = 1 + [int]$ips[$parts[$ci]] }
                    if ($si -ge 0 -and $si -lt $parts.Length -and $parts[$si] -eq '200') { $ok200++ }
                }
                if (-not $first) { $first = ('{0} {1}' -f $parts[0], $parts[1]) }
            }
        } catch { Add-Finding 'Logs' 'Info' 'IIS log unreadable' ('{0}: {1}' -f $lf.FullName, $_.Exception.Message) }
    }
    if ($hits -gt 0) {
        $sev = 'High'; if ($ok200 -gt 0) { $sev = 'Critical' }
        $top = ($ips.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 15 | ForEach-Object { '{0}({1})' -f $_.Key, $_.Value }) -join ', '
        Add-Finding 'Logs' $sev 'NemesIIS request shapes in IIS logs' ('{0} matching requests in {1} files (first {2} UTC); {3} returned HTTP 200 (a 200 means the injected code likely ran). Top client IPs: {4}' -f $hits, $files.Count, $first, $ok200, $top)
    } else { Add-Finding 'Logs' 'OK' 'NemesIIS request shapes in IIS logs' ('No matches in {0} log files from the last {1} days under {2}. Logs behind a proxy/CDN may hide the original request; check those too.' -f $files.Count, $IisLogDays, $logDir) }
}

# Optional SHA-256 matching of the suspicious files found above
if ($SuspectFiles.Count -gt 0 -and $IocCsv -and (Test-Path -LiteralPath $IocCsv)) {
    $iocHashes = @{}
    foreach ($row in (Import-Csv -LiteralPath $IocCsv)) { if ($row.type -eq 'sha256') { $iocHashes[$row.value.ToLowerInvariant()] = $row.context } }
    foreach ($f in ($SuspectFiles | Sort-Object -Unique)) {
        try { $h = (Get-FileHash -LiteralPath $f -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant(); if ($iocHashes.ContainsKey($h)) { Add-Finding 'Compromise' 'Critical' 'Published IOC hash match' ('{0} SHA-256 {1} = {2}' -f $f, $h, $iocHashes[$h]) } } catch { Write-Verbose $_.Exception.Message }
    }
}

# ---------------------------------------------------------------- Report
$order = @{ Critical = 0; High = 1; Medium = 2; Info = 3; OK = 4 }
$sorted = $Findings | Sort-Object @{ Expression = { $order[$_.Severity] } }, Area
$sorted | Format-Table -AutoSize -Wrap Severity, Area, Check, Detail | Out-String -Width 220 | Write-Host
$crit = @($Findings | Where-Object Severity -eq 'Critical').Count
$high = @($Findings | Where-Object Severity -eq 'High').Count
Write-Host ('Summary: {0} Critical, {1} High, {2} Medium. Vulnerable System.Web build present: {3}. See audit\REMEDIATION_CHECKLIST.md.' -f $crit, $high, @($Findings | Where-Object Severity -eq 'Medium').Count, $anyVulnerableDll)
if (-not $NoReport) {
    $report = [pscustomobject]@{ Tool = 'Check-NemesIIS.ps1'; Cve = 'CVE-2026-142748'; Host = $env:COMPUTERNAME; Time = (Get-Date).ToString('o'); Findings = $sorted }
    $report | ConvertTo-Json -Depth 5 | Out-File -LiteralPath $OutputPath -Encoding utf8
    Write-Host ('Report written to {0}' -f $OutputPath)
}
if ($crit -gt 0) { exit 2 } elseif ($high -gt 0) { exit 1 } else { exit 0 }
