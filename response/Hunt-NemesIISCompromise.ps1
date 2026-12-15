<#
.SYNOPSIS
    Read-only NemesIIS (CVE-2026-142748) compromise hunt for a Windows IIS / Exchange / SharePoint server.

.DESCRIPTION
    Looks for evidence that a server was ALREADY compromised through NemesIIS and the follow-on activity that vendors
    published between Dec 9 and Dec 13, 2026. It does not test whether the server is patched (use audit\Check-NemesIIS.ps1
    for that) and it does not fix anything.

    READ-ONLY BY DESIGN. The script never changes configuration, files, services, tasks, accounts, registry or keys.
    It does not delete, quarantine, stop or kill anything. The only things it writes are its own two report files
    (JSON + HTML) in -OutputDir. There is no -WhatIf because there is nothing to "what-if".

    Checks (each finding carries the URL of the published source it is based on):
      H01  Script and config files (.aspx .ashx .asmx .asax .config .q7x) in web roots created/changed since -Since
      H02  Known web-shell file names and marker strings from vendor write-ups (any date)
      H03  web.config handler/module tampering (.q7x handler, FmMod module)
      H04  Temporary ASP.NET Files: NemesIIS compile records, App_Web assemblies since -Since, preStartInitList.web entries
      H05  ASP.NET event 1316 / event code 4009 (ViewState verification failed) and "leading .." exceptions (event 1309)
      H06  Child processes of w3wp.exe: running now, and in Security 4688 / Sysmon 1 history if that logging is on
      H07  Accounts: local Administrators members, Security 4720 / 4732 since -Since, local passwords set since -Since
      H08  Scheduled tasks registered since -Since, published task names, Security 4698 / TaskScheduler 106
      H09  Ransomware artifacts: Weaxor (.rox) and Sorry/.sorry (.tmpab/.tmpac, README.md, DeviceHealth_*) plus loader files
      H10  Other published post-exploitation files, IFEO sabotage and Run keys
      H11  IIS logs: NemesIIS request shapes, published IOC IPs / user agents, requests for known shell names
      H12  SHA-256 and SHA-1 of every suspicious file against the kit's curated IOC list
      H13  Files named in 'filename' IOC rows (for example the NemesIIS Autohunt worm names sihosts.exe and iis.exe)
           in web roots, ProgramData, Temp, Public and the ASP.NET cache (High); whole-domain / URL mentions in file and
           log text (Medium, deduplicated per indicator with a count and first/last path:line); IOC domains in the
           command lines of running processes, the local DNS resolver cache, and live TCP connections to addresses the
           DNS cache maps to an IOC domain (High)

    A clean result is NOT proof of a clean server: attackers delete files, timestomp, and run in memory only
    (Unit 42, Elastic). Treat findings as leads for a human investigator; see response\RESPONSE_PLAYBOOK.md.

.PARAMETER OutputDir   Folder for the JSON and HTML reports. Default: %TEMP%\NemesIIS-Hunt-<host>-<time>
.PARAMETER Since       Start of the hunt window. Default 2026-12-08 (Microsoft released the fix on Dec 8, 2026).
.PARAMETER ExtraRoot   More folders to treat as web roots (for example a custom upload folder).
.PARAMETER IocCsv      Path to detections\iocs\nemesiis_iocs_curated.csv. Default: kit copy if present.
.PARAMETER MaxLogMBPerFile  Skip IIS log files larger than this many MB. Default 512.
.PARAMETER MaxEvents   Most events to read from each event log query. Default 50000.
.PARAMETER SkipLogScan Skip the IIS log scan (H11).
.PARAMETER H13ExcludeDir  More folders that H13 skips (in addition to the defaults).
.PARAMETER H13IncludeDir  Folders that H13 scans even if a default exclusion covers them.
.PARAMETER H13NoDefaultExclusions  Do not apply the default H13 exclusions (kit folder, threat-intel/IOC folders, docs). -OutputDir is always skipped.
.PARAMETER DnsCacheAsMedium  Report H13 DNS resolver cache hits as Medium instead of High (for analyst workstations, scanners and sandboxes that look up indicators).

.NOTES
    Kit: NemesIIS countermeasure kit (Dec 14, 2026). Defensive use only. Works on Windows PowerShell 4.0+
    (Server 2012 R2) (not yet run on 2012 R2) and 5.1. Run elevated for complete results (Security log, other users' tasks, all folders).
    Exit codes: 0 = nothing High/Critical, 1 = High findings, 2 = Critical findings.
    PRIVACY: the reports can quote command lines, client IP addresses, user names and file paths taken from your own event logs
    and IIS logs. Command lines can contain passwords typed by attackers or admins. Treat both reports as sensitive; the script
    never sends them anywhere (it makes no network calls at all).
#>
[CmdletBinding()]
param(
    [string]$OutputDir = (Join-Path $env:TEMP ("NemesIIS-Hunt-{0}-{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))),
    [datetime]$Since = (Get-Date '2026-12-08'),
    [string[]]$ExtraRoot = @(),
    [string]$IocCsv = '',
    [int]$MaxLogMBPerFile = 512,
    [int]$MaxEvents = 50000,
    [switch]$SkipLogScan,
    [string[]]$H13ExcludeDir = @(),
    [string[]]$H13IncludeDir = @(),
    [switch]$H13NoDefaultExclusions,
    [switch]$DnsCacheAsMedium
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

# ------------------------------------------------------------------ sources (every finding cites one or more of these)
$Src = @{
    Sophos     = 'https://www.sophos.com/en-us/blog/nemesiis-leads-to-multiple-strains-of-ransomware'
    SophosKeys = 'https://www.sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys'
    SophosIoc  = 'https://raw.githubusercontent.com/sophoslabs/IoCs/master/NemesIIS_IOCs_Dec2026.csv'
    Unit42     = 'https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/'
    Elastic    = 'https://www.elastic.co/security-labs/threat-command/nemesiis-post-exploitation-hunting-iis'
    Maze       = 'https://mazehq.com/blog/nemesiis'
    Inception  = 'https://www.inceptionsecurity.com/post/nemesiis-aspnet-iis-rce-hunt'
    Huntress   = 'https://github.com/huntresslabs/threat-intel/raw/main/2026/2026-12/20261210_IoC_NemesIIS.csv'
    Infrawatch = 'https://infrawatch.com/blog/artex-us-government-servers-nemesiis'
    SOCRadar   = 'https://socradar.io/blog/us-government-exploitation-nemesiis-cve-2026-142748/'
    Threatray  = 'https://www.threatray.com/blog/inside-the-malware-deployed-through-nemesiis'
    Lupovis    = 'https://www.lupovis.io/blog/nemesiis-sorry-ransomware-loader'
    MsViewState= 'https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/'
    Ev4688     = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688'
    Ev4720     = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4720'
    Ev4732     = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732'
    Ev4698     = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698'
    Sysmon     = 'https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon'
    Kit        = 'detections/iocs/nemesiis_iocs_curated.csv (kit; each row cites its vendor source)'
}

$Findings = New-Object System.Collections.Generic.List[object]
$SuspectFiles = New-Object System.Collections.Generic.List[string]
$Coverage = New-Object System.Collections.Generic.List[object]
$ahc = $null
if (-not $IocCsv) {
    $here = $PSScriptRoot
    if (-not $here -and $MyInvocation.MyCommand.Path) { $here = Split-Path -Parent $MyInvocation.MyCommand.Path }
    if ($here) { $IocCsv = Join-Path $here '..\detections\iocs\nemesiis_iocs_curated.csv' }
}

function Add-Finding {
    param([string]$Id, [ValidateSet('Critical','High','Medium','Info','OK')][string]$Severity, [string]$Check, [string]$Evidence, [string[]]$Source)
    $Findings.Add([pscustomobject]@{ Id = $Id; Severity = $Severity; Check = $Check; Evidence = $Evidence; Sources = (@($Source | ForEach-Object { if ($Src.ContainsKey($_)) { $Src[$_] } else { $_ } }) -join ' ; ') })
}
function Add-Coverage([string]$Id, [string]$What, [string]$Status) { $Coverage.Add([pscustomobject]@{ Id = $Id; Area = $What; Status = $Status }) }
function Test-IsAdmin { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
function Get-ItemListSafe([string]$Path, [string]$Filter = '*', [switch]$Recurse) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return @() }
    try { if ($Recurse) { @(Get-ChildItem -LiteralPath $Path -Filter $Filter -Recurse -Force -ErrorAction SilentlyContinue) } else { @(Get-ChildItem -LiteralPath $Path -Filter $Filter -Force -ErrorAction SilentlyContinue) } }
    catch { Write-Verbose $_.Exception.Message; @() }
}
function Get-EventsSafe([hashtable]$Filter, [string]$Label, [string]$Id) {
    try { return ,@(Get-WinEvent -FilterHashtable $Filter -MaxEvents $MaxEvents -ErrorAction Stop) }
    catch {
        if ($_.Exception.Message -match 'No events were found|no events') { return ,@() }
        Add-Coverage $Id $Label ('not readable: {0}' -f $_.Exception.Message); return $null
    }
}
function Get-EventData($ev) {
    $h = @{}
    try { [xml]$x = $ev.ToXml(); foreach ($d in @($x.Event.EventData.Data)) { if ($d -and $d.Name) { $h[$d.Name] = [string]$d.'#text' } } } catch { Write-Verbose $_.Exception.Message }
    return $h
}
function Get-EventText($ev) {
    $m = $null; try { $m = $ev.Message } catch { Write-Verbose $_.Exception.Message }
    $p = ''; try { $p = (@($ev.Properties | ForEach-Object { [string]$_.Value }) -join ' | ') } catch { Write-Verbose $_.Exception.Message }
    return ('{0} {1}' -f $m, $p)
}

if (-not (Test-IsAdmin)) { Add-Finding 'RUN' 'Medium' 'Not elevated' 'Run from an elevated PowerShell. Without it the Security log, some tasks and protected folders are skipped, so the hunt is incomplete.' 'Kit' }
Add-Finding 'RUN' 'Info' 'Hunt window' ('Since {0:yyyy-MM-dd HH:mm} local time; host {1}; PowerShell {2}' -f $Since, $env:COMPUTERNAME, $PSVersionTable.PSVersion) 'Kit'

# ------------------------------------------------------------------ discover web roots (IIS sites, Exchange, SharePoint)
$roots = New-Object System.Collections.Generic.List[string]
$ahcPath = "$env:WINDIR\System32\inetsrv\config\applicationHost.config"
$logDirs = New-Object System.Collections.Generic.List[string]
if (Test-Path -LiteralPath $ahcPath) {
    try {
        [xml]$ahc = Get-Content -LiteralPath $ahcPath -Raw -ErrorAction Stop
        foreach ($site in @($ahc.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
            if (-not $site) { continue }
            foreach ($vd in @($site.SelectNodes('application/virtualDirectory'))) { $pp = $vd.GetAttribute('physicalPath'); if ($pp) { $roots.Add([Environment]::ExpandEnvironmentVariables($pp)) } }
            $lfn = $site.SelectSingleNode('logFile'); if ($lfn -and $lfn.GetAttribute('directory')) { $logDirs.Add([Environment]::ExpandEnvironmentVariables($lfn.GetAttribute('directory'))) }
        }
        $sdl = $ahc.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults/logFile'); if ($sdl -and $sdl.GetAttribute('directory')) { $logDirs.Add([Environment]::ExpandEnvironmentVariables($sdl.GetAttribute('directory'))) }
    } catch { Add-Coverage 'H01' 'applicationHost.config' ('not readable: {0}' -f $_.Exception.Message) }
}
$roots.Add("$env:SystemDrive\inetpub\wwwroot"); $logDirs.Add("$env:SystemDrive\inetpub\logs\LogFiles")
foreach ($x in $ExtraRoot) { $roots.Add($x) }
$isExchange = $false; $isSharePoint = $false
$ex = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup' -ErrorAction SilentlyContinue
if ($ex -and $ex.PSObject.Properties['MsiInstallPath'] -and $ex.MsiInstallPath) {
    $isExchange = $true
    foreach ($sub in 'FrontEnd\HttpProxy', 'ClientAccess') { $roots.Add((Join-Path $ex.MsiInstallPath $sub)) }
    Add-Finding 'ENV' 'Info' 'Exchange Server detected' ('{0}. Unit 42 reports Exchange app pools run as LocalSystem, so code run through NemesIIS runs as SYSTEM, and Sorry ransomware encrypted Exchange and IIS folders.' -f $ex.MsiInstallPath) 'Unit42'
}
foreach ($v in '16', '15') {
    $sp = "$env:CommonProgramFiles\Microsoft Shared\Web Server Extensions\$v\TEMPLATE\LAYOUTS"
    if (Test-Path -LiteralPath $sp) { $isSharePoint = $true; $roots.Add($sp); Add-Finding 'ENV' 'Info' 'SharePoint detected' ('{0} added to the web-root scan.' -f $sp) 'Unit42' }
}
$roots = @($roots | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)
Add-Coverage 'H01' 'Web roots scanned' (($roots -join '; '))

# ------------------------------------------------------------------ H01 / H02 / H03 / H09 web-root file hunt
# Known shell names: Infrawatch g<10 hex>.aspx + *.q7x; SOCRadar z213807ede9.aspx; Sophos win_upd.aspx; Elastic shell.aspx;
# Maze _vti_<6 hex>.aspx, health.aspx, svc_<6 chars>.aspx.
$shellNameCrit = '^(g[0-9a-f]{10}\.aspx|z[0-9a-f]{10}\.aspx|z213807ede9\.aspx|win_upd\.aspx|_vti_[0-9a-f]{6}\.aspx|svc_[a-z0-9]{6}\.aspx|.+\.q7x)$'
$shellNameSrc = @('Infrawatch', 'SOCRadar', 'SophosIoc', 'Maze')
$shellNameHigh = '^(shell\.aspx|health\.aspx)$'
$markerRx = 'NEMESIIS-R|NEMESIIS-EXEC|NEMESIIS-FILE'
$scriptExt = '\.(aspx|ashx|asmx|asax|config|q7x)$'
$scanned = 0
foreach ($r in $roots) {
    foreach ($f in (Get-ItemListSafe $r '*' -Recurse)) {
        if ($f.PSIsContainer) { continue }
        $scanned++
        $n = $f.Name.ToLowerInvariant()
        $isNew = ($f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since)
        $hidden = [bool]($f.Attributes -band [IO.FileAttributes]::Hidden)
        $desc = '{0} (created {1:u}, modified {2:u}, {3} bytes{4})' -f $f.FullName, $f.CreationTime, $f.LastWriteTime, $f.Length, $(if ($hidden) { ', HIDDEN' } else { '' })
        if ($n -match $shellNameCrit) { Add-Finding 'H02' 'Critical' 'File name matches a published NemesIIS web shell' $desc $shellNameSrc; $SuspectFiles.Add($f.FullName) }
        elseif ($n -match $shellNameHigh) { Add-Finding 'H02' 'High' 'File name matches a web shell name seen in NemesIIS cases (also a common legitimate name: check it)' $desc @('Elastic', 'Maze'); $SuspectFiles.Add($f.FullName) }
        elseif ($n -match $scriptExt -and $isNew) {
            $sev = 'Medium'; if ($hidden) { $sev = 'High' }
            Add-Finding 'H01' $sev ('Script/config file created or changed since {0:yyyy-MM-dd}' -f $Since) ('{0}. Compare with your deployment records; attackers also backdate timestamps.' -f $desc) @('Elastic', 'Inception')
            $SuspectFiles.Add($f.FullName)
        }
        if ($n -match '\.(sorry|tmpab|tmpac)$') { Add-Finding 'H09' 'Critical' 'Sorry ransomware encrypted/temporary file' $f.FullName @('Unit42', 'Sophos') }
        elseif ($n -match '\.rox$') { Add-Finding 'H09' 'Critical' 'Weaxor encrypted file (.rox)' $f.FullName @('Sophos', 'Threatray') }
        if ($n -match '\.(aspx|ashx|asmx|q7x)$' -and $f.Length -lt 1MB -and ($isNew -or $n -match $shellNameCrit)) {
            $txt = $null; try { $txt = [IO.File]::ReadAllText($f.FullName) } catch { Write-Verbose $_.Exception.Message }
            if ($txt) {
                if ($txt -match $markerRx) { Add-Finding 'H02' 'Critical' 'Published NemesIIS operator marker string in a page' ('{0} contains {1}' -f $f.FullName, $Matches[0]) 'Infrawatch'; $SuspectFiles.Add($f.FullName) }
                elseif ($txt -match 'FromBase64String' -and $txt -match 'Assembly\]?::Load|Assembly\.Load') { Add-Finding 'H02' 'High' 'Page decodes Base64 and loads an assembly (web-shell pattern)' $f.FullName @('Elastic', 'MsViewState'); $SuspectFiles.Add($f.FullName) }
                elseif ($txt -match 'Diagnostics\.Process|ProcessStartInfo' -and $txt -match 'Request\s*[\.\[]') { Add-Finding 'H02' 'High' 'Page starts processes using request input (web-shell pattern)' $f.FullName 'Elastic'; $SuspectFiles.Add($f.FullName) }
            }
        }
        if ($n -eq 'web.config') {
            $raw = $null; try { $raw = [IO.File]::ReadAllText($f.FullName) } catch { Write-Verbose $_.Exception.Message }
            if ($raw -and $raw -match '\.q7x') { Add-Finding 'H03' 'Critical' 'web.config maps the .q7x extension (published NemesIIS persistence)' $f.FullName @('SOCRadar', 'Infrawatch') }
            if ($raw -and $raw -match 'FmMod') { Add-Finding 'H03' 'Critical' 'web.config references the FmMod module (published IOC)' $f.FullName 'SOCRadar' }
        }
    }
}
Add-Coverage 'H01-H03' 'Files examined in web roots' ([string]$scanned)
if ($ahc) {
    foreach ($m in @($ahc.SelectNodes('/configuration/system.webServer/modules/add'))) { if ($m -and ($m.GetAttribute('name') -match 'FmMod' -or $m.GetAttribute('type') -match 'FmMod')) { Add-Finding 'H03' 'Critical' 'Malicious global IIS module (FmMod)' ('{0} {1}' -f $m.GetAttribute('name'), $m.GetAttribute('type')) 'SOCRadar' } }
}

# ------------------------------------------------------------------ H04 Temporary ASP.NET Files
$u201D = [string][char]0x201D; $u201C = [string][char]0x201C; $uFF02 = [string][char]0xFF02; $u2028 = [string][char]0x2028
$tmpRoots = @("$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files", "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files",
              "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files", "$env:WINDIR\Microsoft.NET\Framework\v2.0.50727\Temporary ASP.NET Files")
$appWeb = 0
foreach ($t in $tmpRoots) {
    foreach ($f in (Get-ItemListSafe $t '*' -Recurse)) {
        if ($f.PSIsContainer) { continue }
        if ($f.Name -like 'App_Web_*.dll' -and $f.CreationTime -ge $Since) { $appWeb++ }
        if ($f.Name -ieq 'iisexpress_worker.exe') { Add-Finding 'H04' 'Critical' 'PHOENIX/XMRig miner name in the ASP.NET cache' $f.FullName 'Unit42'; $SuspectFiles.Add($f.FullName) }
        if ($f.Name -ieq 'preStartInitList.web' -and $f.LastWriteTime -ge $Since) {
            $lst = ''; try { $lst = ([IO.File]::ReadAllText($f.FullName)) -replace '\s+', ' ' } catch { Write-Verbose $_.Exception.Message }
            # Entries that all carry a Microsoft public key token (b03f5f7f11d50a3a / 31bf3856ad364e35) are normal (for example PageInspector.Loader).
            $nonMs = @(([regex]::Split($lst, '(?<=PublicKeyToken=[0-9a-fA-F]{16})')) | Where-Object { $_.Trim() -and $_ -notmatch 'PublicKeyToken=(b03f5f7f11d50a3a|31bf3856ad364e35)' })
            $pSev = 'High'; if ($nonMs.Count -eq 0) { $pSev = 'Info' }
            Add-Finding 'H04' $pSev 'preStartInitList.web changed since the hunt start (PHOENIX persistence loads a DLL listed here on every app-pool start)' ('{0} ({1:u}): {2}' -f $f.FullName, $f.LastWriteTime, $lst.Substring(0, [Math]::Min(400, $lst.Length))) 'Unit42'
        }
        if (($f.Extension -eq '.compiled' -or $f.Extension -eq '.vb' -or $f.Extension -eq '.cmdline') -and $f.Length -lt 2MB) {
            $txt = $null; try { $txt = [IO.File]::ReadAllText($f.FullName) } catch { Write-Verbose $_.Exception.Message }
            if ($txt -and ($txt.Contains($u201D) -or $txt.Contains($u201C) -or $txt.Contains($uFF02)) -and ($txt.Contains($u2028) -or $txt -match 'aspnet_webadmin|\\\.\.\.\\')) {
                Add-Finding 'H04' 'Critical' 'NemesIIS compile record (Unicode quote/line-separator breakout in virtualPath)' ('{0} ({1:u}). Preserve it before clearing the cache.' -f $f.FullName, $f.CreationTime) 'Elastic'; $SuspectFiles.Add($f.FullName)
            } elseif ($txt -and $f.Extension -eq '.compiled' -and $txt -match 'aspnet_webadmin') {
                Add-Finding 'H04' 'High' 'Compile record for the WinSxS aspnet_webadmin page (the NemesIIS target)' $f.FullName @('Elastic', 'Maze'); $SuspectFiles.Add($f.FullName)
            }
        }
    }
}
if ($appWeb -gt 0) { Add-Finding 'H04' 'Info' ('App_Web_*.dll assemblies compiled since {0:yyyy-MM-dd}' -f $Since) ('{0}. Normal after deploys and restarts; bursts with no deploy, or names tied to unexpected pages, need review.' -f $appWeb) 'Elastic' }
foreach ($d in @(Get-ChildItem -LiteralPath "$env:WINDIR\WinSxS" -Directory -Filter '*aspnet_webadmin*' -ErrorAction SilentlyContinue)) {
    foreach ($f in (Get-ItemListSafe $d.FullName 'defau*t.aspx')) { if ($f.Name -cne 'default.aspx') { Add-Finding 'H04' 'High' 'Renamed WinSxS default.aspx (attacker "lock-out" seen by Unit 42)' $f.FullName 'Unit42' } }
}

# ------------------------------------------------------------------ H05 ASP.NET events: 1316 / 4009 and 1309 "leading .."
$asp = Get-EventsSafe @{ LogName = 'Application'; Id = 1316, 1309; StartTime = $Since } 'Application log (ASP.NET 1316/1309)' 'H05'
if ($null -ne $asp) {
    $vs = @(); $lead = @()
    foreach ($e in $asp) {
        if ($e.ProviderName -notlike 'ASP.NET*') { continue }
        $t = Get-EventText $e
        if ($e.Id -eq 1316 -and $t -match '4009|[Vv]iewstate verification failed') { $vs += [pscustomobject]@{ Time = $e.TimeCreated; Text = $t } }
        elseif ($t -match 'Cannot use a leading \.\. to exit above the top directory') { $lead += [pscustomobject]@{ Time = $e.TimeCreated; Text = $t } }
    }
    if ($vs.Count -gt 0) {
        $ips = @{}; foreach ($v in $vs) { if ($v.Text -match 'User host address:\s*([0-9a-fA-F\.:]+)') { $ips[$Matches[1]] = 1 + [int]$ips[$Matches[1]] } }
        $top = ($ips.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 10 | ForEach-Object { '{0}({1})' -f $_.Key, $_.Value }) -join ', '
        $sev = 'Medium'; if ($vs.Count -ge 20) { $sev = 'High' }
        Add-Finding 'H05' $sev 'ASP.NET event 1316, event code 4009: ViewState verification failed' ('{0} events, first {1:u}, last {2:u}. Client IPs: {3}. After a machine-key rotation, failures that keep coming past the first day, or from IPs seen in exploitation, suggest someone is replaying a stolen key. Before rotation a forged ViewState signed with the real key logs NOTHING.' -f $vs.Count, ($vs | Sort-Object Time | Select-Object -First 1).Time, ($vs | Sort-Object Time | Select-Object -Last 1).Time, $(if ($top) { $top } else { 'not in event text' })) @('Maze', 'Elastic', 'MsViewState')
    } else { Add-Finding 'H05' 'OK' 'ASP.NET event 1316 / 4009' 'None since the hunt start. Note: a ViewState signed with a stolen but still-valid key does not log this event (Maze).' 'Maze' }
    if ($lead.Count -gt 0) { Add-Finding 'H05' 'High' 'ASP.NET "Cannot use a leading .. to exit above the top directory" exceptions' ('{0} events, first {1:u}. This exception follows NemesIIS traversal requests.' -f $lead.Count, ($lead | Sort-Object Time | Select-Object -First 1).Time) @('Unit42', 'Sophos') }
}

# ------------------------------------------------------------------ H06 w3wp.exe children (live + history)
$shellChild = '^(cmd|powershell|pwsh|whoami|nslookup|net|net1|certutil|curl|rundll32|mshta|cscript|wscript|bitsadmin|schtasks|sc|reg|findstr|hostname|ipconfig|systeminfo|tasklist|quser|bash|wmic)\.exe$'
function Get-ChildSeverity([string]$name, [string]$cmd) {
    $n = $name.ToLowerInvariant()
    if ($n -eq 'msbuild.exe') { return @('Critical', 'w3wp.exe started MSBuild.exe (Unit 42: no legitimate use on IIS/Exchange; Sorry ransomware loader)', @('Unit42', 'Sophos')) }
    if ($n -match '^(reg|findstr)\.exe$' -and $cmd -match 'AutoGenKeys|machineKey|DecryptionKey|ValidationKey') { return @('Critical', 'w3wp.exe child is reading ASP.NET machine keys', @('Maze', 'SophosKeys')) }
    if ($cmd -match '169\.254\.169\.254|metadata\.google\.internal|/metadata/identity') { return @('Critical', 'w3wp.exe child called a cloud metadata endpoint (credential theft attempt)', @('Elastic')) }
    if ($n -match $shellChild) { return @('High', 'Shell or recon tool started by w3wp.exe', @('Elastic', 'Inception')) }
    if ($n -match '^(vbc|csc|cvtres|conhost|werfault)\.exe$') { return @('Info', 'Compiler/helper started by w3wp.exe (normal page compiles also do this; supporting evidence only)', @('Elastic')) }
    return @('Medium', 'Unusual child process of w3wp.exe', @('Elastic', 'Inception'))
}
$procs = @(); try { $procs = @(Get-CimInstance Win32_Process -ErrorAction Stop) } catch { Add-Coverage 'H06' 'Running processes' ('not readable: {0}' -f $_.Exception.Message) }
$w3 = @{}; foreach ($p in $procs) { if ($p.Name -ieq 'w3wp.exe') { $w3[[int]$p.ProcessId] = $p } }
$liveKids = 0
foreach ($p in $procs) {
    if ($w3.ContainsKey([int]$p.ParentProcessId)) {
        $liveKids++
        $s = Get-ChildSeverity $p.Name ([string]$p.CommandLine)
        Add-Finding 'H06' $s[0] ('{0} (running now)' -f $s[1]) ('PID {0} {1} parent w3wp PID {2}: {3}' -f $p.ProcessId, $p.Name, $p.ParentProcessId, $p.CommandLine) $s[2]
    }
}
Add-Coverage 'H06' 'Running w3wp.exe workers / live children' ('{0} / {1}' -f $w3.Count, $liveKids)
$hist = 0
$e4688 = Get-EventsSafe @{ LogName = 'Security'; Id = 4688; StartTime = $Since } 'Security 4688 (process creation; needs "Audit Process Creation")' 'H06'
if ($null -ne $e4688) {
    if ($e4688.Count -eq 0) { Add-Coverage 'H06' 'Security 4688 history' 'no events: process-creation auditing is probably off, so past w3wp.exe children cannot be seen' }
    foreach ($e in $e4688) {
        $d = Get-EventData $e
        if ($d.ContainsKey('ParentProcessName') -and $d['ParentProcessName'] -match '\\w3wp\.exe$') {
            $hist++; $img = [string]$d['NewProcessName']; $cmd = ''; if ($d.ContainsKey('CommandLine')) { $cmd = $d['CommandLine'] }
            $s = Get-ChildSeverity ([IO.Path]::GetFileName($img)) $cmd
            if ($s[0] -ne 'Info') { Add-Finding 'H06' $s[0] ('{0} (Security 4688)' -f $s[1]) ('{0:u} {1} {2}' -f $e.TimeCreated, $img, $cmd) ($s[2] + @('Ev4688')) }
        }
    }
}
$sy = Get-EventsSafe @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $Since } 'Sysmon event 1 (only if Sysmon is installed)' 'H06'
if ($null -ne $sy) {
    foreach ($e in $sy) {
        $d = Get-EventData $e
        if ($d.ContainsKey('ParentImage') -and $d['ParentImage'] -match '\\w3wp\.exe$') {
            $hist++; $s = Get-ChildSeverity ([IO.Path]::GetFileName([string]$d['Image'])) ([string]$d['CommandLine'])
            if ($s[0] -ne 'Info') { Add-Finding 'H06' $s[0] ('{0} (Sysmon 1)' -f $s[1]) ('{0:u} {1} {2}' -f $e.TimeCreated, $d['Image'], $d['CommandLine']) ($s[2] + @('Sysmon')) }
        }
    }
}
Add-Coverage 'H06' 'Historic w3wp.exe children found in 4688/Sysmon' ([string]$hist)

# ------------------------------------------------------------------ H07 accounts
try {
    $grp = [ADSI]('WinNT://{0}/Administrators,group' -f $env:COMPUTERNAME)
    $members = @($grp.psbase.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null) })
    Add-Finding 'H07' 'Info' 'Local Administrators members (review for anyone unexpected)' (($members | ForEach-Object { $_ -replace '^WinNT://', '' }) -join ', ') 'Elastic'
} catch { Add-Coverage 'H07' 'Local Administrators group' ('not readable: {0}' -f $_.Exception.Message) }
try {
    $comp = [ADSI]('WinNT://{0},computer' -f $env:COMPUTERNAME)
    $windowSec = ((Get-Date) - $Since).TotalSeconds
    foreach ($c in @($comp.psbase.Children | Where-Object { $_.SchemaClassName -eq 'User' })) {
        # Skip disabled accounts and the built-in well-known accounts Guest (RID 501), DefaultAccount (503), WDAGUtilityAccount (504):
        # Windows reports a password age of 0 for them on fresh systems, which is not a sign of compromise.
        $flags = 0; try { $flags = [int]$c.UserFlags.Value } catch { Write-Verbose $_.Exception.Message }
        if ($flags -band 2) { continue }
        $rid = $null; try { $sid = New-Object System.Security.Principal.SecurityIdentifier ([byte[]]$c.objectSid.Value), 0; $rid = [int]($sid.Value.Split('-')[-1]) } catch { Write-Verbose $_.Exception.Message }
        if ($rid -eq 501 -or $rid -eq 503 -or $rid -eq 504) { continue }
        $age = [double]($c.PasswordAge.Value)
        if ($age -lt $windowSec) { Add-Finding 'H07' 'Medium' 'Local account password set or account created inside the hunt window' ('{0} (password age {1:N1} days). New accounts start with a fresh password; confirm this change was yours.' -f $c.Name.Value, ($age / 86400)) 'Ev4720' }
    }
} catch { Add-Coverage 'H07' 'Local user accounts' ('not readable: {0}' -f $_.Exception.Message) }
$acc = Get-EventsSafe @{ LogName = 'Security'; Id = 4720, 4732; StartTime = $Since } 'Security 4720/4732 (account created / added to local group)' 'H07'
if ($null -ne $acc) {
    foreach ($e in $acc) {
        $d = Get-EventData $e
        if ($e.Id -eq 4720) { Add-Finding 'H07' 'High' 'Local user account created (Security 4720)' ('{0:u} {1}\{2} created by {3}\{4}' -f $e.TimeCreated, $d['TargetDomainName'], $d['TargetUserName'], $d['SubjectDomainName'], $d['SubjectUserName']) 'Ev4720' }
        elseif ($d['TargetSid'] -eq 'S-1-5-32-544') { Add-Finding 'H07' 'High' 'Account added to local Administrators (Security 4732)' ('{0:u} member {1} added by {2}\{3}' -f $e.TimeCreated, $d['MemberSid'], $d['SubjectDomainName'], $d['SubjectUserName']) 'Ev4732' }
    }
}

# ------------------------------------------------------------------ H08 scheduled tasks
$tasks = @(); try { $tasks = @(Get-ScheduledTask -ErrorAction Stop) } catch { Add-Coverage 'H08' 'Scheduled tasks' ('not readable: {0}' -f $_.Exception.Message) }
foreach ($t in $tasks) {
    $full = '{0}{1}' -f $t.TaskPath, $t.TaskName
    $acts = (@($t.Actions) | ForEach-Object { if ($_.PSObject.Properties['Execute']) { '{0} {1}' -f $_.Execute, $_.Arguments } }) -join ' | '
    $reg = $null; try { if ($t.Date) { $reg = [datetime]::Parse($t.Date, [Globalization.CultureInfo]::InvariantCulture) } } catch { Write-Verbose $_.Exception.Message }
    $ioc = $null
    if ($t.TaskPath -like '\Microsoft\Windows\DeviceHealth\*' -and ($t.TaskName -match '^D([0-9a-f]{10})?$' -or $acts -match 'MSBuild')) { $ioc = @('Critical', 'Sorry/.sorry MSBuild loader task name', @('Sophos', 'Unit42')) }
    elseif ($t.TaskName -match '^MicrosoftEdgeUpdateTask[0-9a-f]{4}$') { $ioc = @('High', 'Miner persistence task (fake Edge update, 4 hex suffix)', @('Sophos')) }
    elseif ($full -eq '\Microsoft\Network\svcn') { $ioc = @('High', 'chisel relaunch task', @('SOCRadar')) }
    elseif ($t.TaskName -match '^winnetcachesvc(boot)?$') { $ioc = @('High', 'TDGate persistence task', @('Threatray')) }
    elseif ($acts -match 'MSBuild\.exe' -and $acts -match 'ProgramData|\\Temp\\|Users\\Public') { $ioc = @('Critical', 'Task runs MSBuild from an unusual folder', @('Sophos', 'Unit42')) }
    if ($ioc) { Add-Finding 'H08' $ioc[0] $ioc[1] ('{0} -> {1}' -f $full, $acts) $ioc[2]; continue }
    if ($reg -and $reg -ge $Since) {
        $sev = 'Medium'; if ($acts -match 'ProgramData|\\Temp\\|Users\\Public|powershell|cmd\.exe|certutil|mshta|rundll32|bitsadmin|curl') { $sev = 'High' }
        Add-Finding 'H08' $sev 'Scheduled task registered inside the hunt window' ('{0} registered {1:u} -> {2}' -f $full, $reg, $acts) 'Elastic'
    }
}
$te = Get-EventsSafe @{ LogName = 'Security'; Id = 4698; StartTime = $Since } 'Security 4698 (task created; needs "Audit Other Object Access")' 'H08'
if ($null -ne $te) { foreach ($e in $te) { $d = Get-EventData $e; Add-Finding 'H08' 'Medium' 'Scheduled task created (Security 4698)' ('{0:u} {1} by {2}\{3}' -f $e.TimeCreated, $d['TaskName'], $d['SubjectDomainName'], $d['SubjectUserName']) 'Ev4698' } }
$t106 = Get-EventsSafe @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; Id = 106; StartTime = $Since } 'TaskScheduler/Operational 106 (task registered; log is often disabled)' 'H08'
if ($null -ne $t106) { foreach ($e in $t106) { $tx = Get-EventText $e; if ($tx -match 'DeviceHealth\\D|MicrosoftEdgeUpdateTask[0-9a-f]{4}|\\Microsoft\\Network\\svcn|winnetcachesvc') { Add-Finding 'H08' 'High' 'Published malicious task name was registered (task may since be deleted)' ('{0:u} {1}' -f $e.TimeCreated, ($tx -replace '\s+', ' ').Substring(0, [Math]::Min(300, $tx.Length))) @('Unit42', 'Sophos') } } }

# ------------------------------------------------------------------ H09 / H10 ransomware and post-exploitation artifacts
foreach ($f in (Get-ItemListSafe "$env:ProgramData")) {
    if ($f.Name -match '^DeviceHealth_[0-9a-f]{10}$|^DeviceHealth_marker_[0-9a-f]{10}\.txt$') { Add-Finding 'H09' 'Critical' 'Sorry/.sorry loader folder or marker' $f.FullName @('Sophos', 'Unit42'); if (-not $f.PSIsContainer) { $SuspectFiles.Add($f.FullName) } }
    elseif ($f.Name -match '^\.k-.+_80$') { Add-Finding 'H10' 'High' 'Miner folder (Weaxor chain)' $f.FullName 'Sophos' }
    elseif ($f.Name -match '^(netsvc|svcd|svcnet\.exe|d\.bat|b\.bat|e4241\.dll)$') { Add-Finding 'H10' 'High' 'Published post-exploitation artifact in ProgramData' $f.FullName @('Huntress', 'SOCRadar', 'Elastic'); if (-not $f.PSIsContainer) { $SuspectFiles.Add($f.FullName) } }
}
foreach ($f in (Get-ItemListSafe "$env:WINDIR\System32" 'svchost.*.exe')) { if ($f.Name -match '^svchost\.[A-Za-z0-9]{5}\.exe$') { Add-Finding 'H09' 'Critical' 'Weaxor encryptor drop' $f.FullName 'Sophos'; $SuspectFiles.Add($f.FullName) } }
if (Test-Path -LiteralPath "$env:SystemDrive\bootmgr.rox") { Add-Finding 'H09' 'Critical' 'Weaxor encrypted boot manager' "$env:SystemDrive\bootmgr.rox" 'Sophos' }
foreach ($dir in @("$env:SystemDrive\", "$env:SystemDrive\Users\Public\Desktop", "$env:PUBLIC", "$env:SystemDrive\inetpub")) {
    foreach ($f in (Get-ItemListSafe $dir)) { if (-not $f.PSIsContainer -and $f.Name -match '^(RECOVERY INFORMATION\.txt|rox\.txt)$') { Add-Finding 'H09' 'Critical' 'Weaxor ransom note' $f.FullName 'Sophos' } }
}
if (Test-Path -LiteralPath "$env:WINDIR\SystemTemp\nemesis_url") { Add-Finding 'H09' 'Critical' 'Sorry loader staging folder' "$env:WINDIR\SystemTemp\nemesis_url" 'Unit42' }
$tempDirs = @("$env:WINDIR\Temp", "$env:WINDIR\ServiceProfiles\NetworkService\AppData\Local\Temp", "$env:WINDIR\ServiceProfiles\LocalService\AppData\Local\Temp", "$env:SystemDrive\Users\Public\Music")
$tempRx = '^(o_[a-z0-9]{6}\.txt|gp\.exe|svchost\.exe|godpotato.*\.exe|m15\.dll|nm-helper\.exe|netsvc\.exe|p\.ps1|chrome-2\.exe)$'
foreach ($d in $tempDirs) {
    foreach ($f in (Get-ItemListSafe $d)) {
        if ($f.PSIsContainer -and $f.Name -match '^H_[0-9a-f]{6}$') { Add-Finding 'H09' 'Critical' 'Sorry loader staging folder (H_<6 hex>)' $f.FullName 'Unit42'; continue }
        if (-not $f.PSIsContainer -and $f.Name -match $tempRx) { Add-Finding 'H10' 'High' 'Published NemesIIS artifact name in a temp folder' ('{0} ({1:u})' -f $f.FullName, $f.LastWriteTime) @('Huntress', 'Elastic', 'Unit42'); $SuspectFiles.Add($f.FullName) }
    }
}
$sqlDirs = New-Object System.Collections.Generic.List[string]
foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server' -ErrorAction SilentlyContinue)) {
    $v = Get-ItemProperty -Path (Join-Path $k.PSPath 'MSSQLServer') -ErrorAction SilentlyContinue
    if ($v) { foreach ($nm in 'DefaultData', 'DefaultLog', 'BackupDirectory') { if ($v.PSObject.Properties[$nm] -and $v.$nm) { $sqlDirs.Add($v.$nm) } } }
    $setup = Get-ItemProperty -Path (Join-Path $k.PSPath 'Setup') -ErrorAction SilentlyContinue
    if ($setup -and $setup.PSObject.Properties['SQLDataRoot'] -and $setup.SQLDataRoot) { $sqlDirs.Add((Join-Path $setup.SQLDataRoot 'DATA')); $sqlDirs.Add((Join-Path $setup.SQLDataRoot 'Backup')) }
}
foreach ($sd2 in ($sqlDirs | Sort-Object -Unique)) { foreach ($f in (Get-ItemListSafe $sd2)) { if ($f.Name -eq 'README.md' -or $f.Name -match '\.(sorry|tmpab|tmpac|rox)$') { Add-Finding 'H09' 'Critical' 'Ransomware artifact in a SQL Server folder (Sorry drops README.md)' $f.FullName @('Unit42', 'Sophos') } } }
$ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
foreach ($k in @(Get-ChildItem -Path $ifeo -ErrorAction SilentlyContinue)) {
    $p = Get-ItemProperty -Path $k.PSPath -ErrorAction SilentlyContinue
    if (-not $p) { continue }
    if ($p.PSObject.Properties['MinimumStackCommitInBytes']) {
        if ($k.PSChildName -ieq 'svchost.exe' -and [int64]$p.MinimumStackCommitInBytes -eq 32768) { continue }   # Windows default, seen on clean runners
        Add-Finding 'H10' 'High' 'IFEO MinimumStackCommitInBytes set (Weaxor used this to stop backup agents starting)' ('{0} = {1}' -f $k.PSChildName, $p.MinimumStackCommitInBytes) 'Sophos'
    }
    if ($p.PSObject.Properties['Debugger'] -and $k.PSChildName -match 'Synology|ActiveBackup|Veeam|backup|Drive|Defender|MsMpEng') { Add-Finding 'H10' 'High' 'IFEO Debugger on a backup/security program' ('{0} = {1}' -f $k.PSChildName, $p.Debugger) 'Sophos' }
}
foreach ($rk in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') {
    $p = Get-ItemProperty -Path $rk -ErrorAction SilentlyContinue
    if ($p) { foreach ($nm in 'WinNetCacheSvc', 'WinComponent') { if ($p.PSObject.Properties[$nm]) { Add-Finding 'H10' 'High' 'Run-key persistence name from a vendor report' ('{0}\{1} = {2}' -f $rk, $nm, $p.$nm) 'Threatray' } } }
}

# ------------------------------------------------------------------ IOC list (for H11 / H12)
$iocIp = @{}; $iocUa = @(); $iocHash = @{}
$iocSha1 = @{}; $iocFileName = @{}; $iocDomain = @{}; $iocUrl = @{}
if ($IocCsv -and (Test-Path -LiteralPath $IocCsv)) {
    foreach ($row in (Import-Csv -LiteralPath $IocCsv)) {
        switch ($row.type) {
            'ip'        { $iocIp[$row.value] = $row.context }
            'user_agent' { if ($row.value -notmatch '^Mozilla') { $iocUa += ($row.value -replace '\*$', '') } }
            'sha256'    { $iocHash[$row.value.ToLowerInvariant()] = $row.context }
            'sha1'      { if ($row.value -match '^[0-9a-fA-F]{40}$') { $iocSha1[$row.value.ToLowerInvariant()] = $row.context } }
            'filename'  { if ($row.value -and $row.value -notmatch '[\\/<>|*?]') { $iocFileName[$row.value.Trim().ToLowerInvariant()] = $row.context } }
            'domain'    { if ($row.value -match '^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$') { $iocDomain[$row.value.Trim().ToLowerInvariant().TrimEnd('.')] = $row.context } }
            'url'       { if ($row.value) { $iocUrl[$row.value.Trim()] = $row.context } }
        }
    }
    Add-Coverage 'H11/H12' 'IOC list loaded' ('{0} IPs, {1} user agents, {2} SHA-256 from {3}' -f $iocIp.Count, $iocUa.Count, $iocHash.Count, $IocCsv)
    Add-Coverage 'H12/H13' 'Additional IOC types loaded' ('{0} SHA-1, {1} file names, {2} domains, {3} URLs' -f $iocSha1.Count, $iocFileName.Count, $iocDomain.Count, $iocUrl.Count)
} else { Add-Coverage 'H11/H12' 'IOC list' 'not found; IP/UA/hash matching skipped (pass -IocCsv)' }

# ------------------------------------------------------------------ H11 IIS logs
if (-not $SkipLogScan) {
    $shapeRx = @('(/\.\.\.){3,}', '(?i)aspnet_webadmin', '(?i)winsxs', '(?i)%E2%80%A8|%E2%80%A9|%E2%80%9D|%EF%BC%82', '/\([A-Za-z]\([^)/]*\)\)', 'Shared[+\s]Sub[+\s]New', '(?i)/o_[a-z0-9]{6}\.txt')
    $shellRx = '(?i)/(g[0-9a-f]{10}\.aspx|z[0-9a-f]{10}\.aspx|win_upd\.aspx|_vti_[0-9a-f]{6}\.aspx|svc_[a-z0-9]{6}\.aspx|[^/ ]+\.q7x)'
    $big = New-Object System.Text.RegularExpressions.Regex (($shapeRx -join '|'))
    $shellR = New-Object System.Text.RegularExpressions.Regex $shellRx
    $uaRx = $null; if ($iocUa.Count -gt 0) { $uaRx = New-Object System.Text.RegularExpressions.Regex ('(?i)' + (($iocUa | ForEach-Object { [regex]::Escape($_) }) -join '|')) }
    # HTTP.sys keeps the current log open, so its LastWriteTime can lag; take files touched from a day before the window and filter lines by their UTC date.
    $logCut = $Since.AddDays(-1); $sinceDay = $Since.ToUniversalTime().ToString('yyyy-MM-dd')
    $shape = 0; $shape200 = 0; $ipHits = @{}; $uaHits = 0; $shellHits = 0; $first = $null; $shapeIps = @{}; $files = @()
    foreach ($ld in ($logDirs | Sort-Object -Unique)) { if (Test-Path -LiteralPath $ld) { $files += @(Get-ChildItem -LiteralPath $ld -Recurse -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { ($_.LastWriteTime -ge $logCut -or $_.CreationTime -ge $logCut) -and $_.Length -le ($MaxLogMBPerFile * 1MB) }) } }
    foreach ($lf in ($files | Sort-Object FullName -Unique)) {
        $fields = $null; $ci = -1; $si = -1
        try {
            foreach ($line in [IO.File]::ReadLines($lf.FullName)) {
                if ($line.StartsWith('#Fields:')) { $fields = $line.Substring(9).Split(' '); $ci = [array]::IndexOf($fields, 'c-ip'); $si = [array]::IndexOf($fields, 'sc-status'); continue }
                if ($line.StartsWith('#')) { continue }
                $parts = $line.Split(' ')
                if ($parts[0] -match '^\d{4}-\d{2}-\d{2}$' -and [string]::CompareOrdinal($parts[0], $sinceDay) -lt 0) { continue }
                $ip = $null; if ($ci -ge 0 -and $ci -lt $parts.Length) { $ip = $parts[$ci] }
                if ($ip -and $iocIp.ContainsKey($ip)) { $ipHits[$ip] = 1 + [int]$ipHits[$ip] }
                if ($uaRx -and $uaRx.IsMatch($line)) { $uaHits++ }
                if ($shellR.IsMatch($line)) { $shellHits++ }
                if ($big.IsMatch($line)) {
                    $shape++; if (-not $first) { $first = ('{0} {1}' -f $parts[0], $parts[1]) }
                    if ($ip) { $shapeIps[$ip] = 1 + [int]$shapeIps[$ip] }
                    if ($si -ge 0 -and $si -lt $parts.Length -and $parts[$si] -eq '200') { $shape200++ }
                }
            }
        } catch { Add-Coverage 'H11' 'IIS log unreadable' ('{0}: {1}' -f $lf.FullName, $_.Exception.Message) }
    }
    Add-Coverage 'H11' 'IIS log files scanned' ('{0} in {1}' -f @($files).Count, (($logDirs | Sort-Object -Unique) -join '; '))
    if ($shape -gt 0) {
        $top = ($shapeIps.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 15 | ForEach-Object { '{0}({1})' -f $_.Key, $_.Value }) -join ', '
        Add-Finding 'H11' 'High' 'NemesIIS request shapes in IIS logs' ('{0} requests (first {1} UTC); {2} logged HTTP 200. Do not trust the status code: exploitation succeeds even when IIS logs 500 (Unit 42) or 404. Top client IPs: {3}' -f $shape, $first, $shape200, $top) @('Unit42', 'Maze', 'Inception')
    } else { Add-Finding 'H11' 'OK' 'NemesIIS request shapes in IIS logs' 'None found. Logs behind a proxy, CDN or load balancer may not show the original request; check those too.' 'Unit42' }
    if ($ipHits.Count -gt 0) { Add-Finding 'H11' 'High' 'Requests from published NemesIIS IOC IP addresses' ((($ipHits.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 15 | ForEach-Object { '{0}({1}): {2}' -f $_.Key, $_.Value, $iocIp[$_.Key] }) -join ' ; ')) @('Kit', 'Lupovis', 'SophosIoc') }
    if ($uaHits -gt 0) { Add-Finding 'H11' 'High' 'Requests with published NemesIIS tool user agents' ('{0} log lines' -f $uaHits) @('Infrawatch', 'Kit') }
    if ($shellHits -gt 0) { Add-Finding 'H11' 'High' 'Requests for published web-shell file names' ('{0} log lines' -f $shellHits) $shellNameSrc }
}

# ------------------------------------------------------------------ H13 IOC file names, and IOC domain/URL text (curated sha1/filename/domain/url rows)
# File names are matched exactly (case-insensitive), so sihosts.exe matches but sihost.exe and iis.exe.log do not.
# Windows system folders are skipped: some published file-name IOCs are ordinary Windows tool names (for example HOSTNAME.EXE).
# Alert-flood hardening:
#   Severity: a domain or URL found only in file or log TEXT is Medium (a mention is not proof of execution or connection).
#             High stays for evidence of execution or connection: file-name matches, running process command lines,
#             the local DNS resolver cache, and live TCP connections to an address the DNS cache maps to an IOC domain.
#   Dedup:    repeated text hits on the same indicator become ONE Medium finding with the occurrence count and the first
#             and last place seen (file path and line number).
#   Matching: whole domains only, on DNS label boundaries. The IOC domain itself and its subdomains match
#             (a.watchtowr.com matches watchtowr.com); notwatchtowr.com and watchtowr.com.evil.tld do not.
#   Exclusions: inside the kit's own folder, -OutputDir, and folders named threat-intel, threat_intel, threatintel, ioc,
#             iocs, indicators, docs or documentation, the H13 TEXT scan skips DOCUMENT-type files only (.md, .txt, .pdf,
#             .csv, .json, .html, .htm, .docx, .doc, .rtf, .xml, .ini, .yaml, .yml and similar). Scripts, executables,
#             server-side pages and web.config in those folders are still text-scanned, and a hit there is High (the
#             severity before this hardening), so a payload dropped into a folder named docs is not hidden.
#             Log files (.log) are never skipped by a folder-name exclusion. -OutputDir is always skipped entirely.
#             -H13NoDefaultExclusions turns the defaults off; -H13ExcludeDir adds folders (its files are skipped whatever
#             their type, as the user asked); -H13IncludeDir scans named folders even if a default exclusion covers them.
if ($iocFileName.Count -gt 0 -or $iocDomain.Count -gt 0 -or $iocUrl.Count -gt 0) {
    $h13Dirs = New-Object System.Collections.Generic.List[string]
    foreach ($d in @($roots) + @("$env:ProgramData", "$env:PUBLIC") + @($tempDirs) + @($tmpRoots)) { if ($d) { $h13Dirs.Add($d) } }
    if (-not $SkipLogScan) { foreach ($d in @($logDirs)) { if ($d) { $h13Dirs.Add($d) } } }
    $sysRx = '(?i)\\Windows\\(System32|SysWOW64|WinSxS|servicing)\\'
    $seen13 = @{}; $nameHits = 0; $textHits = 0; $textOcc = 0; $examined13 = 0; $excluded13 = 0
    $domNeedles = @($iocDomain.Keys)
    $urlNeedles = @($iocUrl.Keys | ForEach-Object { ($_ -replace '^(?i)https?://', '') } | Where-Object { $_.Length -ge 8 })

    # exclusion list
    $kitRoot13 = $null
    $here13 = $PSScriptRoot; if (-not $here13 -and $MyInvocation.MyCommand.Path) { $here13 = Split-Path -Parent $MyInvocation.MyCommand.Path }
    if ($here13) { $kitRoot13 = Split-Path -Parent $here13 }
    $exclPaths = New-Object System.Collections.Generic.List[string]
    $exclNames = @()
    if (-not $H13NoDefaultExclusions) {
        if ($kitRoot13) { $exclPaths.Add($kitRoot13) }
        $exclNames = @('threat-intel', 'threat_intel', 'threatintel', 'ioc', 'iocs', 'indicators', 'docs', 'documentation')
    }
    if ($OutputDir) { $exclPaths.Add($OutputDir) }
    foreach ($x in @($H13ExcludeDir)) { if ($x) { $exclPaths.Add($x) } }
    $inclPaths = @(@($H13IncludeDir) | Where-Object { $_ } | ForEach-Object { try { [IO.Path]::GetFullPath($_) } catch { $_ } })
    $docExt13 = @('.md', '.markdown', '.txt', '.pdf', '.csv', '.json', '.html', '.htm', '.docx', '.doc', '.rtf', '.xml', '.ini', '.yaml', '.yml', '.rst', '.odt')
    # returns '' (scan, Medium), 'skip' (do not text-scan) or 'high' (scan, report High: script/executable in a default-excluded folder)
    function Test-H13Excluded([string]$Full) {
        $ext = [IO.Path]::GetExtension($Full).ToLowerInvariant()
        $isDoc = $docExt13 -contains $ext
        $isLog = $ext -eq '.log'
        foreach ($i in $inclPaths) {
            $ip = $i.TrimEnd('\', '/')
            if ($Full -eq $i -or $Full.StartsWith($ip + '\', [StringComparison]::OrdinalIgnoreCase) -or $Full.StartsWith($ip + '/', [StringComparison]::OrdinalIgnoreCase)) { return '' }
        }
        # -OutputDir: always skipped
        if ($OutputDir) {
            $od = $OutputDir; try { $od = [IO.Path]::GetFullPath($OutputDir) } catch { Write-Verbose $_.Exception.Message }
            $od = $od.TrimEnd('\', '/')
            if ($Full.StartsWith($od + '\', [StringComparison]::OrdinalIgnoreCase) -or $Full.StartsWith($od + '/', [StringComparison]::OrdinalIgnoreCase)) { return 'skip' }
        }
        # user-added exclusions: skip whatever the type
        foreach ($x in @($H13ExcludeDir)) {
            if (-not $x) { continue }
            $xf = $x; try { $xf = [IO.Path]::GetFullPath($x) } catch { Write-Verbose $_.Exception.Message }
            $xf = $xf.TrimEnd('\', '/')
            if ($Full.StartsWith($xf + '\', [StringComparison]::OrdinalIgnoreCase) -or $Full.StartsWith($xf + '/', [StringComparison]::OrdinalIgnoreCase)) { return 'skip' }
        }
        $inDefault = $false
        if (-not $H13NoDefaultExclusions) {
            if ($kitRoot13) {
                $kr = $kitRoot13.TrimEnd('\', '/')
                if ($Full.StartsWith($kr + '\', [StringComparison]::OrdinalIgnoreCase) -or $Full.StartsWith($kr + '/', [StringComparison]::OrdinalIgnoreCase)) { $inDefault = $true }
            }
            if (-not $inDefault -and $exclNames.Count -gt 0) {
                foreach ($seg in ((Split-Path -Parent $Full) -split '[\\/]')) { if ($seg -and ($exclNames -contains $seg.ToLowerInvariant())) { $inDefault = $true; break } }
            }
        }
        if (-not $inDefault) { return '' }
        if ($isLog) { return '' }
        if ($isDoc) { return 'skip' }
        return 'high'
    }

    # whole-domain regex: label boundary before (no letter, digit, hyphen, underscore or a dot that continues a name),
    # optional subdomains, and after it no letter, digit, hyphen, underscore, or a dot followed by another label.
    $domRx = @{}
    foreach ($dn in $domNeedles) { $domRx[$dn] = New-Object System.Text.RegularExpressions.Regex ('(?i)(?<![A-Za-z0-9_-])(?:[A-Za-z0-9_-]+\.)*' + [regex]::Escape($dn) + '(?![A-Za-z0-9_-])(?!\.[A-Za-z0-9_-])') }
    $urlRx = @{}
    # one alternation of the literal indicator strings, used only to skip lines that cannot match (see the line loop)
    $preRx13 = New-Object System.Text.RegularExpressions.Regex ('(?i)(?:' + ((@($domNeedles) + @($urlNeedles) | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')')
    foreach ($un in $urlNeedles) { $urlRx[$un] = New-Object System.Text.RegularExpressions.Regex ('(?i)(?<![A-Za-z0-9._-])' + [regex]::Escape($un) + '(?![A-Za-z0-9._~%/+-])') }

    # H13 fast text matcher: same counts as the per-indicator regular expressions, without running ~330 regexes per line.
    # Literal, case-insensitive (ordinal) substring search with an Aho-Corasick automaton, then the same boundary rules:
    #   domain: (?<![A-Za-z0-9_-])(?:[A-Za-z0-9_-]+\.)*<domain>(?![A-Za-z0-9_-])(?!\.[A-Za-z0-9_-])
    #   url:    (?<![A-Za-z0-9._-])<url>(?![A-Za-z0-9._~%/+-])
    # Domain needles are counted before URL needles, as in the original loop. Repeated URL needles count again, as before.
    # If the type cannot be compiled, or a line holds a non-ASCII character, the original regex loop is used for that line.
    # Indicators with non-ASCII characters cannot occur in an ASCII line, so they do not disable the fast path.
    $h13Fast = $false
    $h13ac = $null
    try {
        $acSrc = @'
using System;
using System.Collections.Generic;
public class NemH13AC {
    List<Dictionary<char,int>> next = new List<Dictionary<char,int>>();
    List<int> fail = new List<int>();
    List<List<int>> outp = new List<List<int>>();
    string[] pats; int[] mult; bool[] isDom; int[] plen;
    static char Low(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
    static bool W(char c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'; }
    static bool U(char c) { return W(c) || c == '.'; }
    static bool UR(char c) { return U(c) || c == '~' || c == '%' || c == '/' || c == '+'; }
    static bool DR(string s, int e) { if (e >= s.Length) return false; if (W(s[e])) return true; if (s[e] == '.' && e + 1 < s.Length && W(s[e + 1])) return true; return false; }
    int NewNode() { next.Add(new Dictionary<char,int>()); fail.Add(0); outp.Add(null); return next.Count - 1; }
    public NemH13AC(string[] doms, string[] urls) {
        List<string> p = new List<string>(); List<int> m = new List<int>(); List<bool> d = new List<bool>();
        Dictionary<string,int> idx = new Dictionary<string,int>(StringComparer.Ordinal);
        foreach (string x in doms) { string k = "d:" + x.ToLowerInvariant(); if (idx.ContainsKey(k)) { m[idx[k]]++; } else { idx[k] = p.Count; p.Add(x.ToLowerInvariant()); m.Add(1); d.Add(true); } }
        foreach (string x in urls) { string k = "u:" + x.ToLowerInvariant(); if (idx.ContainsKey(k)) { m[idx[k]]++; } else { idx[k] = p.Count; p.Add(x.ToLowerInvariant()); m.Add(1); d.Add(false); } }
        pats = p.ToArray(); mult = m.ToArray(); isDom = d.ToArray(); plen = new int[pats.Length];
        NewNode();
        for (int i = 0; i < pats.Length; i++) {
            plen[i] = pats[i].Length; int cur = 0;
            foreach (char ch0 in pats[i]) { char ch = Low(ch0); int nx; if (!next[cur].TryGetValue(ch, out nx)) { nx = NewNode(); next[cur][ch] = nx; } cur = nx; }
            if (outp[cur] == null) outp[cur] = new List<int>(); outp[cur].Add(i);
        }
        Queue<int> q = new Queue<int>();
        foreach (KeyValuePair<char,int> kv in next[0]) { fail[kv.Value] = 0; q.Enqueue(kv.Value); }
        while (q.Count > 0) {
            int r = q.Dequeue();
            foreach (KeyValuePair<char,int> kv in next[r]) {
                int s = kv.Value; q.Enqueue(s); int f = fail[r];
                while (f != 0 && !next[f].ContainsKey(kv.Key)) f = fail[f];
                int t; if (next[f].TryGetValue(kv.Key, out t) && t != s) fail[s] = t; else fail[s] = 0;
                if (outp[fail[s]] != null) { if (outp[s] == null) outp[s] = new List<int>(); outp[s].AddRange(outp[fail[s]]); }
            }
        }
    }
    public static bool AllAscii(string s) { for (int i = 0; i < s.Length; i++) if (s[i] > 127) return false; return true; }
    public bool AllAsciiNeedles() { foreach (string p in pats) if (!AllAscii(p)) return false; return true; }
    // returns false when the line has a non-ASCII character (caller then uses the regex loop)
    public bool Count(string s, Dictionary<string,int> domCounts, Dictionary<string,int> urlCounts) {
        if (!AllAscii(s)) return false;
        domCounts.Clear(); urlCounts.Clear();
        int cur = 0; int[] lastEnd = new int[pats.Length];
        for (int i = 0; i < s.Length; i++) {
            char ch = Low(s[i]); int nx;
            while (cur != 0 && !next[cur].ContainsKey(ch)) cur = fail[cur];
            if (next[cur].TryGetValue(ch, out nx)) cur = nx; else cur = 0;
            List<int> o = outp[cur]; if (o == null) continue;
            foreach (int pi in o) {
                int b = i - plen[pi] + 1; int e = i + 1; bool ok;
                if (isDom[pi]) ok = (b == 0 || !W(s[b - 1])) && !DR(s, e);
                else ok = (b == 0 || !U(s[b - 1])) && (e >= s.Length || !UR(s[e]));
                if (!ok) continue;
                if (b < lastEnd[pi]) continue;   // regex Matches() are non-overlapping
                lastEnd[pi] = e;
                Dictionary<string,int> t = isDom[pi] ? domCounts : urlCounts;
                int c; t.TryGetValue(pats[pi], out c); t[pats[pi]] = c + 1;   // repeated needles are counted again by the caller's needle loops
            }
        }
        return true;
    }
}
'@
        Add-Type -TypeDefinition $acSrc -Language CSharp -ErrorAction Stop
        $h13ac = New-Object NemH13AC ([string[]]@($domNeedles), [string[]]@($urlNeedles))
        $h13Fast = $true
    } catch { $h13Fast = $false; Write-Verbose ('H13 fast matcher unavailable, using regex loop: {0}' -f $_.Exception.Message) }
    $h13DomC = New-Object 'System.Collections.Generic.Dictionary[string,int]' ([StringComparer]::Ordinal)
    $h13UrlC = New-Object 'System.Collections.Generic.Dictionary[string,int]' ([StringComparer]::Ordinal)
    $h13DomKey = @{}; foreach ($dn in $domNeedles) { $h13DomKey[$dn.ToLowerInvariant()] = $dn }
    $h13UrlKey = @{}; foreach ($un in $urlNeedles) { $h13UrlKey[$un.ToLowerInvariant()] = $un }
    # text hits aggregated per indicator: count, first and last place (path:line)
    $agg = [ordered]@{}
    $aggHigh = [ordered]@{}   # text hits in scripts/executables inside default-excluded folders: High
    function Add-TextHit([string]$Indicator, [string]$Where, [string]$File, [switch]$High) {
        $tbl = if ($High) { $aggHigh } else { $agg }
        if (-not $tbl.Contains($Indicator)) { $tbl[$Indicator] = [pscustomobject]@{ Count = 0; First = $Where; Last = $Where; Files = (New-Object System.Collections.Generic.List[string]) } }
        $a = $tbl[$Indicator]; $a.Count++; $a.Last = $Where
        if (-not $a.Files.Contains($File)) { $a.Files.Add($File) }
    }
    function Get-H13Strings([string]$Path) {
        # printable ASCII and UTF-16LE strings (6+ chars) from a binary, like the 'strings' tool; read-only
        $bytes = [IO.File]::ReadAllBytes($Path)
        $t1 = [Text.Encoding]::ASCII.GetString($bytes); $t2 = [Text.Encoding]::Unicode.GetString($bytes)
        $out = New-Object System.Collections.Generic.List[string]
        foreach ($m in [regex]::Matches($t1, '[\x20-\x7e]{6,}')) { $out.Add($m.Value) }
        foreach ($m in [regex]::Matches($t2, '[\x20-\x7e]{6,}')) { $out.Add($m.Value) }
        return $out.ToArray()
    }

    foreach ($d in ($h13Dirs | Sort-Object -Unique)) {
        foreach ($f in (Get-ItemListSafe $d '*' -Recurse)) {
            if ($f.PSIsContainer -or $seen13.ContainsKey($f.FullName)) { continue }
            $seen13[$f.FullName] = 1
            if ($f.FullName -match $sysRx) { continue }
            $examined13++
            $exMode13 = Test-H13Excluded $f.FullName
            if ($exMode13 -eq 'skip') { $excluded13++ }
            $n = $f.Name.ToLowerInvariant()
            if ($iocFileName.ContainsKey($n)) {
                $nameHits++
                Add-Finding 'H13' 'High' 'File name matches a published IOC file name' ('{0} ({1:u}): {2}' -f $f.FullName, $f.LastWriteTime, $iocFileName[$n]) 'Kit'
                $SuspectFiles.Add($f.FullName)
            }
            $binExt13 = $n -match '\.(exe|dll)$'
            $scanExt13 = $n -match '\.(ps1|psm1|psd1|bat|cmd|vbs|vbe|js|jse|wsf|hta|txt|config|aspx|asp|ashx|asmx|php|xml|json|ini|log)$'
            # binaries are string-scanned only inside default-excluded folders (where scripts are checked at High)
            if ($exMode13 -ne 'skip' -and ($domNeedles.Count + $urlNeedles.Count) -gt 0 -and $f.Length -lt 5MB -and ($scanExt13 -or ($binExt13 -and $exMode13 -eq 'high'))) {
                $lines = $null
                try { if ($binExt13) { $lines = @(Get-H13Strings $f.FullName) } else { $lines = [IO.File]::ReadAllLines($f.FullName) } } catch { Write-Verbose $_.Exception.Message }
                if ($lines) {
                    $fileHit = $false
                    for ($li = 0; $li -lt $lines.Length; $li++) {
                        $txt = $lines[$li]; if (-not $txt) { continue }
                        $where = '{0}:{1}' -f $f.FullName, ($li + 1)
                        $hi = ($exMode13 -eq 'high')
                        $doneFast = $false
                        if ($h13Fast) {
                            # Fast path (same counts): literal multi-pattern search plus the same boundary rules.
                            if ($h13ac.Count($txt, $h13DomC, $h13UrlC)) {
                                $doneFast = $true
                                if ($h13DomC.Count + $h13UrlC.Count -gt 0) {
                                    foreach ($dn in $domNeedles) { $c = 0; if ($h13DomC.TryGetValue($dn.ToLowerInvariant(), [ref]$c)) { for ($k = 0; $k -lt $c; $k++) { Add-TextHit $dn $where $f.FullName -High:$hi; $fileHit = $true } } }
                                    foreach ($un in $urlNeedles) { $c = 0; if ($h13UrlC.TryGetValue($un.ToLowerInvariant(), [ref]$c)) { for ($k = 0; $k -lt $c; $k++) { Add-TextHit ('url:' + $un) $where $f.FullName -High:$hi; $fileHit = $true } } }
                                }
                            }
                        }
                        if (-not $doneFast) {
                        # Speed pre-filter (same results): every domain and URL pattern requires its literal indicator text,
                        # so a line that contains none of the indicator strings cannot match any of them and skips the regex loop.
                        if (-not $preRx13.IsMatch($txt)) { continue }
                        foreach ($dn in $domNeedles) { $c = $domRx[$dn].Matches($txt).Count; for ($k = 0; $k -lt $c; $k++) { Add-TextHit $dn $where $f.FullName -High:$hi; $fileHit = $true } }
                        foreach ($un in $urlNeedles) { $c = $urlRx[$un].Matches($txt).Count; for ($k = 0; $k -lt $c; $k++) { Add-TextHit ('url:' + $un) $where $f.FullName -High:$hi; $fileHit = $true } }
                        }
                    }
                    if ($fileHit) { $textHits++; $SuspectFiles.Add($f.FullName) }
                }
            }
        }
    }
    foreach ($ind in @($agg.Keys)) {
        $a = $agg[$ind]; $textOcc += $a.Count
        $label = $ind -replace '^url:', ''
        $places = if ($a.Count -eq 1 -or $a.First -eq $a.Last) { 'seen at {0}' -f $a.First } else { 'first {0}; last {1}' -f $a.First, $a.Last }
        Add-Finding 'H13' 'Medium' 'File or log text mentions a published IOC domain or URL' ('{0}: {1} occurrence(s) in {2} file(s); {3}. Text mention only (Medium); look for execution or connection evidence.' -f $label, $a.Count, $a.Files.Count, $places) 'Kit'
        # coverage lists EVERY file that mentions the indicator (exact full paths, separated by ' | '), not only first and last
        Add-Coverage 'H13' ('Text-hit files for ' + $label) ($a.Files -join ' | ')
    }
    foreach ($ind in @($aggHigh.Keys)) {
        $a = $aggHigh[$ind]; $textOcc += $a.Count
        $label = $ind -replace '^url:', ''
        $places = if ($a.Count -eq 1 -or $a.First -eq $a.Last) { 'seen at {0}' -f $a.First } else { 'first {0}; last {1}' -f $a.First, $a.Last }
        Add-Finding 'H13' 'High' 'Script or executable in a default-excluded folder contains a published IOC domain or URL' ('{0}: {1} occurrence(s) in {2} file(s); {3}.' -f $label, $a.Count, $a.Files.Count, $places) 'Kit'
        Add-Coverage 'H13' ('Text-hit files (High, excluded-folder scripts) for ' + $label) ($a.Files -join ' | ')
    }
    Add-Coverage 'H13' 'Files examined for IOC file names / domain-URL text' ('{0}; name hits {1}; files with text hits {2}; text occurrences {3} in {4} indicator(s); text scan skipped by H13 exclusions {5}' -f $examined13, $nameHits, $textHits, $textOcc, $agg.Count, $excluded13)
    Add-Coverage 'H13' 'H13 exclusions' ('{0}; folder names {1}; added {2}; included anyway {3}' -f (($exclPaths | ForEach-Object { $_ }) -join '; '), ($exclNames -join ','), (@($H13ExcludeDir) -join ','), (@($H13IncludeDir) -join ','))

    if ($domNeedles.Count -gt 0) {
        $pl = @(); try { $pl = @(Get-CimInstance Win32_Process -ErrorAction Stop) } catch { $pl = @() }
        $procHits = 0
        foreach ($p in $pl) {
            $cmd = [string]$p.CommandLine; if (-not $cmd) { continue }
            $hitD = @($domNeedles | Where-Object { $domRx[$_].IsMatch($cmd) })
            if ($hitD.Count -gt 0) { $procHits++; Add-Finding 'H13' 'High' 'Running process command line contains a published IOC domain' ('PID {0} {1}: {2} [{3}]' -f $p.ProcessId, $p.Name, $cmd, ($hitD -join ', ')) 'Kit' }
        }
        Add-Coverage 'H13' 'Running processes checked for IOC domains' ('{0} processes, {1} hits' -f $pl.Count, $procHits)
        $dnsMap = @{}   # IP -> IOC domain (or subdomain) it resolved to, from the local DNS cache
        if (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue) {
            try {
                $dns = @(Get-DnsClientCache -ErrorAction Stop)
                $dnsAgg = [ordered]@{}
                foreach ($x in $dns) {
                    $e = ([string]$x.Entry).ToLowerInvariant().TrimEnd('.')
                    $m = @($domNeedles | Where-Object { $e -eq $_ -or $e.EndsWith('.' + $_) })
                    if ($m.Count -gt 0) {
                        $key = $m[0]; if (-not $dnsAgg.Contains($key)) { $dnsAgg[$key] = New-Object System.Collections.Generic.List[string] }
                        if (-not $dnsAgg[$key].Contains([string]$x.Entry)) { $dnsAgg[$key].Add([string]$x.Entry) }
                        $ipd = [string]$x.Data; if ($ipd) { $dnsMap[$ipd] = $e }
                    }
                }
                $dnsSev = if ($DnsCacheAsMedium) { 'Medium' } else { 'High' }
                foreach ($key in @($dnsAgg.Keys)) { Add-Finding 'H13' $dnsSev 'Published IOC domain in the local DNS resolver cache' ('{0}: {1} cache entry(ies): {2}' -f $key, $dnsAgg[$key].Count, ($dnsAgg[$key] -join ', ')) 'Kit' }
                Add-Coverage 'H13' 'DNS resolver cache entries checked' ('{0} entries, {1} IOC domain(s) hit' -f $dns.Count, $dnsAgg.Count)
            } catch { Add-Coverage 'H13' 'DNS resolver cache' ('not readable: {0}' -f $_.Exception.Message) }
        } else { Add-Coverage 'H13' 'DNS resolver cache' 'Get-DnsClientCache not available' }
        if ($dnsMap.Count -gt 0 -and (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue)) {
            try {
                $conns = @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { $dnsMap.ContainsKey([string]$_.RemoteAddress) })
                # Dedup by remote IP + remote port, with a count. Only Established connections are reported as "Live" (High).
                # Connections in other states (TimeWait, CloseWait, FinWait*, LastAck, Closing, ...) are closed or closing: Medium.
                # FALSE POSITIVES: an IOC domain hosted on a shared CDN or shared hosting IP means unrelated sites on the same
                # IP are flagged too. Confirm the connection belongs to the IOC domain (process, SNI, proxy logs) before acting.
                $tcpAgg = [ordered]@{}
                foreach ($c in $conns) {
                    $k = '{0}|{1}' -f $c.RemoteAddress, $c.RemotePort
                    if (-not $tcpAgg.Contains($k)) { $tcpAgg[$k] = [pscustomobject]@{ IP = [string]$c.RemoteAddress; Port = [string]$c.RemotePort; Domain = $dnsMap[[string]$c.RemoteAddress]; Total = 0; Established = 0; States = (New-Object System.Collections.Generic.List[string]); Pids = (New-Object System.Collections.Generic.List[string]) } }
                    $t = $tcpAgg[$k]; $t.Total++
                    $st = [string]$c.State
                    if ($st -eq 'Established') { $t.Established++ }
                    if (-not $t.States.Contains($st)) { $t.States.Add($st) }
                    $pd = [string]$c.OwningProcess; if (-not $t.Pids.Contains($pd)) { $t.Pids.Add($pd) }
                }
                $cdnNote = 'Note: shared CDN/hosting IPs can cause false Highs; confirm the connection belongs to the IOC domain.'
                foreach ($k in @($tcpAgg.Keys)) {
                    $t = $tcpAgg[$k]
                    if ($t.Established -gt 0) {
                        Add-Finding 'H13' 'High' 'Live TCP connection to an address the DNS cache maps to a published IOC domain' ('{0}:{1} ({2}): {3} connection(s), {4} established; states {5}; PID(s) {6}. {7}' -f $t.IP, $t.Port, $t.Domain, $t.Total, $t.Established, ($t.States -join ','), ($t.Pids -join ','), $cdnNote) 'Kit'
                    } else {
                        Add-Finding 'H13' 'Medium' 'Closed or closing TCP connection to an address the DNS cache maps to a published IOC domain' ('{0}:{1} ({2}): {3} connection(s), none established; states {4}; PID(s) {5}. {6}' -f $t.IP, $t.Port, $t.Domain, $t.Total, ($t.States -join ','), ($t.Pids -join ','), $cdnNote) 'Kit'
                    }
                }
                Add-Coverage 'H13' 'Live TCP connections checked against IOC domains in the DNS cache' ('{0} connections, {1} remote IP:port pair(s)' -f $conns.Count, $tcpAgg.Count)
            } catch { Add-Coverage 'H13' 'Live TCP connections' ('not readable: {0}' -f $_.Exception.Message) }
        } else { Add-Coverage 'H13' 'Live TCP connections' 'not checked (no IOC domain in the DNS cache, or Get-NetTCPConnection not available)' }
    }
}

# ------------------------------------------------------------------ H12 hashes
$hashed = 0
if ($iocHash.Count -gt 0) {
    foreach ($f in ($SuspectFiles | Sort-Object -Unique)) {
        try { $h = (Get-FileHash -LiteralPath $f -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant(); $hashed++; if ($iocHash.ContainsKey($h)) { Add-Finding 'H12' 'Critical' 'File matches a published NemesIIS SHA-256' ('{0} = {1} ({2})' -f $f, $h, $iocHash[$h]) 'Kit' } }
        catch { Write-Verbose $_.Exception.Message }
    }
}
$hashedSha1 = 0
if ($iocSha1.Count -gt 0) {
    foreach ($f in ($SuspectFiles | Sort-Object -Unique)) {
        try { $h1 = (Get-FileHash -LiteralPath $f -Algorithm SHA1 -ErrorAction Stop).Hash.ToLowerInvariant(); $hashedSha1++; if ($iocSha1.ContainsKey($h1)) { Add-Finding 'H12' 'Critical' 'File matches a published NemesIIS SHA-1' ('{0} = {1} ({2})' -f $f, $h1, $iocSha1[$h1]) 'Kit' } }
        catch { Write-Verbose $_.Exception.Message }
    }
}
Add-Coverage 'H12' 'Suspicious files hashed (SHA-1)' ([string]$hashedSha1)
Add-Coverage 'H12' 'Suspicious files hashed' ([string]$hashed)

# ------------------------------------------------------------------ report (the only writes this script makes)
$order = @{ Critical = 0; High = 1; Medium = 2; Info = 3; OK = 4 }
$sorted = @($Findings | Sort-Object @{ Expression = { $order[$_.Severity] } }, Id)
$counts = [ordered]@{}; foreach ($s in 'Critical', 'High', 'Medium', 'Info', 'OK') { $counts[$s] = @($Findings | Where-Object { $_.Severity -eq $s }).Count }
$verdict = 'No High or Critical findings. This does not prove the server is clean.'
if ($counts['Critical'] -gt 0) { $verdict = 'CRITICAL findings: treat this server as compromised. Follow response\RESPONSE_PLAYBOOK.md (contain, preserve evidence, then call for help).' }
elseif ($counts['High'] -gt 0) { $verdict = 'HIGH findings: investigate before trusting this server. See response\RESPONSE_PLAYBOOK.md.' }
$report = [ordered]@{
    Tool = 'Hunt-NemesIISCompromise.ps1'; Version = '1.0 (2026-12-14)'; Cve = 'CVE-2026-142748'; Host = $env:COMPUTERNAME
    Time = (Get-Date).ToString('o'); Since = $Since.ToString('o'); ReadOnly = $true; Exchange = $isExchange; SharePoint = $isSharePoint
    Counts = $counts; Verdict = $verdict; Findings = $sorted; Coverage = $Coverage.ToArray()
}
$sorted | Format-Table -AutoSize -Wrap Severity, Id, Check, Evidence | Out-String -Width 220 | Write-Host
Write-Host ('Summary: {0} Critical, {1} High, {2} Medium. {3}' -f $counts['Critical'], $counts['High'], $counts['Medium'], $verdict)
try {
    if (-not (Test-Path -LiteralPath $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null }
    $jsonPath = Join-Path $OutputDir 'nemesiis-hunt.json'; $htmlPath = Join-Path $OutputDir 'nemesiis-hunt.html'
    $report | ConvertTo-Json -Depth 6 | Out-File -LiteralPath $jsonPath -Encoding utf8
    Add-Type -AssemblyName System.Web
    $enc = { param($s) [System.Web.HttpUtility]::HtmlEncode([string]$s) }
    $rows = ($sorted | ForEach-Object { '<tr class="{0}"><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td class="src">{4}</td></tr>' -f $_.Severity, (& $enc $_.Id), (& $enc $_.Check), (& $enc $_.Evidence), (& $enc $_.Sources) }) -join [Environment]::NewLine
    $cov = ($Coverage | ForEach-Object { '<tr><td>{0}</td><td>{1}</td><td>{2}</td></tr>' -f (& $enc $_.Id), (& $enc $_.Area), (& $enc $_.Status) }) -join [Environment]::NewLine
    $html = @"
<!DOCTYPE html><html><head><meta charset="utf-8"><title>NemesIIS compromise hunt - $(& $enc $env:COMPUTERNAME)</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:4px 6px;vertical-align:top;font-size:13px}
th{background:#eee}.Critical td:first-child{background:#b00020;color:#fff}.High td:first-child{background:#e65100;color:#fff}.Medium td:first-child{background:#f9a825}.OK td:first-child{background:#2e7d32;color:#fff}.src{font-size:11px;word-break:break-all}</style></head><body>
<h1>NemesIIS (CVE-2026-142748) compromise hunt</h1>
<p>Host <b>$(& $enc $env:COMPUTERNAME)</b> &middot; run $(& $enc $report.Time) &middot; window since $(& $enc $report.Since) &middot; read-only: nothing on the server was changed.</p>
<p><b>$(& $enc $verdict)</b><br>Critical $($counts['Critical']) &middot; High $($counts['High']) &middot; Medium $($counts['Medium']) &middot; Info $($counts['Info']) &middot; OK $($counts['OK'])</p>
<p>A clean result is not proof of a clean server. Community tool: test it first and use it only if it fits your needs. Not a replacement for Microsoft's update or a professional investigation.</p>
<h2>Findings</h2><table><tr><th>Severity</th><th>Check</th><th>Finding</th><th>Evidence</th><th>Source</th></tr>
$rows
</table><h2>Coverage (what could and could not be checked)</h2><table><tr><th>Check</th><th>Area</th><th>Status</th></tr>
$cov
</table></body></html>
"@
    $html | Out-File -LiteralPath $htmlPath -Encoding utf8
    # Chain of custody: SHA-256 of both reports, written next to them in sha256sum format.
    $sums = foreach ($rp in $jsonPath, $htmlPath) { '{0}  {1}' -f (Get-FileHash -LiteralPath $rp -Algorithm SHA256).Hash.ToLowerInvariant(), (Split-Path -Leaf $rp) }
    $sums | Out-File -LiteralPath (Join-Path $OutputDir 'nemesiis-hunt.sha256') -Encoding ascii
    Write-Host ('Reports: {0} and {1}' -f $jsonPath, $htmlPath)
    $sums | ForEach-Object { Write-Host ('SHA-256 ' + $_) }
} catch { Write-Warning ('Could not write the report: {0}' -f $_.Exception.Message) }
if ($counts['Critical'] -gt 0) { exit 2 } elseif ($counts['High'] -gt 0) { exit 1 } else { exit 0 }
