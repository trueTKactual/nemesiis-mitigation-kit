<#
.SYNOPSIS
    CI test for response\Hunt-NemesIISCompromise.ps1 on an ephemeral GitHub-hosted Windows runner.
.DESCRIPTION
    1. Clean baseline: runs the hunt on a freshly built IIS server and requires zero Critical/High findings,
       and proves the hunt changed nothing (config hashes, task list, local users, web-root file list).
    2. Plants HARMLESS marker files whose NAMES or PATHS match published indicators. Every planted file holds only the
       text "BENIGN TEST MARKER" - none is a web shell, none runs code. Also registers one DISABLED scheduled task
       (action: cmd.exe /c rem), creates one throwaway local admin on this throwaway runner, sends one POST with a
       junk __VIEWSTATE (not a payload), and sends benign GET requests carrying a published tool user-agent string.
    3. Runs the hunt again and requires every expected detection.
    Never run this on a real server. It is for disposable CI runners only.
#>
[CmdletBinding()]
param([int]$Port = 8080, [string]$Site = 'C:\inetpub\nemesiis-sample')
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$hunt = Join-Path $repo 'response\Hunt-NemesIISCompromise.ps1'
$out = Join-Path $env:RUNNER_TEMP 'nemesiis-hunt-results'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$results = New-Object System.Collections.Generic.List[object]
function Assert-That([string]$Name, [bool]$Ok, [string]$Detail = '') {
    $results.Add([pscustomobject]@{ Test = $Name; Pass = $Ok; Detail = $Detail })
    $tag = if ($Ok) { 'PASS' } else { 'FAIL' }
    Write-Output ('[{0}] {1} {2}' -f $tag, $Name, $Detail)
}
function Invoke-Hunt([string]$Label, [datetime]$Since) {
    $dir = Join-Path $out $Label
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $hunt -OutputDir $dir -Since $Since.ToString('o') | Out-File -LiteralPath (Join-Path $out ($Label + '.console.txt')) -Encoding utf8
    $code = $LASTEXITCODE
    $json = Get-Content -LiteralPath (Join-Path $dir 'nemesiis-hunt.json') -Raw | ConvertFrom-Json
    return [pscustomobject]@{ Code = $code; Json = $json; Dir = $dir }
}
function Get-Snapshot {
    $h = @{}
    foreach ($f in @("$env:WINDIR\System32\inetsrv\config\applicationHost.config") + @(Get-ChildItem -LiteralPath $Site -Recurse -File -Force | ForEach-Object { $_.FullName })) { $h[$f] = (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash }
    $h['#tasks'] = ((Get-ScheduledTask | ForEach-Object { $_.TaskPath + $_.TaskName }) | Sort-Object) -join ';'
    $h['#users'] = ((Get-LocalUser | ForEach-Object { $_.Name + ':' + $_.Enabled }) | Sort-Object) -join ';'
    $h['#admins'] = ((Get-LocalGroupMember -Group Administrators | ForEach-Object { $_.Name }) | Sort-Object) -join ';'
    return $h
}
function Compare-Snapshot($a, $b) { $d = @(); foreach ($k in ($a.Keys + $b.Keys | Sort-Object -Unique)) { if ($a[$k] -ne $b[$k]) { $d += $k } }; return ,$d }

# ---------------------------------------------------------------- 0. warm up the site so IIS has a log and a worker
(Invoke-WebRequest -UseBasicParsing "http://localhost:$Port/default.aspx").StatusCode | Out-Null
Start-Sleep -Seconds 2
$since = (Get-Date).AddMinutes(-1)
Write-Output ('Hunt window for clean baseline and planted run starts {0:o}' -f $since)

# ---------------------------------------------------------------- 1. clean baseline + read-only proof
$before = Get-Snapshot
$clean = Invoke-Hunt 'clean' $since
$after = Get-Snapshot
$diff = Compare-Snapshot $before $after
Assert-That 'read-only: config, web root, tasks, users, admins unchanged by the hunt' ($diff.Count -eq 0) ($diff -join ', ')
Assert-That 'reports: JSON and HTML written' ((Test-Path (Join-Path $clean.Dir 'nemesiis-hunt.json')) -and (Test-Path (Join-Path $clean.Dir 'nemesiis-hunt.html')))
Assert-That 'reports: JSON says ReadOnly' ([bool]$clean.Json.ReadOnly)
$sumFile = Join-Path $clean.Dir 'nemesiis-hunt.sha256'
$sumOk = $false
if (Test-Path -LiteralPath $sumFile) { $sumOk = $true; foreach ($ln in (Get-Content -LiteralPath $sumFile)) { $hx, $nm = $ln -split '  ', 2; if ((Get-FileHash -LiteralPath (Join-Path $clean.Dir $nm) -Algorithm SHA256).Hash.ToLowerInvariant() -ne $hx) { $sumOk = $false } } }
Assert-That 'reports: SHA-256 file matches JSON and HTML (chain of custody)' $sumOk
$cleanBad = @($clean.Json.Findings | Where-Object { $_.Severity -eq 'Critical' -or $_.Severity -eq 'High' })
Assert-That 'clean server: zero Critical/High findings' ($cleanBad.Count -eq 0) (($cleanBad | ForEach-Object { '{0}:{1}:{2}' -f $_.Severity, $_.Check, $_.Evidence }) -join ' || ')
$cleanMed = @($clean.Json.Findings | Where-Object { $_.Severity -eq 'Medium' })
Assert-That 'clean server: zero Medium findings' ($cleanMed.Count -eq 0) (($cleanMed | ForEach-Object { '{0}:{1}' -f $_.Check, $_.Evidence }) -join ' || ')
Assert-That 'clean server: exit code 0' ($clean.Code -eq 0) ("exit $($clean.Code)")
Assert-That 'every finding cites a source' (@($clean.Json.Findings | Where-Object { -not $_.Sources }).Count -eq 0)

# Informational only: the same clean runner with the default window (Dec 8, 2026). The runner image and the sample
# site were built after Dec 8, so new files/accounts inside that window are EXPECTED here; listed, not asserted.
$wide = Invoke-Hunt 'clean-default-window' (Get-Date '2026-12-08')
Write-Output ('INFO default-window run on clean runner: Critical {0}, High {1}, Medium {2}' -f $wide.Json.Counts.Critical, $wide.Json.Counts.High, $wide.Json.Counts.Medium)
@($wide.Json.Findings | Where-Object { $_.Severity -ne 'Info' -and $_.Severity -ne 'OK' }) | Select-Object -First 25 | ForEach-Object { Write-Output ('  INFO {0} {1}: {2}' -f $_.Severity, $_.Check, $_.Evidence) }

# ---------------------------------------------------------------- 2. plant harmless markers
$marker = 'BENIGN TEST MARKER - not a web shell, not malware. nemesiis-countermeasure CI fixture.'
$planted = @(
    (Join-Path $Site 'g0123456789.aspx'),                     # Infrawatch g<10 hex>.aspx name
    (Join-Path $Site 'files\win_upd.aspx'),                   # Sophos IOC name
    'C:\inetpub\wwwroot\_vti_a1b2c3.aspx',                    # Maze name pattern
    (Join-Path $Site 'newpage.aspx'),                         # generic new page inside the window
    (Join-Path $Site 'files\budget.xlsx.sorry'),              # Sorry encrypted-file extension
    'C:\ProgramData\DeviceHealth_marker_0a1b2c3d4e.txt',      # Sophos .sorry loader marker
    'C:\RECOVERY INFORMATION.txt'                             # Weaxor ransom note name
)
foreach ($p in $planted) { $pd = Split-Path -Parent $p; if (-not (Test-Path -LiteralPath $pd)) { New-Item -ItemType Directory -Force -Path $pd | Out-Null }; Set-Content -LiteralPath $p -Value $marker -Encoding ascii }
New-Item -ItemType Directory -Force -Path 'C:\ProgramData\DeviceHealth_0a1b2c3d4e' | Out-Null   # Sophos/Unit 42 loader folder name
New-Item -ItemType Directory -Force -Path "$env:WINDIR\Temp\H_a1b2c3" | Out-Null              # Unit 42 staging folder name
# Disabled task whose NAME matches the published .sorry task; its action does nothing.
$act = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c rem benign-test-marker'
$set = New-ScheduledTaskSettingsSet -Disable
Register-ScheduledTask -TaskPath '\Microsoft\Windows\DeviceHealth\' -TaskName 'D0a1b2c3d4e' -Action $act -Settings $set -Description $marker | Out-Null
# Throwaway local admin on a throwaway runner (Security 4720 / 4732), with auditing switched on first.
& auditpol.exe /set /subcategory:'User Account Management' /success:enable | Out-Null
& auditpol.exe /set /subcategory:'Security Group Management' /success:enable | Out-Null
New-LocalUser -Name 'nemhunt-ci' -NoPassword -Description 'CI fixture' | Out-Null
Add-LocalGroupMember -Group 'Administrators' -Member 'nemhunt-ci'
# A Web Forms page so a junk ViewState can raise ASP.NET event 1316 / 4009 (verification failed). The junk is not a payload.
Copy-Item -Force (Join-Path $repo 'tests\hunt-fixtures\vs.aspx') (Join-Path $Site 'vs.aspx')
$page = (Invoke-WebRequest -UseBasicParsing "http://localhost:$Port/vs.aspx").Content
$gen = ''; if ($page -match 'id="__VIEWSTATEGENERATOR" value="([^"]*)"') { $gen = $Matches[1] }
$realVs = ''; if ($page -match 'id="__VIEWSTATE" value="([^"]*)"') { $realVs = $Matches[1] }
# Junk: the page's own ViewState with its last 8 characters replaced, so the MAC check fails. It carries no payload.
$junkVs = 'AAAAAAAA'; if ($realVs.Length -gt 12) { $junkVs = $realVs.Substring(0, $realVs.Length - 8) + 'AAAAAAA=' }
$vsStatus = $null
try { $r = Invoke-WebRequest -UseBasicParsing -Method Post -Uri "http://localhost:$Port/vs.aspx" -Body @{ __VIEWSTATE = $junkVs; __VIEWSTATEGENERATOR = $gen; b1 = 'Post' }; $vsStatus = $r.StatusCode }
catch { if ($_.Exception.Response) { $vsStatus = [int]$_.Exception.Response.StatusCode } }
Write-Output ('junk ViewState POST returned HTTP {0}' -f $vsStatus)
# Benign GETs that leave published indicators in the IIS log: tool user agent, shell name, and a query naming the WinSxS target.
foreach ($u in "http://localhost:$Port/default.aspx?q=aspnet_webadmin", "http://localhost:$Port/g0123456789.aspx") {
    try { Invoke-WebRequest -UseBasicParsing -Uri $u -UserAgent 'nemesiis-cve-2026-142748-poc' | Out-Null } catch { Write-Output ('GET {0}: {1}' -f $u, $_.Exception.Message) }
}
# Make HTTP.sys write its buffered IIS log lines: flush, wait, and if the log is still empty restart IIS (a disposable runner).
function Get-LogBytes { $s = 0; Get-ChildItem 'C:\inetpub\logs\LogFiles' -Recurse -Filter *.log -ErrorAction SilentlyContinue | ForEach-Object { $s += $_.Length }; return $s }
Write-Output ('netsh flush: ' + ((& netsh.exe http flush logbuffer) -join ' '))
for ($i = 0; $i -lt 12 -and (Get-LogBytes) -eq 0; $i++) { Start-Sleep -Seconds 5; & netsh.exe http flush logbuffer | Out-Null }
if ((Get-LogBytes) -eq 0) { Write-Output 'log still empty after 60 s; restarting IIS to flush'; & iisreset.exe /restart | Out-Null; Start-Sleep -Seconds 5 }
Write-Output ('IIS log bytes after flush: {0}' -f (Get-LogBytes))
Get-ChildItem 'C:\inetpub\logs\LogFiles' -Recurse -Filter *.log -ErrorAction SilentlyContinue | ForEach-Object { Write-Output ('log file: {0} {1} bytes, created {2:u}, written {3:u}' -f $_.FullName, $_.Length, $_.CreationTime, $_.LastWriteTime) }
$ev1316 = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1316; StartTime = $since } -ErrorAction SilentlyContinue)
Write-Output ('ASP.NET 1316 events since window start: {0}' -f $ev1316.Count)

# ---------------------------------------------------------------- 3. planted run
$hot = Invoke-Hunt 'planted' $since
$f = @($hot.Json.Findings)
function Test-Found([string]$Name, [string]$Id, [string]$Sev, [string]$EvidenceLike) {
    $hit = @($f | Where-Object { $_.Id -eq $Id -and $_.Severity -eq $Sev -and ($_.Evidence -like $EvidenceLike -or $_.Check -like $EvidenceLike) })
    Assert-That ('detects: ' + $Name) ($hit.Count -gt 0) ('{0} {1} {2}' -f $Id, $Sev, $EvidenceLike)
}
Test-Found 'Infrawatch shell name g<10hex>.aspx' 'H02' 'Critical' '*g0123456789.aspx*'
Test-Found 'Sophos shell name win_upd.aspx' 'H02' 'Critical' '*win_upd.aspx*'
Test-Found 'Maze shell name _vti_<6hex>.aspx' 'H02' 'Critical' '*_vti_a1b2c3.aspx*'
Test-Found 'new .aspx in web root since window start' 'H01' 'Medium' '*newpage.aspx*'
Test-Found '.sorry encrypted file' 'H09' 'Critical' '*budget.xlsx.sorry*'
Test-Found '.sorry loader marker file' 'H09' 'Critical' '*DeviceHealth_marker_0a1b2c3d4e.txt*'
Test-Found '.sorry loader folder' 'H09' 'Critical' '*DeviceHealth_0a1b2c3d4e'
Test-Found 'Unit 42 H_<6hex> staging folder' 'H09' 'Critical' '*H_a1b2c3*'
Test-Found 'Weaxor ransom note' 'H09' 'Critical' '*RECOVERY INFORMATION.txt*'
Test-Found '.sorry task name' 'H08' 'Critical' '*DeviceHealth\D0a1b2c3d4e*'
Test-Found 'local account created (4720)' 'H07' 'High' '*nemhunt-ci*'
Test-Found 'account added to Administrators (4732)' 'H07' 'High' '*Administrators (Security 4732)*'
Test-Found 'fresh local password' 'H07' 'Medium' '*nemhunt-ci*'
Test-Found 'ViewState verification failed (1316/4009)' 'H05' 'Medium' '*1316*'
Test-Found 'request shapes in IIS log' 'H11' 'High' '*request shapes*'
Test-Found 'published tool user agent in IIS log' 'H11' 'High' '*user agents*'
Test-Found 'published shell name requested (IIS log)' 'H11' 'High' '*web-shell file names*'
Assert-That 'planted run: exit code 2' ($hot.Code -eq 2) ("exit $($hot.Code)")
$unexpected = @($f | Where-Object { ($_.Severity -eq 'Critical' -or $_.Severity -eq 'High') -and ($_.Evidence + $_.Check) -notmatch 'g0123456789|win_upd|_vti_a1b2c3|budget|DeviceHealth|H_a1b2c3|RECOVERY|nemhunt-ci|4732|request shapes|user agents|web-shell file names' })
Assert-That 'planted run: no Critical/High beyond the planted markers' ($unexpected.Count -eq 0) (($unexpected | ForEach-Object { '{0}:{1}:{2}' -f $_.Severity, $_.Check, $_.Evidence }) -join ' || ')

# ---------------------------------------------------------------- summary
$results | Export-Csv -NoTypeInformation -LiteralPath (Join-Path $out 'hunt-test-results.csv')
$failed = @($results | Where-Object { -not $_.Pass })
Write-Output ('HUNT TEST: {0}/{1} passed' -f ($results.Count - $failed.Count), $results.Count)
if ($failed.Count -gt 0) { exit 1 }   # explicit exit codes: the last native command (the hunt) returns 2 by design
exit 0
