<#
  CI test for the NemesIIS community mitigation. Runs ONLY on an ephemeral GitHub Actions Windows runner.
  Sends exact raw HTTP requests over TCP (no URL normalization) to a local sample site.
  Exploit-shaped requests are SYNTHETIC and NON-FUNCTIONAL (shape only, no injected code).
  Writes results to $env:RUNNER_TEMP\nemesiis-results and exits non-zero on any failed check.
#>
param([int]$Port = 8080, [string]$KitRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$out = Join-Path $env:RUNNER_TEMP 'nemesiis-results'; New-Item -ItemType Directory $out -Force | Out-Null
$results = New-Object System.Collections.Generic.List[object]
function Check([string]$name, [bool]$pass, [string]$detail) { $results.Add([pscustomobject]@{ check = $name; pass = $pass; detail = $detail }); Write-Output ('[{0}] {1} {2}' -f $(if ($pass) { 'PASS' } else { 'FAIL' }), $name, $detail) }
function Send-Raw([string]$target) {
    $c = New-Object Net.Sockets.TcpClient('127.0.0.1', $Port)
    try {
        $s = $c.GetStream(); $s.ReadTimeout = 15000
        $req = 'GET ' + $target + " HTTP/1.1" + [char]13 + [char]10 + 'Host: localhost' + [char]13 + [char]10 + 'Connection: close' + [char]13 + [char]10 + [char]13 + [char]10
        $b = [Text.Encoding]::UTF8.GetBytes($req); $s.Write($b, 0, $b.Length)
        $ms = New-Object IO.MemoryStream; $buf = New-Object byte[] 8192
        while (($n = $s.Read($buf, 0, $buf.Length)) -gt 0) { $ms.Write($buf, 0, $n) }
        $txt = [Text.Encoding]::UTF8.GetString($ms.ToArray())
        $code = 0; if ($txt -match '^HTTP/1\.[01] (\d{3})') { $code = [int]$Matches[1] }
        return [pscustomobject]@{ code = $code; body = $txt }
    } finally { $c.Close() }
}
$ahc = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
$site = 'C:\inetpub\nemesiis-sample'
$wc = Join-Path $site 'web.config'
$legit = @('/', '/default.aspx', '/default.aspx?q=hello+world', '/default.aspx?q=caf%C3%A9', '/default.aspx?q=%22quoted%22', '/about.aspx?ReturnUrl=%2fadmin%2fdefault.aspx', '/static.html', '/Content/site.css', '/files/Q4%20Report%20(final).txt', '/default.aspx?text=to+be+continued...')
$CL = '/(X(1))'
$shapes = @(($CL + '/default.aspx'), '/(S(abcdefghijklmnopqrstuvwx))/default.aspx', '/(A(t))/about.aspx', '/x/.../default.aspx', '/x/%2e%2e%2e/default.aspx', '/default.aspx%E2%80%9Dx', '/default.aspx%E2%80%A8x', '/default.aspx?x=%E2%80%A8', '/WinSxS/default.aspx', '/aspnet_webadmin_b03f5f7f11d50a3a/default.aspx', ($CL + '/' + ('A' * 120) + '/.../WinSxS/default.aspx%E2%80%9D%E2%80%A8PAD'), '/caf%C3%A9.aspx')
function Snapshot([string]$label) {
    $rows = @()
    foreach ($u in $legit) { $r = Send-Raw $u; $rows += [pscustomobject]@{ phase = $label; kind = 'legit'; url = $u; code = $r.code; marker = '' } }
    foreach ($u in $shapes) { $r = Send-Raw $u; $rows += [pscustomobject]@{ phase = $label; kind = 'shape'; url = $u; code = $r.code; marker = $(if ($r.body -match 'Blocked by NemesIIS') { 'rewrite' } elseif ($r.body -match '404\.5|URL Sequence') { 'reqfilter-seq' } elseif ($r.body -match '404\.11|double escape') { 'reqfilter-dblesc' } elseif ($r.body -match '404\.14|URL too long') { 'reqfilter-urllen' } elseif ($r.body -match 'high bit|404\.12') { 'reqfilter-highbit' } else { '' }) } }
    return $rows
}
$diag = Send-Raw '/(X(1))/hdr.aspx'
Write-Output ('DIAG cookieless token -> AspFilterSessionId header seen by app: ' + $(if ($diag.body -match 'present: yes') { 'yes' } else { 'no' }) + ' (HTTP ' + $diag.code + ')')
$hash0 = @{ ahc = (Get-FileHash $ahc).Hash; wc = (Get-FileHash $wc).Hash }

# 1. Baseline
$pre = Snapshot 'baseline'
Check 'baseline: sample app serves legit pages' (-not ($pre | Where-Object { $_.kind -eq 'legit' -and $_.code -ne 200 })) (($pre | Where-Object { $_.kind -eq 'legit' -and $_.code -ne 200 } | ForEach-Object { $_.url + '=' + $_.code }) -join '; ')

# 2. -WhatIf changes nothing
$wi = & (Join-Path $KitRoot 'patch\Apply-NemesIISMitigation.ps1') -WhatIf 2>&1 | Out-String
$wi | Set-Content (Join-Path $out 'apply-whatif.txt')
Check 'Apply -WhatIf leaves config untouched' (((Get-FileHash $ahc).Hash -eq $hash0.ahc) -and ((Get-FileHash $wc).Hash -eq $hash0.wc)) ''

# 3. Apply
$ap = & (Join-Path $KitRoot 'patch\Apply-NemesIISMitigation.ps1') -Confirm:$false 2>&1 | Out-String
$ap | Set-Content (Join-Path $out 'apply.txt')
$bk = (Get-ChildItem (Join-Path $env:ProgramData 'NemesIISMitigation\backups') -Directory | Sort-Object Name -Descending | Select-Object -First 1).FullName
Check 'Apply created backup + manifest' ([bool]$bk -and (Test-Path (Join-Path $bk 'manifest.json'))) $bk
Start-Sleep -Seconds 3
$post = Snapshot 'mitigated'
Check 'mitigated: legit pages still served (200)' (-not ($post | Where-Object { $_.kind -eq 'legit' -and $_.code -ne 200 })) (($post | Where-Object { $_.kind -eq 'legit' -and $_.code -ne 200 } | ForEach-Object { $_.url + '=' + $_.code }) -join '; ')
Check 'mitigated: every synthetic shape refused (non-200)' (-not ($post | Where-Object { $_.kind -eq 'shape' -and $_.code -eq 200 })) (($post | Where-Object { $_.kind -eq 'shape' -and $_.code -eq 200 } | ForEach-Object { $_.url }) -join '; ')
$flipped = @($pre | Where-Object { $_.kind -eq 'shape' -and $_.code -eq 200 } | ForEach-Object { $_.url })
Check 'sanity: shape list has every entry' ($shapes.Count -ge 12) ([string]$shapes.Count)
Check 'shapes that reached the app before are blocked after' ($flipped.Count -gt 0 -and -not ($post | Where-Object { $flipped -contains $_.url -and $_.code -eq 200 })) ('reached app pre-mitigation: ' + ($flipped -join ' | '))

# 4. Audit script
$auditJson = Join-Path $out 'audit.json'
$au = & (Join-Path $KitRoot 'audit\Check-NemesIIS.ps1') -OutputPath $auditJson -SkipFileHunt 2>&1 | Out-String
$au | Set-Content (Join-Path $out 'audit.txt')
Check 'Check-NemesIIS.ps1 ran and wrote JSON' (Test-Path $auditJson) ''

# 5. Machine key rotation (no secrets printed)
$wcBeforeRotate = (Get-FileHash $wc).Hash
$ro = & (Join-Path $KitRoot 'patch\Rotate-MachineKeys.ps1') -Site 'NemesIISSample' -Confirm:$false 2>&1 | Out-String
[xml]$x = Get-Content $wc
$mk = $x.configuration.'system.web'.machineKey
$leak = ($ro -match [regex]::Escape($mk.validationKey)) -or ($ro -match [regex]::Escape($mk.decryptionKey)) -or ($ro -match [regex]::Escape($mk.validationKey.Substring(0,16)))
($ro -replace '[0-9A-F]{32,}', '<REDACTED-LONGHEX>') | Set-Content (Join-Path $out 'rotate.txt')
Check 'Rotate-MachineKeys wrote new explicit keys' ($mk -and $mk.validationKey.Length -eq 128 -and $mk.decryptionKey.Length -eq 64 -and $mk.validation -eq 'HMACSHA256') ''
Check 'Rotate-MachineKeys printed no secret material' (-not $leak) ''
& $env:windir\System32\inetsrv\appcmd.exe recycle apppool /apppool.name:NemesIISSample | Out-Null
Start-Sleep -Seconds 2
Check 'site still serves after rotation' ((Send-Raw '/default.aspx').code -eq 200) ''
$kb = (Get-ChildItem (Join-Path $env:ProgramData 'NemesIISMitigation\keybackups') -Directory | Sort-Object Name -Descending | Select-Object -First 1).FullName
& (Join-Path $KitRoot 'patch\Rotate-MachineKeys.ps1') -Restore $kb -Confirm:$false | Out-Null
Check 'Rotate -Restore puts the pre-rotation web.config back' ((Get-FileHash $wc).Hash -eq $wcBeforeRotate) ''

# 6. Compile and unit-test the C# modules with the in-box .NET Framework compiler
$csc = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$bin = Join-Path $out 'bin'; New-Item -ItemType Directory $bin -Force | Out-Null
$g = & $csc /nologo /target:library /warnaserror+ /r:System.Web.dll /r:System.Configuration.dll ('/out:' + (Join-Path $bin 'NemesIISGuard.dll')) (Join-Path $KitRoot 'patch\module\NemesIISGuard.cs') 2>&1 | Out-String
Check 'csc compiles NemesIISGuard.cs (warnings as errors)' ($LASTEXITCODE -eq 0) $g.Trim()
$t = & $csc /nologo /target:library /r:System.Web.dll /r:System.Configuration.dll ('/out:' + (Join-Path $bin 'NemesIISTrap.dll')) (Join-Path $KitRoot 'honeypot\NemesIISTrap.cs') 2>&1 | Out-String
Check 'csc compiles honeypot NemesIISTrap.cs' ($LASTEXITCODE -eq 0) $t.Trim()
$job = Start-Job -ScriptBlock { param($dll, $legit, $shapes)
    Add-Type -Path $dll
    $fp = @($legit | Where-Object { [NemesIISKit.NemesIISGuard]::Classify($_, $false, $false) })
    $miss = @($shapes | Where-Object { -not [NemesIISKit.NemesIISGuard]::Classify($_, $false, $false) })
    [pscustomobject]@{ fp = ($fp -join ' | '); miss = ($miss -join ' | ') }
} -ArgumentList (Join-Path $bin 'NemesIISGuard.dll'), $legit, $shapes
$jr = Receive-Job $job -Wait -AutoRemoveJob
Check 'NemesIISGuard.Classify: no false positives on legit URLs' (-not $jr.fp) $jr.fp
Check 'NemesIISGuard.Classify: catches every synthetic shape' (-not $jr.miss) $jr.miss

# 7. Rollback
$rb = & (Join-Path $KitRoot 'patch\Remove-NemesIISMitigation.ps1') -Latest -Confirm:$false 2>&1 | Out-String
$rb | Set-Content (Join-Path $out 'rollback.txt')
Check 'rollback restores applicationHost.config byte-for-byte' ((Get-FileHash $ahc).Hash -eq $hash0.ahc) ''
Check 'rollback restores site web.config byte-for-byte' ((Get-FileHash $wc).Hash -eq $hash0.wc) ''
Start-Sleep -Seconds 3
$after = Snapshot 'rolledback'
Check 'after rollback: legit pages served' (-not ($after | Where-Object { $_.kind -eq 'legit' -and $_.code -ne 200 })) ''
$back = @($after | Where-Object { $flipped -contains $_.url -and $_.code -eq 200 })
Check 'after rollback: behavior matches baseline (mitigation fully removed)' ($back.Count -eq $flipped.Count) ''

# 8. Managed guard module alone (layer for servers without URL Rewrite)
Copy-Item $wc (Join-Path $out 'web.config.orig') -Force
New-Item -ItemType Directory (Join-Path $site 'bin') -Force | Out-Null
Copy-Item (Join-Path $bin 'NemesIISGuard.dll') (Join-Path $site 'bin') -Force
[xml]$x = Get-Content $wc
$sw = $x.CreateElement('system.webServer'); $mods = $x.CreateElement('modules'); $mods.SetAttribute('runAllManagedModulesForAllRequests', 'true')
$add = $x.CreateElement('add'); $add.SetAttribute('name', 'NemesIISGuard'); $add.SetAttribute('type', 'NemesIISKit.NemesIISGuard, NemesIISGuard'); $add.SetAttribute('preCondition', '')
[void]$mods.AppendChild($add); [void]$sw.AppendChild($mods); [void]$x.configuration.AppendChild($sw); $x.Save($wc)
Start-Sleep -Seconds 3
$gm = Snapshot 'guard-module-only'
Check 'guard module only: legit pages served' (-not ($gm | Where-Object { $_.kind -eq 'legit' -and $_.code -ne 200 })) (($gm | Where-Object { $_.kind -eq 'legit' -and $_.code -ne 200 } | ForEach-Object { $_.url + '=' + $_.code }) -join '; ')
Check 'guard module only: shapes that reached the app are blocked' (-not ($gm | Where-Object { $flipped -contains $_.url -and $_.code -eq 200 })) (($gm | Where-Object { $_.kind -eq 'shape' -and $_.code -eq 200 } | ForEach-Object { $_.url }) -join '; ')
Copy-Item (Join-Path $out 'web.config.orig') $wc -Force; Remove-Item (Join-Path $site 'bin') -Recurse -Force
Check 'guard module removed, web.config original' ((Get-FileHash $wc).Hash -eq $hash0.wc) ''

($pre + $post + $after + $gm) | Format-Table phase, kind, code, marker, url -AutoSize | Out-String -Width 400 | Write-Output
($pre + $post + $after + $gm) | Export-Csv (Join-Path $out 'http-matrix.csv') -NoTypeInformation
$results | Export-Csv (Join-Path $out 'checks.csv') -NoTypeInformation
$results | Format-Table -AutoSize | Out-String -Width 300 | Write-Output
$failed = @($results | Where-Object { -not $_.pass })
Write-Output ('TOTAL {0} checks, {1} failed' -f $results.Count, $failed.Count)
if ($failed.Count) { exit 1 }
