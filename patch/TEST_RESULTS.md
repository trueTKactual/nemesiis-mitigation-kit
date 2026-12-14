# Test results: NemesIIS community mitigation

Updated Dec 14, 2026, about 9:20 AM CST.

## Windows / IIS (GitHub Actions)
- Results below come from the build-time runs of the two workflows in .github/workflows/ (run in a private test repo before this repo was published). The same workflows were re-run in this repository at commit e404c9f on Dec 14, 2026: run 49363672316 (IIS mitigation test: 23 of 23 checks on each of windows-2022 and windows-2025) and run 49363672399 (compromise-hunt test: 27 of 27 on each). Both succeeded; see the Actions tab. **23 of 23 checks passed on both windows-2022 and windows-2025** (Windows Server 2022 / 2025, IIS 10, ASP.NET 4.8, URL Rewrite 2.1, Windows PowerShell 5.1).
- Runner images had System.Web 4.8.9344.0, which is **below** Microsoft's fixed 4.8.9366.0, so the mitigation was tested on genuinely unpatched builds. Check-NemesIIS.ps1 correctly flagged them Critical (6 Critical: unpatched System.Web copies; 2 Medium: legacy path handling on both sites; 0 High after the svchost fix).

| Check | 2022 | 2025 |
|---|---|---|
| Baseline: sample app serves 10 legit URLs (pages, query strings, UTF-8 query, static, spaces/parentheses) | PASS | PASS |
| Apply -WhatIf changes nothing (SHA-256 of applicationHost.config and web.config unchanged) | PASS | PASS |
| Apply creates backup + manifest | PASS | PASS |
| After Apply: all 10 legit URLs still 200 | PASS | PASS |
| After Apply: all 12 synthetic shapes refused (non-200) | PASS | PASS |
| The 4 shapes that reached the app before (3 cookieless-token URLs, 1 U+2028-in-query) are blocked after | PASS | PASS |
| Check-NemesIIS.ps1 runs and writes JSON | PASS | PASS |
| Rotate-MachineKeys writes new 128/64-hex keys (HMACSHA256/AES) | PASS | PASS |
| Rotate-MachineKeys output contains no key material | PASS | PASS |
| Site serves after rotation + app pool recycle | PASS | PASS |
| Rotate -Restore returns web.config byte-for-byte | PASS | PASS |
| csc.exe compiles NemesIISGuard.cs (/warnaserror) | PASS | PASS |
| csc.exe compiles honeypot NemesIISTrap.cs | PASS | PASS |
| NemesIISGuard.Classify: 0 false positives on legit list; catches every shape | PASS | PASS |
| Rollback restores applicationHost.config and web.config byte-for-byte | PASS | PASS |
| After rollback: legit served, shape behavior back to baseline (mitigation fully removed) | PASS | PASS |
| Guard module alone (no URL Rewrite): legit served, shapes that reached the app now blocked; removal leaves original web.config | PASS | PASS |
| PSScriptAnalyzer: 0 errors (warnings: Write-Host in the audit script, and false-positive runspace/unused-param notes in the test script) | PASS | PASS |

**Bugs found and fixed through CI:**
1. IIS denyUrlSequences are case-insensitive unique keys, so adding "(x(" after "(X(" threw. Fixed: one case per token. Apply is now atomic: on any error, nothing is committed.
2. **Important finding:** the ASP.NET ISAPI filter (aspnet_filter.dll) strips cookieless tokens such as /(X(..))/ from the URL **before** Request Filtering, URL Rewrite or managed modules see it. It forwards the token in the AspFilterSessionId header (DIAG line in the run: "AspFilterSessionId header seen by app: yes"). URL-based cookieless rules, including the denyUrlSequences approach some published guidance suggests, **never fired**. Fixed: URL Rewrite and NemesIISGuard now also block any request carrying that header.
3. Test-harness bug (a PowerShell array-concatenation slip) briefly made the shape list a single string. Fixed, and a sanity check was added.
4. Audit false positive: Windows' default svchost.exe IFEO MinimumStackCommitInBytes=32768 was flagged as Weaxor. Now reported as Info.

**What the CI does NOT prove:**
- Triple-dot and WinSxS-path shapes already returned 404 at baseline on these runners, because they don't map to files in the sample app. So the CI shows they are refused, not that our rule is the thing that stops a working chain.
- No real exploit was used (by design). Shapes are synthetic and non-functional.

## Linux (build box)
- tests/test_patch_rules.py: 266 legitimate ASP.NET/IIS URL patterns (MVC, Web API, OData, WebForms .axd, OWA/ECP/EWS/MAPI/ActiveSync/Autodiscover/OAB/RPC/PowerShell, SharePoint, certsrv, RDWeb, WSUS, static assets, OAuth/SAML, i18n query strings): **0 false positives** for URL Rewrite/module rules and for Request Filtering sequences. 19 synthetic shapes: **0 missed**. International (non-ASCII) paths are blocked in strict mode by design (7/7) and allowed with -AllowNonAsciiPath (0/7).
- dotnet SDK 8.0.428 with .NET Framework 4.8 reference assemblies: NemesIISGuard.cs and NemesIISTrap.cs both build with 0 warnings / 0 errors (warnings as errors).
- pwsh 7 + PSScriptAnalyzer 1.25.0: all scripts parse with 0 errors. 0 analyzer errors.
- Config XML and workflow YAML are well-formed.

## Not tested
- **Windows Server 2012 / 2012 R2:** GitHub has no such runner. The scripts avoid PowerShell 5-only syntax and use IIS 8.5-era APIs, but nothing has run on 2012 R2. Any "works on 2012 R2" claim is unverified.
- Live Exchange, SharePoint, WSUS, ADCS or RD Web servers (URL patterns only).
- Web farms, shared configuration, and servers without the ASP.NET ISAPI filter.
- Real exploit traffic, production false-positive rates, and performance impact.

## Addendum Dec 14, 2026 (about 10:30 AM CST): gap work for Server 2012 R2 and Exchange
- PowerShell 4.0 (2012 R2) static check found and fixed one bug: audit/Check-NemesIIS.ps1 used [regex]::new (not in PS 3/4). Fixed; the re-run passed 23/23 on both windows-2022 and windows-2025.
- NemesIISGuard.cs and NemesIISTrap.cs also compile as C# 5 against .NET 4.5.1 reference assemblies (the compiler 2012 R2 ships), warnings as errors.
- Still NOT tested: execution on Server 2012 R2 and on a live Exchange server.
