# NemesIIS (CVE-2026-142748): proper patching guide

Prepared by Researchy, Dec 14, 2026 (CST). KB numbers below were read from Microsoft's own pages on Dec 14, 2026. Re-check the Security Update Guide before deploying, because Microsoft revises entries.

## 1. Which updates
| Flaw | Update | Date | Source |
|---|---|---|---|
| CVE-2026-142748 NemesIIS (.NET Framework / ASP.NET RCE) | .NET Framework security update | Dec 8, 2026 | MSRC Security Update Guide; .NET Framework Dec 2026 cumulative update notes |
| CVE-2026-145705 IIS2Bleed (http.sys out-of-bounds read) | Dec 8 monthly Windows update (included in the Dec 10 OOB) | Dec 8, 2026 | Unit 42; MSRC |
| CVE-2026-105519 (IIS cookieless path/query authorization bypass) | Out-of-band cumulative Windows update | Dec 10, 2026 | MSRC blog, Dec 10; Security Update Guide |
MSRC: the Dec 10 Windows update "is cumulative and includes the December 8 monthly Windows security update" but "does not contain or apply the December 8 .NET Framework security update". **You need both.**

## 2. KB numbers: Dec 8 .NET Framework update (CVE-2026-142748)
| OS | .NET Framework | KB | Fixed build (System.Web / runtime) |
|---|---|---|---|
| Windows Server 2025 | 3.5 + 4.8.1 | KB5137282 | 4.8.9366.0 |
| Windows Server 2022 | 3.5 + 4.8 | KB5137287 | 4.8.4813.0 |
| Windows Server 2022 | 3.5 + 4.8.1 | KB5137284 | 4.8.9366.0 |
| Windows Server 2022 (offering KB) | (applicability picks the above) | KB5139776 | |
| Windows Server 2019 / Win10 1809 | 3.5 + 4.7.2 | KB5137290 | 4.7.4152.0 |
| Windows Server 2019 / Win10 1809 | 3.5 + 4.8 | KB5137289 | 4.8.4813.0 |
| Windows Server 2019 (offering KB) | | KB5139772 | |
| Windows Server 2016 / Win10 1607 | 3.5 + 4.6.2–4.7.2 | KB5134786 | 4.7.4152.0 |
| Windows Server 2016 / Win10 1607 | 4.8 | KB5137295 | 4.8.4813.0 |
| Windows 11 24H2 / 25H2 | 3.5 + 4.8.1 | KB5137282 | 4.8.9366.0 |
| Windows 11 26H1 | 4.8.1 | KB5137297 | 4.8.9366.0 |
| Windows 11 26H2 | 3.5 + 4.8.1 | KB5137299 | 4.8.10011.0 |
| Windows 10 21H2 / 22H2 | 3.5 + 4.8 | KB5137288 | 4.8.4813.0 |
| Windows 10 21H2 / 22H2 | 3.5 + 4.8.1 | KB5137285 | 4.8.9366.0 |
| Windows 10 22H2 / 21H2 (offering KBs) | | KB5139773 / KB5139806 | |
| **Windows Server 2012 / 2012 R2** | any | **none** | Not listed by Microsoft (see section 6) |
Sources: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748 and https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update. Microsoft's note: the OS-row KB is an "offering" KB. The version-specific .NET KB is what shows as installed. .NET 5+ and .NET Core are not affected (MSRC FAQ).

## 3. KB numbers: Dec 10 out-of-band Windows update (CVE-2026-105519)
| OS | KB | OS build after update |
|---|---|---|
| Windows Server 2025 (incl. Server Core) | KB5143580 | 10.0.26100.34034 |
| Windows Server 2022 (incl. Server Core) | KB5143584 | 10.0.20348.6019 |
| Windows Server 2019 / Win10 1809 | KB5143582 | 10.0.17763.9625 |
| Windows Server 2016 / Win10 1607 | KB5143581 | 10.0.14393.9784 |
| Windows 11 24H2 / 25H2 / 26H2 | KB5143579 | 10.0.26100 / 26200 / 26300 .10251 |
| Windows 11 26H1 | KB5143578 | 10.0.28000.3782 |
| Windows 10 21H2 / 22H2 | KB5143583 | 10.0.19044 / 19045 .7943 |
| Windows Server 2012 / 2012 R2 | **none listed** | |
| Visual Studio IIS Express | VS 2026 18.13.1 / 18.11.x (see MSRC) | |
Source: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519 and https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519

## 4. Install order and restart
1. Do internet-facing IIS servers first, including Exchange, SharePoint, WSUS, ADCS web enrollment and RD Web hosts (MSRC priority list; Unit 42 Exchange case).
2. Install the Dec 10 OOB Windows update. It replaces the Dec 8 Windows update.
3. Install the Dec 8 .NET Framework update for your OS and .NET version.
4. **Restart the server.** MSRC: "Restarting IIS or recycling application pools isn't enough; the server isn't protected until the restart completes." One restart covers both updates. Sophos found 7 of 12 "patched" servers had never restarted.
5. Exchange: follow Microsoft's Exchange patching guidance for your CU. The .NET update applies to the OS that Exchange runs on.

## 5. Verify the patch is live
- Run audit/Check-NemesIIS.ps1 as Administrator. It compares System.Web.dll **on disk** and **loaded in running w3wp.exe** against the fixed builds above, flags a pending restart, and reports targetFramework below 4.6.2, cookieless settings and machine-key fingerprints (never the keys).
- Manual check: (Get-Item "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll").VersionInfo.FileVersion should be at or above the fixed build for your branch. Get-HotFix should show the .NET KB and the OOB KB.
- Microsoft Defender Vulnerability Management or your patch tool should show both updates installed **and** the server restarted (MSRC step 5).

## 6. After patching (do not skip)
1. **Rotate ASP.NET machine keys** on every exposed server (CISA Dec 10 says rotate after patching on internet-facing or possibly exposed IIS servers, then restart IIS). Use patch/Rotate-MachineKeys.ps1. Web farms need the same key on every node.
2. Rotate other secrets the app pool could read: connection strings, API keys, service-account passwords, and cloud workload credentials (Huntress).
3. Hunt for web shells and persistence from Dec 1 onward: new .aspx/.ashx files written by w3wp.exe, App_Web_*.dll compiled after Dec 8, scheduled tasks, IFEO keys, and MSBuild running from ProgramData\DeviceHealth_* (.sorry). Use the kit's Sigma/KQL/YARA rules and ../audit/REMEDIATION_CHECKLIST.md.
4. **Forged-ViewState persistence:** keys stolen before rotation could have been used to plant code through signed ViewState. After rotation, watch for ASP.NET event 1316 / ViewState MAC validation failures and w3wp.exe spawning processes. Investigate any POST with a large __VIEWSTATE to pages that don't normally take one. Rotation stops new forgeries. It does not remove a web shell already planted.
5. Check the IOCs in detections/iocs/nemesiis_iocs_curated.csv. One example is 198.211.104.54, the Sorry loader host that Lupovis saw and Sophos lists as .sorry C2.
6. US federal agencies: CISA KEV requires forensic triage. KEV now marks known ransomware use.

## 7. Windows Server 2012 / 2012 R2 (no Microsoft fix)
- Microsoft lists no update for 2012 / 2012 R2 for either CVE (MSRC, Dec 14).
- ESU does **not** help now. ESU for Server 2012/2012 R2 ended **Oct 13, 2026** ("ESU End Date Year 3", Microsoft Lifecycle FAQ; Extended Security Updates overview). This CVE came out after that date. (NemesIIS.org gives Oct 14. Microsoft's own pages say Oct 13.)
- Options, best first:
  1. Upgrade in place or migrate to Windows Server 2022/2025 and patch. Microsoft says nonclustered in-place upgrades from 2012 R2 directly to 2025 are supported.
  2. Take the server off the internet, or put it behind a reverse proxy/WAF that enforces the request-shape blocks.
  3. Apply this kit's mitigation (patch/), knowing it is an untested-on-2012-R2 stopgap.
  4. Third-party option, no endorsement: 0patch (ACROS Security) says it released paid micropatches for 2008 R2, 2012 and 2012 R2 that catch malicious requests in IIS nativerd.dll, with no reboot needed (0patch blog). It is not a Microsoft fix; judge it yourself.
- Whatever you choose, hunt and rotate keys as in section 6. The server Weaxor encrypted in Sophos's case was 2012 R2.

## Sources (curl/WebFetch-checked Dec 14, 2026)
- MSRC CVE-2026-142748: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
- MSRC CVE-2026-105519: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519
- MSRC OOB guidance (Dec 10): https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519
- .NET Framework Dec 2026 update: https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update
- Microsoft Security Blog (Dec 11): https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/
- ESU overview: https://learn.microsoft.com/en-us/windows-server/get-started/extended-security-updates-overview ; Lifecycle FAQ: https://learn.microsoft.com/en-us/lifecycle/faq/extended-security-updates
- Path normalization switch: https://learn.microsoft.com/en-us/dotnet/framework/migration-guide/mitigation-path-normalization
- CISA alert (Dec 10): https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching ; KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Unit 42: https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/
- Lupovis: https://www.lupovis.io/blog/nemesiis-sorry-ransomware-loader
- watchTowr: https://watchtowr.com/intelligence/active-exploitation-insights-from-nemesiis-cve-2026-142748/
- Searchlight Cyber: https://www.slcyber.io/research/nemesiis-writeup
- Sophos: https://www.sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys ; https://www.sophos.com/en-us/blog/nemesiis-cve-2026-142748-sophos-firewall-guidance
- Huntress: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
- PwnDefend: https://www.pwndefend.com/2026/12/09/when-you-cant-patch/
- 0patch: https://0patch.com/blog/micropatches-released-for-nemesiis-net-framework-remote-code-execution-vulnerabil
- Check Point (625,000+ attempts in 30 hours): https://blog.checkpoint.com/security/check-point-research-observed-mass-exploitation-attempts-of-nemesiis-cve-2026-142748/
