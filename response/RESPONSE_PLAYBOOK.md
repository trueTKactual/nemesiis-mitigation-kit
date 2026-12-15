# NemesIIS (CVE-2026-142748): response playbook for servers that may already be compromised

Prepared for Thomas K. Morgan, II. Dec 14, 2026 (CST). Community material. Test it first; use it only if it is useful and meets your needs. It is **not** a replacement for Microsoft's update, for your incident-response plan, or for a professional investigation. Sources are listed at the end and cited inline as [n].

**When to use this:** the server ran IIS with classic ASP.NET (.NET Framework), it was reachable from the internet after Dec 8, 2026, and it was not patched **and restarted** before then. Or response/Hunt-NemesIISCompromise.ps1, audit/Check-NemesIIS.ps1, or your EDR found something. Exploitation was automated and fast. Unit 42 saw one request go from entry to encryption in seconds [1]. Elastic saw activity on about 280 of 630 IIS servers in 24 hours [2]. Assume compromise until you have shown otherwise.

## 0. First hour: the short version
1. **Don't wipe or reboot yet** unless encryption is running right now (see 1.3). Memory and the ASP.NET cache hold evidence [2][1].
2. **Cut internet access to the server** at the firewall or load balancer. Leave it powered on.
3. **Run the hunt** (read-only): `powershell -ExecutionPolicy Bypass -File response\Hunt-NemesIISCompromise.ps1` as Administrator. Save the JSON and HTML reports somewhere off the server.
4. **Call for help** if the hunt shows any Critical finding, if files are encrypted, or if the server is Exchange, SharePoint or a domain controller (section 7).

## 1. Contain
1. **Network.** Block inbound HTTP/HTTPS to the server at the edge (firewall, WAF, load balancer). Also block outbound traffic from the server except what responders need. Attackers pulled payloads and tasks over HTTP, FTP and HTTPS [1][2]. Block the IOC IPs in detections/iocs/nemesiis_iocs_curated.csv at the edge (for example, 198.211.104.54 is the Sorry loader host [3]).
2. **Don't trust the HTTP status code.** Exploitation works even when IIS logs a 500 [1]. After one lock-out the server stayed compromised and returned 404 [1].
3. **If encryption is running now** (.sorry / .tmpab / .tmpac or .rox files appearing [1][4]): isolate the server from the network right away. Disconnecting is better than shutting down, because it keeps memory. If you must stop it to save other data, shut it down hard and write down the time.
4. **Exchange:** Unit 42 says Exchange app pools run as LocalSystem, so attacker code runs as SYSTEM [1]. Treat the whole server, and any credentials cached on it, as exposed. Keep the server off the internet until it is rebuilt (section 5).
5. **SharePoint / domain controller / any server whose app pool runs as LocalSystem or an admin account:** treat the domain as at risk. Reset privileged accounts from a clean machine (section 4).
6. **Server 2012 / 2012 R2:** Microsoft has no fix. Keep it off the internet for good. Rotating keys on a host that is still exploitable only buys time [5].

## 2. Preserve evidence (before you clean anything)
Collect these to storage that is **not** on the server. Record who collected what, when, and the SHA-256 of each file.
| What | Why | Source |
|---|---|---|
| Memory image of the server (or at least of every w3wp.exe) | Some tooling ran only in w3wp.exe memory and was recovered from a memory dump | [1][2] |
| `%WINDIR%\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files\` (entire tree) | `.compiled` records and App_Web_*.dll show the exploit even with no IIS logs; PHOENIX persistence sat in preStartInitList.web | [2][1] |
| IIS logs (`%SystemDrive%\inetpub\logs\LogFiles`) plus proxy, CDN, WAF and load-balancer logs | Request shapes, client IPs, first-seen time | [1][6] |
| Windows event logs: Application (ASP.NET 1316 and 1309), Security (4688, 4720, 4732, 4698), System, TaskScheduler/Operational, Sysmon if present | ViewState failures, process starts, new accounts and tasks | [5][7] |
| Each web root and every web.config, plus applicationHost.config | Web shells, handler mappings such as .q7x, injected modules such as FmMod | [8][9] |
| `C:\ProgramData\DeviceHealth_*`, `C:\Windows\SystemTemp\nemesis_url`, `C:\Windows\Temp\H_*`, ransom notes (README.md, RECOVERY INFORMATION.txt, rox.txt) | .sorry and Weaxor artifacts | [1][4] |
| Hunt and audit reports (JSON/HTML, plus the .sha256 file) | Your record of what was found. They can quote command lines, IP addresses and user names from your logs, so store them as sensitive evidence | this kit |
Then run the kit's YARA and Sigma/KQL content over the copies, not the live server (detections/).

### Hunt report: H13 indicator text: severity, deduplication, domain matching and exclusions

H13 looks for the curated `filename`, `domain` and `url` IOC rows. To stop someone flooding the report by stuffing logs or files with indicator mentions, H13 works like this:

- **Severity.** A domain or URL found only in file or log **text** is **Medium**: a mention is not proof that anything ran or connected. **High** stays for evidence of execution or connection: a file whose **name** matches a `filename` IOC, a **running process command line** that contains an IOC domain, an IOC domain in the **local DNS resolver cache** (raised from Medium), and an **Established TCP connection** to an address that the DNS cache maps to an IOC domain (new check). TCP connections are grouped by remote IP and port with a count; connections that are closed or closing (TimeWait, CloseWait and similar) are Medium. **False positives:** if an IOC domain is hosted on a shared CDN or shared hosting IP, unrelated sites on the same IP can cause false Highs, so confirm the connection belongs to the IOC domain. `-DnsCacheAsMedium` reports DNS resolver cache hits as Medium instead of High, for analyst workstations, scanners and sandboxes that look indicators up. The DNS cache and connection checks run on Windows only.
- **Deduplication.** Repeated text hits on the same indicator become **one** Medium finding. It shows the occurrence count, the number of files, and the first and last place seen, as `path:line`. The coverage section lists every file that mentions each indicator.
- **Whole domains only.** Domains match on DNS label boundaries. The IOC domain itself and its subdomains match, so `a.watchtowr.com` matches `watchtowr.com`, and a trailing-dot name such as `watchtowr.com.` also matches. Look-alikes do not match: `notwatchtowr.com`, `watchtowr.com.evil.tld`, `watchtowr.com-evil.net`. URL matching keeps its own token boundaries, so `45.86.68.64/1.ps1` does not match `45.86.68.64/1.ps1.bak`.
- **Default exclusions (document files only).** Inside the kit's own folder, the `-OutputDir` report folder, and any folder named `threat-intel`, `threat_intel`, `threatintel`, `ioc`, `iocs`, `indicators`, `docs` or `documentation`, the H13 text scan skips **document-type files only**: `.md`, `.txt`, `.pdf`, `.csv`, `.json`, `.html`, `.htm`, `.docx`, `.doc`, `.rtf`, `.xml`, `.ini`, `.yaml`, `.yml` and similar. Threat-intel feeds, IOC lists and write-ups quote indicators, which is why those documents are skipped.
  - Scripts and executables in those folders are still text-scanned, and a hit there is **High**, the severity used before this hardening: `.ps1`, `.psm1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.aspx`, `.asp`, `.ashx`, `.php`, `web.config`, and strings from `.exe` and `.dll`. A payload dropped into a folder named `docs` is therefore not hidden. `.exe` and `.dll` strings are scanned only inside these folders.
  - Log files (`.log`) are never skipped by a folder-name exclusion, so IIS logs under a custom path are still checked.
  - File-name matches are checked in every folder.
  - `-H13ExcludeDir <folder>[,<folder>]` skips more folders, including every file type in them.
  - `-H13IncludeDir <folder>[,<folder>]` scans folders that a default exclusion would skip.
  - `-H13NoDefaultExclusions` turns off the default exclusions. `-OutputDir` is always skipped.
  - If you suspect a compromise, also run with `-H13NoDefaultExclusions` so that documents in excluded folders are reviewed too.

## 3. Eradicate
Cleaning a server in place is risky. Attackers wrote web shells, scheduled tasks, IFEO keys and cache-loaded DLLs, and some ran only in memory [1][2][4]. **Rebuild is the default** for any server with a Critical hunt finding, any encrypted files, or any Exchange/SharePoint server that ran as SYSTEM.
If a clean rebuild is truly impossible, and only after evidence is saved:
1. Remove every web shell the hunt or your EDR found (H01/H02). Check all sites and virtual directories, not just wwwroot.
2. Remove malicious scheduled tasks (H08), Run keys and IFEO values (H10). Check `\Microsoft\Windows\DeviceHealth\`, `MicrosoftEdgeUpdateTask<4 hex>`, `\Microsoft\Network\svcn` [4][1][9].
3. Delete unexpected local accounts and remove unexpected Administrators members (H07).
4. Stop IIS, clear Temporary ASP.NET Files (after you have copied it), then start IIS. PHOENIX reloaded on every app-pool start through preStartInitList.web [1].
5. Remove global IIS modules you don't recognize (FmMod [9]).
6. Then do sections 4 and 5 anyway. Removing a web shell does not remove stolen keys or passwords.

## 4. Rotate machine keys and credentials
Patching does **not** change a key that was already read. A stolen validation key can still forge auth cookies and sign ViewState after the patch [2][5].
1. **Patch and restart first** (section 5). Rotating on an unpatched host just gives the attacker the new key [5].
2. **IIS / ASP.NET apps:** run patch/Rotate-MachineKeys.ps1 (it prints no secrets). Web farms need the same new key on every node [10]. CISA's Dec 10 guidance says to rotate on every internet-facing or possibly exposed IIS server after patching (see patch/PATCHING_GUIDE.md).
3. **SharePoint:** use `Set-SPMachineKey` and `Update-SPMachineKey` to deploy new keys across the farm [11], or run the Machine Key Rotation timer job from Central Administration where your version has it [12]. Then restart IIS on every SharePoint server.
4. **Exchange:** rebuild is the better path when SYSTEM-level code ran (section 5). Then rotate every secret the server held: service accounts, certificates and their private keys, and anything in web.config files.
5. **Everything the app pool could read:** connection strings, API keys, service-account passwords, cloud workload credentials. Elastic saw w3wp.exe children call cloud metadata endpoints about 375 times on about 17 hosts [2]. Review cloud audit logs and revoke sessions.
6. **Prove the rotation worked.** Replay a saved auth cookie and `__VIEWSTATE`. Both should now fail [5].
7. **Watch for replay.** After rotation, ASP.NET event 1316 (event code 4009, "Viewstate verification failed") that keeps coming after the first day, or from IPs seen in exploitation, means someone holds the old key. Treat the host as compromised again [5]. Before rotation, a forged ViewState signed with the real key logs nothing [5]. Re-run the hunt weekly for a month. Check H05.
8. If the domain may be exposed (DC, SharePoint, LocalSystem pools): reset privileged domain accounts from a clean workstation, and plan a krbtgt reset with your IR firm.

## 5. Patch
Follow patch/PATCHING_GUIDE.md: Dec 10 out-of-band Windows update **and** the Dec 8 .NET Framework update, then **restart the server**. Recycling IIS is not enough. Verify with audit/Check-NemesIIS.ps1. No Microsoft update exists for Server 2012/2012 R2. Migrate, or keep it off the internet. The community stopgap in patch/ only reduces risk while you migrate.

## 6. Restore from known-good backups
1. **Pick a backup taken before first compromise.** Use the earliest hunt or log evidence. Elastic's data puts widespread exploitation from Dec 9, 2026 [2]. If you can't date the intrusion, use a backup from **before Dec 8, 2026**.
2. **Check backups were not tampered with.** Weaxor set IFEO values to stop backup agents from starting [4]. Confirm your backup jobs actually ran.
3. **Restore onto a patched, restarted, clean server.** Then restore only data and site content you have checked. Compare web roots with source control or the vendor package. Don't restore web.config or binaries blindly.
4. **New machine keys and new credentials** on the restored system (section 4). Never reuse the old ones.
5. **Exchange:** recover onto a fresh server with Exchange Setup `/Mode:RecoverServer` (it rebuilds from Active Directory settings), then restore databases [13]. DAG members follow Microsoft's DAG-member procedure [13].
6. **SharePoint:** rebuild the web front ends, rotate farm machine keys [11][12], and check every LAYOUTS folder and site for added .aspx files before reconnecting.
7. Run response/Hunt-NemesIISCompromise.ps1 and audit/Check-NemesIIS.ps1 on the restored server before it goes back online.

## 7. When to call CISA, the FBI, an ISAC, or an IR firm
| Situation | Who | Channel (verified Dec 14, 2026) |
|---|---|---|
| Any confirmed compromise at a US organization, especially critical infrastructure or government | **CISA** | https://www.cisa.gov/report (incident reporting form) |
| Ransomware, extortion, data theft, or money loss | **FBI** | https://www.ic3.gov (IC3). Your local FBI field office is listed on fbi.gov (our fetch of the field-office page got a 403; open it in a browser) |
| State, local, tribal or territorial government | **MS-ISAC** | soc@msisac.org, 866-787-4722 (cisecurity.org/isac/report-an-incident) |
| K-12 school | **K12 SIX** | soc@k12six.org (non-members), per k12six.org/contact |
| College or university | **REN-ISAC** | soc@ren-isac.net, +1 317-274-7228 (24-hour watch desk) |
| Water or wastewater utility | **WaterISAC** | Confidential form www.waterisac.org/report-incident or 866-H2O-ISAC |
| Defense contractor (DFARS 252.204-7012) | **DC3 DCISE** | Incident Collection Format portal, or hotline 410-981-0104 |
| Encrypted files; Exchange, SharePoint or a DC compromised; no in-house forensics; regulated data (health, student, payment) | **An incident-response firm** (often through your cyber insurer's panel; call the insurer first if you have a policy) | n/a |
Legal and regulatory notice duties (for example, health or student data) depend on your sector and state. Ask counsel.

## Sources
1. Unit 42, "NemesIIS CVE-2026-142748" (published Dec 11, 2026; updated Dec 12 and 13): https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/
2. Elastic Security Labs, "Beyond the exploit: Hunting NemesIIS post-exploitation in the wild" (Dec 10, 2026): https://www.elastic.co/security-labs/threat-command/nemesiis-post-exploitation-hunting-iis
3. Lupovis, Sorry ransomware loader: https://www.lupovis.io/blog/nemesiis-sorry-ransomware-loader
4. Sophos, "NemesIIS leads to multiple strains of ransomware": https://www.sophos.com/en-us/blog/nemesiis-leads-to-multiple-strains-of-ransomware
5. Maze, "NemesIIS: why patching isn't enough if your machine key leaked" (Dec 11, 2026): https://mazehq.com/blog/nemesiis
6. Inception Security, "NemesIIS: Patch ASP.NET on IIS and Hunt What w3wp.exe Did" (Dec 9, 2026): https://www.inceptionsecurity.com/post/nemesiis-aspnet-iis-rce-hunt
7. Microsoft Learn, security audit events 4688 / 4720 / 4732 / 4698: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688 (and event-4720, event-4732, event-4698)
8. Infrawatch, ARTEX and US government servers: https://infrawatch.com/blog/artex-us-government-servers-nemesiis
9. SOCRadar, US government exploitation of NemesIIS: https://socradar.io/blog/us-government-exploitation-nemesiis-cve-2026-142748/
10. Microsoft Security Blog, "Code injection attacks using publicly disclosed ASP.NET machine keys" (Feb 6, 2025): https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/
11. Microsoft Learn, Set-SPMachineKey: https://learn.microsoft.com/en-us/powershell/module/sharepointserver/set-spmachinekey?view=sharepoint-server-ps
12. Microsoft Learn, "Improved ASP.NET view state security and key management" (SharePoint Server): https://learn.microsoft.com/en-us/sharepoint/security-for-sharepoint-server/improved-asp-net-view-state-security-key-management
13. Microsoft Learn, "Recover Exchange servers": https://learn.microsoft.com/en-us/exchange/high-availability/disaster-recovery/recover-exchange-servers
Contact channels in section 7 were verified on Dec 14, 2026 on each organization's own page. Confirm them there before you call or write.
