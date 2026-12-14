# NemesIIS (CVE-2026-142748) remediation checklist

Order matters. Sources: Microsoft (Dec 11), CISA (Dec 10), Sophos, Huntress.

## 1. Patch, and confirm the patch is actually in effect
- [ ] Install the Dec 8, 2026 .NET Framework security update (CVE-2026-142748) on every IIS server, internet-facing ones first.
- [ ] Install the Dec 10, 2026 out-of-band Windows update (CVE-2026-105519). It replaces the Dec 8 Windows update.
- [ ] **Restart.** A patch does nothing until the server restarts. Sophos found 7 of 12 servers "patched" but not restarted.
- [ ] Run audit/Check-NemesIIS.ps1. Confirm System.Web.dll is a fixed build both on disk and loaded in memory, and that no restart is pending.
- [ ] Windows Server 2012 / 2012 R2 (end of life, no fix): take it offline, put it behind a WAF that blocks the request shapes, or migrate. The server Weaxor encrypted was 2012 R2.
- [ ] Check that no .NET package is missing. Sophos saw one server still exploitable after restarts for that reason.

## 2. Hunt, looking back to before Dec 8
- [ ] Search IIS logs from Dec 1 onward for cookieless (X( tokens, triple-dot traversal, WinSxS / aspnet_webadmin paths, U+2028 or curly quotes, and the PoC user agent (sigma/nemesiis_iis_request_shape.yml, suricata rules).
- [ ] EDR: w3wp.exe → vbc.exe → App_Web_*.dll → cmd/powershell/whoami/etc. (KQL queries 1–3).
- [ ] Look for web shells and new .aspx/.ashx files written by w3wp.exe. Look for tasks named like DeviceHealth or Windows Defender, and for IFEO debugger values.
- [ ] Sweep the curated IOCs (detections/iocs/nemesiis_iocs_curated.csv) and scan web roots, ProgramData and Temp with the YARA rules.

## 3. If you find exploitation, or the server was exposed and unpatched
- [ ] **Rotate ASP.NET machine keys** (CISA: do this after patching on every exposed server). Make new keys and set them explicitly in web.config or with the IIS Manager Machine Key feature. For auto-generated keys, clear HKCU\Software\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys for the app pool identity. Restart IIS.
- [ ] Rotate everything the app pool could read: database connection strings, API keys, service-account passwords, and cloud workload credentials (Huntress saw AWS, Azure and GCP credentials targeted).
- [ ] Sign everyone out by invalidating forms-auth and session tokens.
- [ ] Remove persistence (web shells, tasks, IFEO keys, services). If you see Cobalt Strike, TDGate, DSHBackdoor or ransomware staging, rebuild instead of cleaning.
- [ ] Check backups are intact before restoring. .sorry and Weaxor go after SQL/MySQL data and backups first.
- [ ] US federal agencies: do the CISA KEV forensic triage (due Dec 12, 2026) and report.

## 4. Hardening
- [ ] Set targetFramework to 4.6.2 or higher, or turn off legacy path handling where the app allows it.
- [ ] Turn off cookieless sessions/auth where they aren't used (sessionState cookieless="UseCookies").
- [ ] Run app pools as least-privilege ApplicationPoolIdentity, not LocalSystem.
- [ ] WAF rule: block requests whose URL has (X( together with traversal, U+2028, or a WinSxS path.
- [ ] Keep detections running (Sigma/KQL/Suricata/YARA in this kit). Consider deploying the honeypot/ decoy.
