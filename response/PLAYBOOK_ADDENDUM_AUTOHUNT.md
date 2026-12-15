# Playbook addendum: NemesIIS Autohunt worm

Add to response/RESPONSE_PLAYBOOK.md. Source: ESET Research X thread, Dec 14, 2026, 11:40 AM CT, https://x.com/ESETresearch/status/2132531261348487376 (posts 1/10-10/10). ESET describes the worm's design; it gives no victim counts.

## What changed
ESET Research reports a self-spreading worm, "NemesIIS Autohunt", that picks countries (about 70% from a preferred list of 34 that includes the US), downloads that country's IP list from ipdeny.com, scans a random /16 on ports 80 and 443 with 512 threads, fingerprints IIS/ASP.NET hosts, exploits NemesIIS (CVE-2026-142748), drops a downloader for next-stage malware, and reports successful infections to `x.trustx[.]cc/iispost.php`. Any unpatched internet-facing IIS server can be hit by infected servers anywhere, not only by the original operators. A compromised server can itself become a scanner.

## Order of work
1. **Patch first.** Install Microsoft's Dec 8, 2026 .NET Framework update and the Dec 10 out-of-band update, then **restart the server**. Verify with audit/Check-NemesIIS.ps1. Server 2012/2012 R2 has no fix: keep it off the internet. If you cannot patch yet, apply the kit's stopgap (patch/) and restrict inbound access.
2. **Patching does not clean a server that was already hit.** Run response/Hunt-NemesIISCompromise.ps1 (read-only) on every internet-facing IIS server, patched or not.
3. **Contain the w3wp child-process behavior.** Look for w3wp.exe starting cmd, PowerShell, certutil, curl, bitsadmin, or any unusual child (kit Sigma nemesiis_w3wp_suspicious_child.yml, KQL Q01, hunt H06). If found: cut inbound and outbound internet at the edge, leave the server powered on, and preserve evidence (playbook sections 1-2).
4. **Hunt for the downloader.**
   - Files or processes named `sihosts.exe` or `iis.exe` (Sigma autohunt_payload_process_or_file.yml / autohunt_payload_file_create.yml, KQL AH01/AH02). `sihost.exe` with one "s" is the legitimate Windows process.
   - SHA-1 `dc7354f29d4c16dd1311f0fe6cca734d297c321b` (sihosts.exe) and `9f958b7bc46e3f8cbf64a56523d261524f4f1d6e` (iis.exe). Check with `Get-FileHash -Algorithm SHA1`. response/Hunt-NemesIISCompromise.ps1 loads the curated sha1, filename, domain and url rows: it flags files with those names (H13), reports files whose SHA-1 matches (H12), and looks for the domains and URLs in file and log text (Medium, deduplicated per indicator), and in process command lines, the DNS resolver cache and live connections mapped by the DNS cache (High). See "Hunt report: H13 indicator text" in RESPONSE_PLAYBOOK.md.
   - DNS, proxy or firewall logs showing `jiancai008.com`, `zhzy999.net`, `trustx.cc`, `/sys/iis.exe` or `/iispost.php` (Suricata SIDs 1427511-1427516, KQL AH04).
   - The server fetching ipdeny.com zone lists, or one host connecting to hundreds of outside IPs on 80/443 (KQL AH05/AH06): signs the server is acting as a worm node.
   - YARA: detections/yara/autohunt.yar over Temp, ProgramData, Public and web folders.
5. **Block egress** to the three C2 domains and restrict outbound 80/443 from IIS servers (patch/WAF_AND_EGRESS_ADDITIONS.md).
6. **If compromised:** follow the main playbook: contain, preserve, rebuild by default, rotate machine keys and credentials after patching, restore from known-good backups.
7. **Reporting:** follow the kit playbook's existing reporting section (section 7) and your own organization's incident-reporting requirements. Include the ESET indicators above and the evidence you preserved.

Do not scan, probe or connect to the published C2 infrastructure or to any third-party system.
