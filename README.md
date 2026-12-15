# NemesIIS countermeasure kit (CVE-2026-142748 and CVE-2026-105519)

Defensive community kit, Dec 14, 2026. It is a **community stopgap, not a replacement for Microsoft's update**: patch first. It contains **no exploit code and no weaponized payloads.** Detection strings follow published request shapes and IOCs.

## What's inside
| Path | Contents |
|---|---|
| detections/sigma/ (12 rules) | w3wp suspicious children, marker strings, machine-key discovery, 4663 AutoGenKeys access, .sorry MSBuild loader, generic MSBuild proxy execution, DB service stops, ransom extensions, ransomware correlation, task/IFEO persistence, Weaxor IFEO, IIS request shapes |
| detections/sigma/autohunt_*.yml (6 rules) | **NemesIIS Autohunt worm:** payload names sihosts.exe / iis.exe (process and file create), ESET SHA-1 IoCs, worm C2 domains and paths, DNS lookups, ipdeny zone-list fetches. Side by side with the kit's Sigma rules, not merged |
| detections/kql/nemesiis_hunting.kql | Defender XDR and Sentinel hunting queries, including a canary tripwire query |
| detections/kql/autohunt_hunting.kql | **Autohunt:** KQL hunting queries AH01-AH07. Side by side with nemesiis_hunting.kql |
| detections/yara/autohunt.yar | **Autohunt:** strings shown in ESET Research's screenshots. Side by side with nemesiis.yar; load both |
| detections/suricata/autohunt.rules | **Autohunt:** DNS and HTTP rules, SIDs 1427511-1427517. Side by side with nemesiis.rules; load both |
| patch/WAF_AND_EGRESS_ADDITIONS.md | **Autohunt:** why no new inbound pattern is needed, plus egress blocking guidance for the worm C2 hosts |
| response/PLAYBOOK_ADDENDUM_AUTOHUNT.md | **Autohunt:** addendum to RESPONSE_PLAYBOOK.md for servers hit by the worm |
| tests/autohunt/ | **Autohunt:** tests with synthetic, inert fixtures (Sigma, KQL predicates, Suricata replay, YARA, false-positive cases) and a hunt-script regression test |
| detections/yara/nemesiis.yar | Compiled-source breakout, log request shapes, output markers, .sorry loader/task/payload, Weaxor, TDGate, published SHA-256 hashes |
| detections/suricata/nemesiis.rules | URI shapes, scanner user agents, response markers, known payload/C2 hosts and IPs (SIDs 1427481+) |
| detections/iocs/ | Curated IOC CSV with sources, plus raw Sophos and Huntress lists. The 12 Autohunt indicators from ESET Research (SHA-1, file names, domains, URLs) are **merged** into nemesiis_iocs_curated.csv |
| audit/Check-NemesIIS.ps1 | Read-only server audit: OS support, System.Web.dll fixed builds (disk and memory), pending restart, legacy path handling, app pool identities, machine-key fingerprints (never the keys), IOC hunt. Writes optional JSON output |
| audit/REMEDIATION_CHECKLIST.md | Patch → restart → hunt → rotate keys → harden |
| honeypot/ | Decoy design, IHttpModule trap, decoy web.config, canary key generator, STIX exporter |
| patch/ | **Community mitigation (stopgap, not Microsoft's fix):** Apply/Remove/Rotate scripts, URL Rewrite + Request Filtering rules, optional NemesIISGuard module, README_PATCH.md, PATCHING_GUIDE.md (KB numbers), TEST_RESULTS.md |
| response/ | **Already compromised?** Hunt-NemesIISCompromise.ps1 (read-only hunt: web shells, ViewState/machine-key abuse events 1316/4009, w3wp.exe children, new admins and tasks, Weaxor and Sorry/.sorry artifacts, IIS log IOCs, SHA-1 IOC matches, IOC file names and IOC domain/URL text (Medium, deduplicated); JSON + HTML report with SHA-256 file; every check cites a source) and RESPONSE_PLAYBOOK.md (contain, preserve, eradicate, rotate, patch, restore, who to call; Exchange and SharePoint notes) |
| GUIDE_SMALL_ORGS.md | One-page plain-language guide for schools, clinics, town offices and small businesses with no IT staff |
| .github/workflows/ | Windows Server 2022/2025 IIS integration test and compromise-hunt test (GitHub Actions) |
| tests/ | Validators for Sigma, YARA, Suricata and KQL; patch rule false-positive test (266 legit URLs); Windows IIS test |
| LICENSE | MIT License |
| SHA256SUMS | Hashes of every file in the kit |

## NemesIIS Autohunt worm
ESET Research described the NemesIIS Autohunt worm on Dec 14, 2026 (X thread starting at https://x.com/ESETresearch/status/2132531261348487376). Layout: the Autohunt detection files are kept **side by side** with the kit's own files (names start with `autohunt`), so load both sets. The Autohunt indicators are **merged** into detections/iocs/nemesiis_iocs_curated.csv. response/Hunt-NemesIISCompromise.ps1 now loads the curated `sha1`, `filename`, `domain` and `url` rows: H12 also hashes suspect files with SHA-1, and the new H13 check flags files with published IOC names, IOC domain/URL text in file contents and process command lines, and IOC domains in the DNS resolver cache. Existing IP, user-agent and SHA-256 matches are unchanged.

## H13 indicator text: severity, deduplication, domain matching and exclusions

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

## Quick use
- Hunt for compromise (as admin, read-only): ~~~ powershell -ExecutionPolicy Bypass -File response\Hunt-NemesIISCompromise.ps1 ~~~ then read response\RESPONSE_PLAYBOOK.md
- Audit a server (as admin): ~~~ powershell -ExecutionPolicy Bypass -File audit\Check-NemesIIS.ps1 -OutputPath C:\temp\nemesiis.json ~~~
- Sigma: convert with sigma-cli for your SIEM's backend.
- KQL: paste into Defender Advanced Hunting or Sentinel. Change table names if yours differ.
- YARA: ~~~ yara -r detections/yara/nemesiis.yar C:\inetpub ~~~
- Suricata: add detections/suricata/nemesiis.rules to your rule files and set HTTP_PORTS and HOME_NET. Add detections/suricata/autohunt.rules too for the worm.
- YARA: ~~~ yara -r detections/yara/autohunt.yar C:\Windows\Temp ~~~ for the worm strings.

## What was tested (on a Linux build box, Dec 14, 2026)
- Sigma: 12 files (12 detection rules plus 2 correlation rules) load under pySigma with 0 parse errors. 10 of the 12 detection rules convert to KQL with the current pySigma Kusto backend (Microsoft XDR pipeline; pySigma 1.5.1, backend 1.0.1); "NemesIIS - Exploit Request Shapes in IIS / Web Server Logs" (nemesiis_iis_request_shape.yml) and "NemesIIS - Object Access to ASP.NET AutoGenKeys Registry Store" (nemesiis_machinekey_registry_access_4663.yml) do not convert and should be used with a SIEM backend that supports them, or translated by hand. The 2 correlation rules (nemesiis_ransomware_correlation.yml) are not converted by this backend.
- YARA: compiles. Positive and negative synthetic samples behave as expected (tests/test_yara.py).
- Suricata: rules load with no errors, and a synthetic PCAP fires the expected SIDs (tests/test_suricata.sh).
- KQL: every query parses with no syntax errors under Microsoft Kusto.Language (tests/test_kql.ps1). Not run against live Defender/Sentinel tables.
- Check-NemesIIS.ps1: zero PowerShell parse errors. PSScriptAnalyzer clean except stylistic Write-Host. Smoke-run on Linux pwsh, where the Windows-only checks skip cleanly. It has since run on the GitHub-hosted Windows Server 2022 and 2025 IIS runners (see "Windows CI" below).
- Honeypot: trap_to_stix.py tested on synthetic logs. New-CanaryMachineKey.ps1 parses and runs. web.config.decoy is well-formed XML. NemesIISTrap.cs is compiled in the Windows CI (see "Windows CI" below), but it has not yet been run as a live honeypot.

- Autohunt: the 6 Autohunt Sigma rules load under pySigma with 0 parse errors; 5 of 6 convert to KQL (autohunt_dns_c2.yml has no XDR table mapping; use AH04). KQL AH01-AH07 parse with no syntax errors under Kusto.Language. Suricata loads autohunt.rules alone and together with nemesiis.rules. YARA compiles autohunt.yar alone and together with nemesiis.yar. tests/autohunt/run_tests.py and tests/autohunt/test_hunt_autohunt.py use synthetic, inert fixtures only; the hunt-script test compares the updated script with the previous version to show existing matches are unchanged. The hunt-script changes were smoke-run on Linux pwsh only, where the Windows-only checks (running processes, DNS cache) skip.

## Windows CI (GitHub-hosted runners, release commit 89085cd, Dec 15, 2026)
- Runners: Windows Server 2022 and Windows Server 2025 (IIS 10, ASP.NET 4.8, Windows PowerShell 5.1). The runners had unpatched System.Web 4.8.9344.0.
- Compromise-hunt test, run [49566281233](https://github.com/trueTKactual/nemesiis-mitigation-kit/actions/runs/49566281233): **27 of 27 checks passed** on both windows-2022 and windows-2025. Finding counts on both runners: clean server 0 Critical, 0 High, 0 Medium, 2 Info, 2 OK; default-window run on the clean runner 0 Critical, 0 High, 9 Medium, 4 Info, 2 OK; planted-marker run 9 Critical, 6 High, 5 Medium, 3 Info, 0 OK.
- IIS mitigation test, run [49566234156](https://github.com/trueTKactual/nemesiis-mitigation-kit/actions/runs/49566234156): **23 of 23 checks passed** on both windows-2022 and windows-2025. This includes: audit/Check-NemesIIS.ps1 ran on those runners and wrote its JSON report; honeypot/NemesIISTrap.cs compiled with csc; rollback restored applicationHost.config and the site web.config byte for byte.
- Only harmless name-only markers and synthetic, non-functional request shapes were used. No real web shells and no real exploit traffic.

## Not tested
- Hunt checks that were never exercised against a real positive case on a runner (they only stayed quiet on a clean server): suspicious children of w3wp.exe (live, Security 4688, Sysmon), the Unicode-breakout compile-record match, .q7x/FmMod web.config checks, IFEO and Run-key persistence, IOC IP/SHA-256 matches, a non-Microsoft preStartInitList entry, and Exchange/SharePoint web-root discovery.
- Windows Server 2012 R2 / PowerShell 4.0: scripts were only parse-checked, never run.
- No real web shells and no real exploit traffic were used anywhere. Only harmless name-only markers and synthetic, non-functional request shapes.
- No live Exchange or SharePoint servers.
- False-positive rates on production traffic, and detection rules against live Defender/Sentinel tables.
- Lab-test everything before you alert on it in production.

## Patch (community mitigation)
See patch/README_PATCH.md and patch/PATCHING_GUIDE.md. **Patch first.** Microsoft's Dec 8, 2026 .NET Framework update and Dec 10, 2026 out-of-band Windows update are the fix. The mitigation is a stopgap for servers that can't patch yet and for Windows Server 2012 / 2012 R2.

## How we ask you to use it
Our request is that you test the patch, check that it's useful and meets your needs, then use it. Check it first. If you don't like it, don't use it. If you need it, there you go.

## Tests
The two GitHub Actions workflows in .github/workflows/ run on Windows Server 2022 and 2025 runners (IIS 10, ASP.NET 4.8, Windows PowerShell 5.1) on every push to main and on manual dispatch. See the Actions tab for current results. The "What was tested" and "Not tested" lists above say exactly what is and is not covered.

## License
License: MIT (see LICENSE). Third-party IOC values keep the attribution to their published sources shown in each row.

The separate SADL paper review formerly in `sadl-review/` now lives at https://github.com/trueTKactual/sadl-review.
