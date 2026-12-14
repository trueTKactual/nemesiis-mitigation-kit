# NemesIIS kit security audit

Audit date: 2026-12-14 (Central time). Scope: every file in this repository.
Done by Researchy (an AI research agent) at Thomas K. Morgan, II's order: "there better not be any malware spyware phishing scams or any other bullshit written into this code."

## Verdict

**No malware, spyware, phishing, scam, data-collection, exfiltration, persistence, backdoor, hidden or obfuscated code was found.** Nothing needed to be removed. Two small items were improved (see "Changes made because of the audit"). One honest limit: this is a careful read plus automated sweeps and two scanners, done by an AI agent. It is not a certified third-party audit, and ClamAV is signature-based, so a clean ClamAV result alone proves little. Anyone can re-run every check below; the commands are listed. Please test the kit on a non-production server first and have your own security staff read it before use. That is also what we ask of anyone who uses it.

## What the kit contains (so you can judge what should and should not be there)

| Area | Files | What it does |
|---|---|---|
| `patch/` | Apply-NemesIISMitigation.ps1, Remove-NemesIISMitigation.ps1, Rotate-MachineKeys.ps1, module/NemesIISGuard.cs (+ .csproj), rules/nemesiis_patterns.tsv | Changes IIS configuration only: Request Filtering, URL Rewrite rules, per-site web.config settings, and ASP.NET machine-key rotation. Every change is backed up first and can be rolled back. |
| `audit/` | Check-NemesIIS.ps1 | Read-only exposure check. Writes one JSON report you choose. |
| `response/` | Hunt-NemesIISCompromise.ps1, RESPONSE_PLAYBOOK.md | Read-only compromise hunt (H01-H12). Writes JSON, HTML and a .sha256 file to an output folder you choose. |
| `detections/` | 12 Sigma rules, 1 YARA file (9 rules), 1 Suricata file (20 rules), 1 KQL file, IOC CSVs | Detection content only. |
| `honeypot/` | NemesIISTrap.cs, New-CanaryMachineKey.ps1, trap_to_stix.py, web.config.decoy | Optional decoy for an isolated lab server. |
| `tests/` and `.github/workflows/` | test scripts, harmless fixtures, 2 workflows | Run only on GitHub's disposable Windows runners. |
| docs | markdown | Text only. |


## Method and evidence

1. **Whole-folder text sweeps** (ripgrep, hidden folders included, run on the whole folder) for each category below; every hit was read in context.
2. **Line-by-line reading** of every script that changes anything: Apply, Remove and Rotate-MachineKeys, NemesIISGuard.cs, NemesIISTrap.cs, New-CanaryMachineKey.ps1, trap_to_stix.py, both workflows, both Windows test scripts, the fixtures. The read-only audit and hunt scripts (412 and 503 lines) were read for every statement that touches the file system, registry, network or processes.
3. **Scanners:** ClamAV 1.4.6 (signatures 28211, dated 2026-12-14, 3,628,210 known signatures) and PSScriptAnalyzer 1.25.0.
4. **Structural checks:** file types, symlinks, executable bits, hidden files, zero-width and bidirectional Unicode characters, hex-string lengths, CSV formula cells, and that every SHA-256 in the YARA and KQL files exists in the IOC CSV.

### Category results

| Category | Sweep | Result |
|---|---|---|
| **Outbound network calls** in code shipped to users (patch/, audit/, response/, detections/) | Invoke-WebRequest, Invoke-RestMethod, WebClient, HttpClient, HttpWebRequest, TcpClient, sockets, BITS, curl, wget, Send-MailMessage, DNS lookups, FTP, SSH, SMTP | **None.** The only matches are the *names* of tools inside detection patterns and strings (certutil, bitsadmin, curl, nslookup in Sigma/hunt regexes that look for attackers using them). The URLs in the hunt script ($Src table) are printed as citations in the report; they are never fetched. |
| Network calls in tests/ and workflows | same | tests/windows scripts call only `localhost`/`127.0.0.1` (the sample IIS site on the runner). windows-iis-test.yml downloads one file, Microsoft's IIS URL Rewrite MSI from download.microsoft.com, and aborts unless Authenticode status is Valid and the signer is Microsoft Corporation. Both workflows also install the PSScriptAnalyzer lint module from the PowerShell Gallery, pinned to version 1.25.0 (disposable runner only; nothing in the kit installs software on a user's server). Nothing is uploaded anywhere except the GitHub test artifact (test output) attached to the workflow run. |
| **Hidden, encoded or dynamic code** | FromBase64String/ToBase64String, Invoke-Expression, iex, -EncodedCommand, ScriptBlock::Create, eval/exec/compile, pickle, marshal, XOR, numeric char-code strings, Assembly::Load | **None executed.** FromBase64String and Assembly::Load appear only as *search patterns* the hunt script looks for inside suspect web pages (Hunt line 187). Add-Type / Assembly::LoadFrom load Microsoft's own IIS management DLL (Apply, Rotate) and System.Web / the in-box C# compiler for local unit tests. [char]0x2028-style constants are the Unicode characters the exploit uses, built as strings so the files stay plain ASCII. No string in the kit is decoded and then run. |
| **Data collection / exfiltration** | any code that reads then transmits | **None.** No code path sends data off the machine. Reports are written only to a local folder the operator names. The reports can quote command lines, IP addresses, user names and paths from the operator's own logs, so they are sensitive; this is now stated in the hunt script header and the playbook. |
| **Credential or key access** | machineKey, validationKey, decryptionKey, AutoGenKeys, passwords | Check-NemesIIS and the hunt read machineKey settings only to compute a short fingerprint or to report that a hard-coded key exists; they never print or store key values. Rotate-MachineKeys.ps1 generates a new random key with the .NET crypto RNG, writes it only into the web.config being changed, and keeps the old config in a DPAPI (LocalMachine) encrypted backup in an Administrators/SYSTEM-only folder. It prints fingerprints, never keys. New-CanaryMachineKey.ps1 (honeypot) prints freshly generated random decoy keys on purpose, so you can paste them into the decoy; it never reads real keys. |
| **Persistence / system tampering** | schtasks, Register-ScheduledTask, New-Service, Run keys, Set-ItemProperty, reg add, Set-MpPreference, netsh, auditpol, New-LocalUser, event-log clearing | **None in anything a user runs.** Register-ScheduledTask, New-LocalUser and auditpol appear **only** in tests/windows/Invoke-HuntTest.ps1, which plants a harmless fake task and a throwaway account on a disposable GitHub runner so the hunt has something to find. The registry and Run-key references in the audit and hunt scripts are reads (Get-ItemProperty, Get-ChildItem). No Defender settings, firewall rules, services, startup entries or logs are touched. |
| **Deletes / file changes** | Remove-Item, del, rm, File.Delete, rmtree | Remove-NemesIISMitigation.ps1 line 39 deletes only a web.config that the mitigation itself created (the manifest records `existed = false`). Rotate-MachineKeys.ps1 (restore path) does the same. tests/test_suricata.sh deletes its own mktemp folder. The Windows test deletes its own test `bin` folder. Nothing else deletes. |
| **What the mitigation scripts may write** | Apply, Remove, Rotate | IIS applicationHost.config (Request Filtering deny sequences, maxUrl, URL Rewrite global rules named `NemesIIS-*`), each site's root web.config (cookieless=UseCookies, maxUrlLength<=260, optional legacy-path switch), and the machineKey element (Rotate only). Before any write: appcmd configuration backup, a copy of applicationHost.config, a copy of every web.config with SHA-256, and manifest.json, in an ACL-restricted folder. Both support -WhatIf. Remove verifies hashes and restores. Nothing else on the server is modified. |
| **Binaries** | file(1) on every file | **None.** Every file is text. No .exe, .dll, .msi, .so, images, macros, Office files or compiled artifacts anywhere. The C# is shipped as source (.cs) to be compiled by the operator or the in-box compiler. |
| Symlinks, executable bits, hidden files | find | None. Only `.github/` (the two workflows). |
| Invisible text tricks | zero-width, bidi override, soft hyphen, control characters | None in any file. |
| **Detection content is detection-only** | Suricata actions, YARA imports, KQL control commands, Sigma keys | Suricata: 20 rules, all `alert` (no drop, reject, pass, Lua, filestore, datasets). YARA: only `import "hash"` (hashing for the SHA-256 rule); no exec, no cuckoo. KQL: no `.set/.drop/.ingest/.alter` control commands, no externaldata, no http_request, no plugins; read queries only. Sigma: only title/id/status/description/references/author/date/tags/logsource/detection/falsepositives/level and two correlation blocks; no actions. |
| **IOC CSV** | 602 rows (curated), plus the two vendor source files | Data only. Rows list live attacker IPs, domains, file names and hashes copied from Sophos, Huntress and other vendor reports, each row citing its source. Nothing parses a URL or domain from the CSV to fetch it; the scripts read only the sha256, ip and user-agent rows for matching. No cell starts with = + @ (no spreadsheet formula injection). Every one of the 44 SHA-256 values in the YARA file and 6 in the KQL file exists in the CSV; no unexplained hex strings (only 40- and 64-character hashes). |
| **Honeypot and test fixtures** | vs.aspx, hdr.aspx, default.aspx, about.aspx, static.html, site.css, web.config (test and decoy) | Each is a plain page that prints a fixed string or encodes a query value (default.aspx HTML-encodes its input). No file reads, process launches, requests out, or deserialization of request data. NemesIISTrap.cs only appends JSON lines to a local log file, answers 404 or a fake canary web.config, and never connects out or reads ViewState content. The decoy web.config says in its header never to use its keys on production. |
| **Workflows** | .github/workflows/*.yml | `permissions: contents: read` only; no `secrets.*`, no GITHUB_TOKEN use, no `pull_request_target`; triggers are push to main and manual dispatch. Third-party actions (actions/checkout, actions/upload-artifact) are pinned to full commit SHAs. They run on GitHub-hosted windows-2022 and windows-2025 runners, which are discarded after each job. |
| **Phishing / scam content** | links and asks in docs and drafts | Links go only to the vendor, Microsoft, CISA, NIST, GitHub and similar sources cited as evidence. No credentials, payment or remote-access request anywhere. The kit is signed only "Thomas K. Morgan, II". |

## Scanner results

**ClamAV 1.4.6**, signature database 28211 (2026-12-14), 3,628,210 signatures: `clamscan -r` on the full tree of this repository before it was published: 0 infected (log: audit/scanlogs/clamscan-public-tree.txt). gitleaks 8.30.1 on the same tree: no leaks.

**PSScriptAnalyzer 1.25.0** on all 9 PowerShell files: **0 errors**; 0 hits on every security rule (Invoke-Expression, plain-text passwords, ConvertTo-SecureString -AsPlainText, username/password parameters, broken hash algorithms, global variables). Findings are style only, every one benign:

| Count | Rule | Why it is benign |
|---|---|---|
| 186 | PSAvoidUsingPositionalParameters (Information) | Style: `Join-Path $a $b` style calls. |
| 8 | PSAvoidUsingWriteHost (Warning) | Hunt and audit scripts print a console summary. No security effect. |
| 4 | PSUseUsingScopeModifierInNewRunspaces (Warning) | In the CI test (Invoke-IISMitigationTest.ps1 lines 93-94): variables passed to a local job as arguments. Test only. |
| 2 | PSReviewUnusedParameter (Warning) | Invoke-IISMitigationTest.ps1:7 (test); Hunt line 54 is a false positive (the parameter is used inside a function). |
| 1 | PSUseSingularNouns (Warning) | A function name in the CI test. |

Syntax: all PowerShell files parse with zero errors under PowerShell 7 (checked on this box). The Windows behavior was tested on the CI runners (Windows PowerShell 5.1).

## Test status relevant to safety

Both workflows run on GitHub-hosted windows-2022 and windows-2025 runners; see this repository's Actions tab for current results. In the build-time runs the hunt script passed 27 of 27 checks and the mitigation passed 23 checks on both runner types. These tests ran on disposable runners. They confirm the scripts do what they say; they do not replace your own testing.

## Changes made because of the audit

1. Hunt-NemesIISCompromise.ps1 header and RESPONSE_PLAYBOOK.md now state that reports can contain command lines, IPs and user names from your logs, so treat them as sensitive. The script still makes no network calls.
2. Wording only: reworded the README, guide, playbook, hunt HTML footer and patch README so they ask readers to test first and use the kit only if it fits.

3. Dec 14, 2026 (afternoon, Central time): removed a state-specific contact row from response/RESPONSE_PLAYBOOK.md and replaced one place name in a test URL (tests/test_patch_rules.py). Text only; no detection logic changed.

No code was removed, because nothing suspicious was found.

## How to re-check this yourself

- Network and encoding sweep: `rg -n -i "Invoke-WebRequest|Invoke-RestMethod|WebClient|HttpClient|TcpClient|FromBase64String|Invoke-Expression|iex |-EncodedCommand" patch audit response detections`
- File types: `find . -type f -exec file {} +` (all text)
- Hashes: `sha256sum -c SHA256SUMS`
- ClamAV: `clamscan -r .` ; PSScriptAnalyzer: `Invoke-ScriptAnalyzer -Path . -Recurse`
- Dry run of the mitigation: `.\patch\Apply-NemesIISMitigation.ps1 -WhatIf`

## Known limits

- Not tested: Windows Server 2012 R2 (scripts only parse-checked for PowerShell 4.0), live Exchange or SharePoint, real exploit traffic or real web shells, hunt checks that need a true positive (for example w3wp.exe child processes), false-positive rates on production traffic.
- Check-NemesIIS.ps1 builds its default -IocCsv path from $PSScriptRoot in the param block. $PSScriptRoot can be empty there when a script is started with -File (seen for the hunt script in CI, where it is already handled), which could stop Check-NemesIIS.ps1 at start-up. Robustness, not security: pass -IocCsv explicitly if it complains.
- Detection rules can produce false positives. Sigma rules are marked experimental.
