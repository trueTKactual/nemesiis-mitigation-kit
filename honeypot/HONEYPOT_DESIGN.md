# NemesIIS decoy ("trap") server: design

**Goal:** Make attackers who scan for NemesIIS reveal themselves (IP, tooling, timing), and plant a **tagged canary machine key** that sets off an alert if it is ever used. The decoy itself never becomes exploitable, and nothing is ever launched back at anyone.

## Why this design is safe
- The decoy runs **patched** .NET Framework and has been **restarted** after the patch. The NemesIISTrap module also ends exploit-shaped requests at BeginRequest, **before** ASP.NET compiles any page. Two layers protect it.
- The decoy never deserializes ViewState. It logs and drops any it receives. Canary login tickets are only parsed (FormsAuthentication.Decrypt), and no handler ever acts on them.
- Run it on an isolated VM or VLAN with **egress denied**, except log shipping to your SIEM. Nothing real on it: no domain join, no real data, no real credentials.
- Nothing is ever sent back to attackers. This kit is passive logging only.

## Parts
| File | Role |
|---|---|
| NemesIISTrap.cs | IHttpModule. Logs exploit-shaped requests, scanner user agents, and canary tripwires to JSON lines |
| web.config.decoy | Decoy site config: canary machineKey, ViewState off, module registered |
| New-CanaryMachineKey.ps1 | Makes a unique canary key and ID for each decoy and records its fingerprints in canary_registry.csv |
| trap_to_stix.py | Turns trap logs into a STIX 2.1 bundle and a CSV you can share. Raw URLs are hashed so no exploit strings get republished |

## The new part: canary machine keys
Attackers copy machine keys so they can come back after you patch. The decoy hands out a fake win: a request that tries to read machine-key material gets back a key fragment. That key is the decoy's real key, so it is a **canary**. Any later forged .ASPXAUTH cookie that decrypts under it fires the "canary_auth_cookie" alert. The decoy never issues tickets, so a valid ticket can only come from someone holding the stolen key. The key's ID connects the alert to one decoy and one time window. If the key or its fingerprint turns up in a leak, the registry shows exactly where it came from. If you run several decoys, give each one its own key so you can tell theft campaigns apart.

## Deploy (Windows Server 2019/2022/2025, IIS)
1. Build a fresh, fully patched VM, restart it, and confirm with audit/Check-NemesIIS.ps1 that System.Web.dll is a fixed build.
2. Make a key: ~~~ .\New-CanaryMachineKey.ps1 -DecoyName decoy-01 ~~~ then paste its values into web.config.decoy and save that as the site's web.config.
3. Compile the module: ~~~ csc /target:library /r:System.Web.dll NemesIISTrap.cs ~~~ (csc.exe ships with .NET Framework 4.x, under %WINDIR%\Microsoft.NET\Framework64\v4.0.30319). Copy NemesIISTrap.dll into the site's bin folder.
4. Create C:\TrapLogs and give the app pool identity write access only there.
5. Put a believable static landing page in the site. Expose ports 80/443 only, with egress blocked.
6. Ship C:\TrapLogs\*.jsonl to your SIEM. The KQL file has a "canary tripwire" query for a custom table (NemesIISTrap_CL).
7. Each day: ~~~ python3 trap_to_stix.py nemesiis-trap.jsonl --out-prefix share/YYYY-MM-DD ~~~ Review the output, then share it (for example with CISA or MSRC) only if your organization approves.

## Legal and ethical notes
- Run decoys only on infrastructure you own or are authorized to use. Logging traffic sent to your own server is normal defensive practice. Check with counsel about local privacy rules for keeping IP addresses.
- Never hack back, never touch attacker infrastructure, and never use the canary key against anyone. It exists only to detect.
- Treat the logs as sensitive. They may contain victims' IPs from compromised proxies.

## Limits
- **NemesIISTrap.cs is compiled in the Windows CI** (GitHub-hosted Windows Server 2022 and 2025 runners, csc), but it has **not yet been run as a live honeypot**. It needs a Windows/IIS lab test before anyone deploys it.
- Request-shape detection follows published shapes. A new variant could avoid the regex, so patching is still the actual defense.
