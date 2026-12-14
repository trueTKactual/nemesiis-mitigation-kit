# NemesIIS community mitigation ("virtual patch"): stopgap only

**This is not a patch. It does not replace Microsoft's update.** The real fix for CVE-2026-142748 is the Dec 8, 2026 .NET Framework security update. Servers also need the Dec 10, 2026 out-of-band Windows update for CVE-2026-105519, which also carries the Dec 8 Windows fixes, including IIS2Bleed (CVE-2026-145705). See PATCHING_GUIDE.md. This kit is for servers that can't be patched today, and for Windows Server 2012 / 2012 R2, which Microsoft is not fixing. Microsoft's own position: "Configuration changes and perimeter security controls aren't substitutes for the security update" (MSRC, Dec 10). CISA: "WAF rules are a temporary compensating control and do not replace patching" (Dec 10).

Prepared by Researchy for Thomas K. Morgan, II, Dec 14, 2026. Test it first; see the license note in ../README.md.

## What it does
| Layer | How | Where it comes from | Status |
|---|---|---|---|
| 1. IIS Request Filtering (built into IIS, server-wide) | Denies the URL sequence "..." and the cookieless tokens "(X(", "(S(", "(A(", "(F(". **CI finding: the ASP.NET ISAPI filter strips cookieless tokens before Request Filtering runs, so those token entries never fire. They are kept only as harmless defense in depth. Layer 2 (AspFilterSessionId header rule) or layer 4 does the real cookieless blocking.** Sets allowHighBitCharacters=false (refuses non-ASCII in the URL; skip with -AllowNonAsciiPath). Caps maxUrl at 260 | watchTowr: block "cookieless session segments (/(X(A))/), triple-dot segments (/.../), or any non-ASCII character in raw or percent-encoded form". Searchlight: attack surface grows when maxUrlLength > 260. Sophos: "set a maximum URL length". The settings themselves are standard, Microsoft-documented IIS Request Filtering options | Vendor-recommended shapes, Microsoft-documented settings |
| 2. IIS URL Rewrite global rules (only if URL Rewrite 2.1 is installed) | Regex on the raw URL (UNENCODED_URL) for: cookieless token; triple-dot segment (raw or %2e); U+2028/U+2029 and curly or fullwidth quotes (raw or encoded); WinSxS / aspnet_webadmin path; non-ASCII in the path. Also blocks any request carrying the AspFilterSessionId header, which is how a stripped cookieless token reaches ASP.NET. This was found in our CI and is what actually stops the cookieless gadget. Matching requests get 404 before ASP.NET compiles anything | watchTowr (above). Searchlight and Microsoft (Dec 11) on cookieless "(X(" markers and traversal. CISA: look for "encoded quotation marks, Unicode punctuation variants, or line separators in URL paths". PwnDefend (Dec 9) published a URL Rewrite virtual patch of the same kind and says it is "not 'production' validated" | Vendor-recommended. Our exact regexes are **original (experimental)** |
| 3. Per-site web.config | cookieless="UseCookies" for sessionState, forms auth and anonymousIdentification. Lowers httpRuntime maxUrlLength to 260 if it is set higher. Optional -DisableLegacyPathHandling adds AppContext switch Switch.System.IO.UseLegacyPathHandling=false | Searchlight: legacy path handling is on for apps targeting < 4.6.2. Microsoft documents the switch ("Mitigation: Path Normalization", learn.microsoft.com). Searchlight also notes the cookieless filter stays active even when the app doesn't use cookieless sessions, so **this layer is defense in depth, not a block**; layers 1–2 do the blocking | Microsoft-documented settings. Legacy-path switch is off by default (app-compatibility risk) |
| 4. NemesIISGuard.dll (optional managed module, module/) | Same classifier as layer 2 plus the AspFilterSessionId header check, in a .NET IHttpModule at BeginRequest. Use where URL Rewrite can't be installed | Original. **Experimental** |
| Machine-key rotation (Rotate-MachineKeys.ps1) | Encrypted (DPAPI) backup, new 64-byte HMACSHA256 / 32-byte AES keys, fingerprints only, -Restore | Microsoft (Dec 10/11), CISA (Dec 10), Sophos, Huntress, Unit 42: rotate machine keys on exposed servers after patching | Vendor guidance |

## Use
~~~
# elevated Windows PowerShell 4.0+ on the IIS server
.\Apply-NemesIISMitigation.ps1 -WhatIf        # shows the plan, changes nothing
.\Apply-NemesIISMitigation.ps1                # backs up, then applies (asks to confirm)
.\Remove-NemesIISMitigation.ps1 -Latest       # full rollback, verified by SHA-256
.\Rotate-MachineKeys.ps1 -All                 # after patching, or if exposure is suspected
~~~
Options: -Site, -AllowNonAsciiPath (needed for sites with international URLs; SharePoint document libraries often need it), -AllowCookieless, -SkipRequestFiltering, -SkipRewrite, -SkipWebConfig, -MaxUrl, -DisableLegacyPathHandling.

## Exchange, SharePoint and other IIS products
Unit 42 saw NemesIIS used to put Sorry ransomware on an **Exchange** server. Lupovis and r3nzsec saw the same on an Exchange trap server. 0patch notes that Exchange, SharePoint, WSUS, Certificate Services web enrollment and RD Web Access all run ASP.NET on IIS. The test suite checks 266 legitimate URL patterns, including OWA, ECP, EWS, MAPI, ActiveSync, Autodiscover, OAB, RPC proxy, PowerShell, SharePoint _layouts/_api/_vti_bin, certsrv, RDWeb and WSUS. None are blocked. But **these products have not been tested live on a real Exchange or SharePoint server.** Run -WhatIf, apply in a maintenance window, test OWA/ECP/Outlook/ActiveSync sign-in, and keep the rollback ready. Use -AllowNonAsciiPath where users have non-ASCII document or folder names.

## Tests (what's verified and what isn't)
Results are in TEST_RESULTS.md. Summary: 23/23 checks passed on Windows Server 2022 and 2025 CI runners (unpatched System.Web 4.8.9344). 0 false positives across 266 legitimate URL patterns. Both C# modules compile. Not tested: 2012 R2 (no runner exists), live Exchange or SharePoint, real exploit traffic.

## Limits (read before use)
- Blocks only the published request shapes. A new variant could get around them, and researchers have shown WAF-rule bypasses (PwnDefend).
- A server that was already exploited stays compromised. Hunt (audit/Check-NemesIIS.ps1) and rotate keys. Stolen keys still work after any patch or mitigation until they are rotated.
- allowHighBitCharacters=false and the non-ASCII rule can break sites with international URLs. Use -AllowNonAsciiPath, which also leaves that path open.
- Request Filtering and URL Rewrite are server-wide. Test every hosted app.
- No Windows Server 2012 R2 runner exists, so nothing here has been executed on 2012 R2. The scripts avoid PowerShell 5-only syntax and use APIs present in IIS 8.5. That is a design intent, not a test result.
