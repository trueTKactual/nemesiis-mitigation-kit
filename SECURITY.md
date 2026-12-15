# Security policy

The NemesIIS countermeasure kit is a defensive community stopgap for CVE-2026-142748. It is not a replacement for Microsoft's update.

## Reporting a vulnerability

If you find a security problem in this kit (for example a script that changes more than it says, a rule that can be bypassed in an unsafe way, or anything that looks malicious), please report it privately:

1. **Preferred:** open a private report with GitHub's [private vulnerability reporting](https://github.com/trueTKactual/nemesiis-mitigation-kit/security/advisories/new) (repository **Security** tab, **Report a vulnerability**).
2. **Alternative:** use the contact form on the website, https://truetkactual.net.

Please do not open a public issue for a suspected vulnerability, and do not include live exploit code, real web shells, or data from a compromised server in a report.

Please include:
- the file and version or commit
- what you observed and why it is a problem
- steps to reproduce on a test system

You should get an acknowledgement, and the report will be looked at and answered as soon as practical.

## Supported versions

Only the latest commit on `main` and the latest release are supported.

## Scope

This policy covers the files in this repository only. Vulnerabilities in Microsoft products should be reported to Microsoft through the Microsoft Security Response Center.
