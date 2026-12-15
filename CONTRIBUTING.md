# Contributing

Thanks for helping improve the NemesIIS countermeasure kit, a defensive community stopgap for CVE-2026-142748. Our request is that you test the patch, check that it's useful and meets your needs, then use it. Check it first. If you don't like it, don't use it. If you need it, there you go.

## Ways to help

- Report a bug, a false positive, or a false negative in an issue.
- Share test results from your own lab (Windows version, IIS version, PowerShell version, and what passed or failed).
- Suggest clearer wording in the guides.
- Propose a fix or an improvement in a pull request.

Report suspected security problems privately instead; see [SECURITY.md](SECURITY.md).

## Ground rules

- **Defensive only.** Do not add exploit code, working payloads, real web shells, or malware samples. Test fixtures must stay harmless: name-only markers and synthetic, non-functional request shapes.
- **Read-only hunting stays read-only.** The hunt script must not change anything on the server it examines.
- **Cite sources.** New indicators or detection logic should name the published source they come from.
- **Be honest about testing.** Say what you ran and on what. Do not describe something as tested if it was not.
- **No personal data.** Do not include personal information, credentials, or data from a real compromised server.

## Pull requests

1. Fork the repository and create a branch for your change.
2. Keep the change focused and describe what it does and why.
3. If you change a file listed in `SHA256SUMS`, regenerate it (`sha256sum` of each listed file).
4. Open a pull request against `main`. The Windows workflows run the IIS mitigation test and the compromise-hunt test on Windows Server 2022 and 2025.

By contributing, you agree that your contribution is licensed under the MIT License in [LICENSE](LICENSE).
