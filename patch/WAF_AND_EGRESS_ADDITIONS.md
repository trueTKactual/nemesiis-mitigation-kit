# NemesIIS Autohunt: WAF / request-filter and egress additions

## Inbound (IIS Request Filtering, URL Rewrite, NemesIISGuard, edge WAF)
**No new inbound request pattern is proposed.** ESET Research's thread (Dec 14, 2026) does not publish the worm's exploit request path, headers, user agent or fingerprinting requests. The kit's existing inbound layers already match the published NemesIIS request shapes:
- patch/rules/nemesiis_patterns.tsv lines 6-10 (cookieless token, triple-dot segment, dangerous Unicode, WinSxS/aspnet_webadmin, non-ASCII path)
- patch/Apply-NemesIISMitigation.ps1 lines 48-49 and 105-113 (Request Filtering denyUrlSequences `...`, cookieless tokens)
- detections/sigma/nemesiis_iis_request_shape.yml lines 21-53; detections/suricata/nemesiis.rules lines 8-14

Adding a guessed worm-specific pattern would be speculation. If ESET or another vendor later publishes the worm's request shape, add it to nemesiis_patterns.tsv as the single source of truth.

The real inbound fix stays the same: install Microsoft's Dec 8 / Dec 10 updates and restart.

## Outbound (egress) - the part that is new for a worm
A compromised IIS server becomes a scanner and downloader. Recommended egress controls for IIS servers (apply at the host firewall or perimeter, after baselining):
1. Block the three C2 registrable domains and subdomains: `jiancai008.com`, `zhzy999.net`, `trustx.cc` (DNS and proxy block lists). Source: ESET thread 9/10-10/10.
2. Default-deny outbound from IIS servers except required destinations (Windows Update, telemetry, app dependencies). Worm scanning needs outbound 80/443 to arbitrary addresses; downloaders need outbound HTTP to arbitrary hosts.
3. Alert, do not blanket-block, on `ipdeny.com`: it is a legitimate service. An IIS server fetching country zone lists is unusual (ESET thread 7/10).
4. Rate/volume alert on one internal host opening connections to hundreds of distinct external IPs on 80/443 (see KQL AH06). Do not scan back.

## Cloudflare-fronted sites
Not applicable to IIS rules. If any origin behind Cloudflare is a Windows IIS server, the origin must be patched; Cloudflare WAF does not patch the origin.
