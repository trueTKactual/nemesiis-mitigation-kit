#!/usr/bin/env bash
# Syntax-check the kit's Suricata rules and replay a SYNTHETIC, inert pcap (no exploit payload; indicator fragments only).
# Needs: suricata 7.x, python3 with scapy (pip install scapy). Usage: bash tests/test_suricata.sh  (set PYTHON=/path/to/python to override)
set -eo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; RULES="$HERE/../detections/suricata/nemesiis.rules"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
echo "== suricata -T"; suricata -T -S "$RULES" -l "$WORK" -c /etc/suricata/suricata.yaml >/dev/null && echo "syntax OK"
PY="$PYTHON"; if [ -z "$PY" ]; then PY=python3; fi
"$PY" - "$WORK/synthetic.pcap" <<'PY'
import sys
from scapy.all import IP, TCP, Raw, wrpcap
pkts = []; sport = 40000
def flow(cli, srv, req, resp=b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"):
    global sport; sport += 1; c, s = 1000, 5000
    p = [IP(src=cli, dst=srv)/TCP(sport=sport, dport=80, flags="S", seq=c),
         IP(src=srv, dst=cli)/TCP(sport=80, dport=sport, flags="SA", seq=s, ack=c+1),
         IP(src=cli, dst=srv)/TCP(sport=sport, dport=80, flags="A", seq=c+1, ack=s+1),
         IP(src=cli, dst=srv)/TCP(sport=sport, dport=80, flags="PA", seq=c+1, ack=s+1)/Raw(req),
         IP(src=srv, dst=cli)/TCP(sport=80, dport=sport, flags="PA", seq=s+1, ack=c+1+len(req))/Raw(resp),
         IP(src=cli, dst=srv)/TCP(sport=sport, dport=80, flags="FA", seq=c+1+len(req), ack=s+1+len(resp)),
         IP(src=srv, dst=cli)/TCP(sport=80, dport=sport, flags="FA", seq=s+1+len(resp), ack=c+2+len(req)),
         IP(src=cli, dst=srv)/TCP(sport=sport, dport=80, flags="A", seq=c+2+len(req), ack=s+2+len(resp))]
    pkts.extend(p)
H = b"Host: 10.0.0.5\r\nConnection: close\r\n"
flow("203.0.113.9", "10.0.0.5", b"GET /(X(A))/" + b"/..."*8 + b"/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.0.0_none_0/default.aspx HTTP/1.1\r\n" + H + b"User-Agent: nemesiis-cve-2026-142748-poc\r\n\r\n")
flow("203.0.113.10", "10.0.0.5", b"GET /:%E2%80%9D,1)%E2%80%A8INERT-TEST HTTP/1.1\r\n" + H + b"\r\n")
flow("203.0.113.11", "10.0.0.5", b"GET /probe HTTP/1.1\r\n" + H + b"\r\n", b"HTTP/1.1 200 OK\r\nX-NemesIIS: deadbeef\r\nContent-Length: 0\r\n\r\n")
flow("198.51.100.7", "10.0.0.5", b"GET /default.aspx?id=1 HTTP/1.1\r\n" + H + b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
wrpcap(sys.argv[1], pkts)
PY
echo "== replay synthetic pcap"
suricata -r "$WORK/synthetic.pcap" -S "$RULES" -l "$WORK" -c /etc/suricata/suricata.yaml -k none >/dev/null 2>&1 || true
grep -o '"signature":"[^"]*"' "$WORK/eve.json" | sort | uniq -c || echo "no alerts"
echo "== alerts for the benign client 198.51.100.7 (expect 0):"; grep '"src_ip":"198.51.100.7"' "$WORK/eve.json" | grep -c '"event_type":"alert"' || true
