#!/usr/bin/env python3
"""Turn NemesIISTrap JSON-line logs into shareable indicators: a STIX 2.1 bundle and a CSV.
Usage: python3 trap_to_stix.py nemesiis-trap.jsonl --out-prefix share/2026-12-14
Only fields useful for defenders are exported (source IP, user agent, kind, first/last seen, count). Raw URLs are
reduced to a SHA-256 plus the matched pattern names so the bundle never republishes an exploit string.
Review before sharing with CISA (report.cisa.gov / AIS) or Microsoft MSRC (msrc.microsoft.com/report)."""
import argparse, csv, hashlib, json, re, uuid, datetime
PATS = {"triple_dot": r"(/\.\.\.){3,}", "winsxs_webadmin": r"aspnet_webadmin_b03f5f7f11d50a3a", "vb_initializer": r"Shared[+\s]Sub[+\s]New",
        "u2028": r"%E2%80%A8|\u2028", "curly_quote": r"%E2%80%9D|\u201d|%EF%BC%82", "cookieless": r"\(X\(", "poc_ua": r"nemesiis-cve-2026-142748-poc"}
def now(): return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
def main():
    ap = argparse.ArgumentParser(); ap.add_argument("log"); ap.add_argument("--out-prefix", default="nemesiis-trap-share"); a = ap.parse_args()
    agg = {}
    for line in open(a.log, encoding="utf-8"):
        line = line.strip()
        if not line: continue
        try: e = json.loads(line)
        except ValueError: continue
        k = (e.get("src_ip",""), e.get("user_agent",""), e.get("kind",""))
        raw = e.get("raw_url","")
        m = sorted(n for n, p in PATS.items() if re.search(p, raw + " " + e.get("user_agent",""), re.I))
        g = agg.setdefault(k, {"first": e["time"], "last": e["time"], "count": 0, "patterns": set(), "url_sha256": set(), "canary": e.get("canary_id","")})
        g["first"] = min(g["first"], e["time"]); g["last"] = max(g["last"], e["time"]); g["count"] += 1
        g["patterns"].update(m); g["url_sha256"].add(hashlib.sha256(raw.encode()).hexdigest())
    objs, rows, ident = [], [], "identity--" + str(uuid.uuid5(uuid.NAMESPACE_URL, "nemesiis-trap"))
    objs.append({"type": "identity", "spec_version": "2.1", "id": ident, "created": now(), "modified": now(), "name": "NemesIIS decoy operator", "identity_class": "organization"})
    for (ip, ua, kind), g in sorted(agg.items()):
        if not ip: continue
        typ = "ipv6-addr" if ":" in ip else "ipv4-addr"
        objs.append({"type": "indicator", "spec_version": "2.1", "id": "indicator--" + str(uuid.uuid4()), "created_by_ref": ident, "created": now(), "modified": now(),
            "name": "NemesIIS (CVE-2026-142748) %s from %s" % (kind, ip), "indicator_types": ["malicious-activity"], "pattern_type": "stix",
            "pattern": "[%s:value = '%s']" % (typ, ip), "valid_from": g["first"],
            "description": "Seen %d times %s..%s on an isolated decoy; user-agent=%r; patterns=%s; canary=%s" % (g["count"], g["first"], g["last"], ua, ",".join(sorted(g["patterns"])), g["canary"]),
            "labels": ["cve-2026-142748", kind]})
        rows.append([ip, ua, kind, g["count"], g["first"], g["last"], ";".join(sorted(g["patterns"])), ";".join(sorted(g["url_sha256"]))[:500], g["canary"]])
    json.dump({"type": "bundle", "id": "bundle--" + str(uuid.uuid4()), "objects": objs}, open(a.out_prefix + ".stix.json", "w"), indent=1)
    with open(a.out_prefix + ".csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["src_ip","user_agent","kind","count","first_seen","last_seen","patterns","url_sha256","canary_id"]); w.writerows(rows)
    print("indicators:", len(rows), "->", a.out_prefix + ".stix.json,", a.out_prefix + ".csv")
if __name__ == "__main__": main()
