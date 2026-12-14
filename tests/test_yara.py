#!/usr/bin/env python3
"""Compile the kit's YARA rules and run them against SYNTHETIC, inert test strings (no malware, no working exploit).
Positives contain only the published indicator fragments; negatives are ordinary IIS/MSBuild/log content.
Usage: python3 tests/test_yara.py  (needs: pip install yara-python)"""
import os, sys, tempfile, yara
here = os.path.dirname(os.path.abspath(__file__))
rules = yara.compile(filepath=os.path.join(here, "..", "detections", "yara", "nemesiis.yar"))
P = {
 "NemesIIS_Web_Log_Exploit_Request": b"2026-12-09 10:20:01 10.0.0.5 GET /(X(A))/" + b"/..." * 8 + b"/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.0.0_none_0/default.aspx/x - 80 - 203.0.113.9 nemesiis-cve-2026-142748-poc - 404 0 0 5\n",
 "NemesIIS_ASPNET_Compiled_Source_Breakout": b'#ExternalSource("C:\\inetpub\\wwwroot\\A' + "\u201d".encode() + b',1)' + "\u2028".encode() + b"[INERT-TEST-NO-CODE]\n",
 "NemesIIS_PostExploit_Output_Markers": b"WIN-TEST\\iis apppool\\defaultapppool\r\nNEMESIIS-END\r\n",
 "Sorry_Ransomware_MSBuild_Inline_Loader": b'<Project><UsingTask TaskName="Z" TaskFactory="CodeTaskFactory"/><!-- RijndaelManaged Assembly.Load payload.dat DeviceHealth_marker_ INERT TEST --></Project>',
 "Sorry_Ransomware_DeviceHealth_Task_XML": '<Task><RegistrationInfo><URI>\\Microsoft\\Windows\\DeviceHealth\\D0000000000</URI></RegistrationInfo><Triggers><RegistrationTrigger/></Triggers><Principals><Principal><UserId>S-1-5-18</UserId></Principal></Principals><Actions><Exec><Command>MSBuild.exe</Command><Arguments>/nologo /v:q /nr:false /m:1</Arguments></Exec></Actions></Task>'.encode("utf-16le"),
 "Weaxor_Ransom_Note_Or_Config": b"Your files are encrypted. contact: datahelper@cyberfear.com (INERT TEST)",
}
N = {
 "benign_iis_log": b"2026-12-09 10:20:01 10.0.0.5 GET /default.aspx - 80 - 198.51.100.7 Mozilla/5.0+(Windows+NT+10.0) - 200 0 0 15\n",
 "benign_msbuild_project": b'<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net48</TargetFramework></PropertyGroup></Project>',
 "benign_vb_pragma": b'#ExternalSource("C:\\inetpub\\wwwroot\\Default.aspx",4)\r\nDim currentTime As DateTime = DateTime.Now\r\n#End ExternalSource\r\n',
 "benign_task": '<Task><Actions><Exec><Command>C:\\Program Files\\App\\update.exe</Command></Exec></Actions></Task>'.encode("utf-16le"),
}
fail = 0
for name, data in P.items():
    hits = {m.rule for m in rules.match(data=data)}
    ok = name in hits; fail += (not ok)
    print(("PASS" if ok else "FAIL"), "positive", name, "->", sorted(hits))
for name, data in N.items():
    hits = [m.rule for m in rules.match(data=data)]
    ok = not hits; fail += (not ok)
    print(("PASS" if ok else "FAIL"), "negative", name, "->", hits)
# optional false-positive sweep over a directory given on the command line
if len(sys.argv) > 1:
    n = h = 0
    for root, _, files in os.walk(sys.argv[1]):
        for f in files:
            p = os.path.join(root, f)
            try:
                if os.path.getsize(p) > 5_000_000: continue
                m = rules.match(p, timeout=10); n += 1
                if m: h += 1; print("  FP-CANDIDATE", p, [x.rule for x in m])
            except Exception: pass
    print(f"FP sweep: {n} files scanned, {h} with hits")
print("RESULT:", "OK" if not fail else f"{fail} failures"); sys.exit(1 if fail else 0)
