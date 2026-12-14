/*
  NemesIIS (CVE-2026-142748) countermeasure kit - YARA rules
  Author: NemesIIS countermeasure kit, 2026-12-14. Defensive hunting only.
  Built ONLY from strings, paths and hashes published by vendors/researchers (sources in each rule's meta).
  Tested: compiled with yara-python 4.5.4; matched synthetic positives and 0 hits on synthetic/benign negatives (see tests/test_yara.py).
  Not tested against live malware samples (none were downloaded, by design).
*/
import "hash"

rule NemesIIS_ASPNET_Compiled_Source_Breakout
{
    meta:
        description = "Generated VB.NET source or .compiled record in Temporary ASP.NET Files showing a #ExternalSource line-pragma breakout (Unicode curly/fullwidth quote + U+2028 line separator + VB shared initializer). Run against %WINDIR%\\Microsoft.NET\\Framework*\\v*\\Temporary ASP.NET Files."
        cve = "CVE-2026-142748"
        reference1 = "https://www.slcyber.io/research/nemesiis-writeup"
        reference2 = "https://www.elastic.co/security-labs/threat-command/nemesiis-post-exploitation-hunting-iis"
        reference3 = "https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/"
        confidence = "high when 3+ strings match"
    strings:
        $pragma = "#ExternalSource(" ascii wide nocase
        $rdq_utf8 = { E2 80 9D }            // U+201D right double quotation mark
        $ldq_utf8 = { E2 80 9C }            // U+201C
        $fwq_utf8 = { EF BC 82 }            // U+FF02 fullwidth quotation mark
        $ls_utf8  = { E2 80 A8 }            // U+2028 line separator
        $rdq_u16  = { 1D 20 }
        $ls_u16   = { 28 20 }
        $ssn = "Shared Sub New" ascii wide nocase
        $ctx = "HttpContext.Current" ascii wide
        $webadmin = "aspnet_webadmin_b03f5f7f11d50a3a" ascii wide nocase
        $dots = "\\...\\" ascii wide
    condition:
        filesize < 5MB and
        ( ($pragma and ($rdq_utf8 or $ldq_utf8 or $fwq_utf8) and ($ls_utf8 or $ssn)) or
          ($pragma and $rdq_u16 and $ls_u16) or
          ($webadmin and $dots and ($ssn or $ctx)) )
}

rule NemesIIS_Web_Log_Exploit_Request
{
    meta:
        description = "IIS / proxy / WAF log containing published NemesIIS request shapes or scanner user agents. Use on log files, not binaries."
        cve = "CVE-2026-142748"
        reference1 = "https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet"
        reference2 = "https://infrawatch.com/blog/artex-us-government-servers-nemesiis"
        reference3 = "https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerability-impacting-aspnet-and-net-framework-requires-immediate-patching"
    strings:
        $dots = /(\/\.\.\.){7,8}\/Windows\/WinSxS\//
        $webadmin = "aspnet_webadmin_b03f5f7f11d50a3a" nocase
        $ssn1 = "Shared+Sub+New" nocase
        $ssn2 = "Shared%20Sub%20New" nocase
        $wrap = "Sub+R(__ctrl)" nocase
        $ls = "%E2%80%A8" nocase
        $ua1 = "nemesiis-cve-2026-142748-poc"
        $ua2 = "artex-enrich/"
        $start = /\/:%E2%80%9D,1\)/ nocase
    condition:
        ($dots and $webadmin) or $ssn1 or $ssn2 or $wrap or $ua1 or $ua2 or $start or (#ls > 2 and $webadmin)
}

rule NemesIIS_PostExploit_Output_Markers
{
    meta:
        description = "Read-back output files and command markers left by NemesIIS exploit tooling (o_<6>.txt, nmx_*.txt, nem_*.txt contents)."
        reference1 = "https://www.sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys"
        reference2 = "https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet"
        reference3 = "https://fieldeffect.com/blog/nemesiis-how-the-campaign-evolved"
    strings:
        $m1 = "NEMESIIS-END" ascii wide nocase
        $m2 = "__NEMESIIS_DONE__" ascii wide
        $m3 = "NEMESIIS-RCE:" ascii wide
        $m4 = "NEMESIIS-CMD-BEGIN-" ascii wide
        $m5 = "NEMESIIS-CMD-END-" ascii wide
        $m6 = "NEMESIISEND9F3A" ascii wide
        $m7 = "ENDNMSS" ascii wide
        $m8 = /NEMESIIS[A-Za-z0-9]{5} 0[0-3]/ ascii
        $m9 = "NEMESIIS-PROBE-OK" ascii wide
    condition:
        filesize < 2MB and any of them
}

rule Sorry_Ransomware_MSBuild_Inline_Loader
{
    meta:
        description = ".sorry ransomware loader: MSBuild project.xml with CodeTaskFactory inline C# that AES-decrypts payload.dat and Assembly.Load()s it; writes DeviceHealth_marker file."
        reference1 = "https://www.sophos.com/en-us/blog/nemesiis-leads-to-multiple-strains-of-ransomware"
        reference2 = "https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet"
        sophos_detection = "Troj/XML-DF"
    strings:
        $ctf = "CodeTaskFactory" ascii wide
        $load = "Assembly.Load" ascii wide
        $rij = "RijndaelManaged" ascii wide
        $aes = "Aes.Create" ascii wide
        $pd = "payload.dat" ascii wide nocase
        $mk = "DeviceHealth_marker_" ascii wide
        $dh = "DeviceHealth_" ascii wide
        $sys = "\\SYSTEM" ascii wide
    condition:
        filesize < 1MB and $ctf and $load and ( ($rij or $aes) and ($pd or $mk or $dh) or ($pd and $sys) )
}

rule Sorry_Ransomware_DeviceHealth_Task_XML
{
    meta:
        description = ".sorry one-shot SYSTEM scheduled task masquerading as Device Health that launches MSBuild quietly."
        reference1 = "https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet"
        reference2 = "https://www.sophos.com/en-us/blog/nemesiis-leads-to-multiple-strains-of-ransomware"
        sophos_detection = "Troj/XML-DG"
    strings:
        $path = "\\Microsoft\\Windows\\DeviceHealth\\" ascii wide
        $msb = "MSBuild.exe" ascii wide nocase
        $nr = "/nr:false" ascii wide
        $reg = "RegistrationTrigger" ascii wide
        $sid = "S-1-5-18" ascii wide
        $dhp = "DeviceHealth_" ascii wide
    condition:
        filesize < 200KB and $msb and $nr and 2 of ($path, $reg, $sid, $dhp)
}

rule Sorry_Ransomware_Payload_Strings
{
    meta:
        description = "Decrypted .sorry payload (FileEncryptor20.dll) blend-in names published by Sophos. Memory or carved-file use."
        reference1 = "https://www.sophos.com/en-us/blog/nemesiis-leads-to-multiple-strains-of-ransomware"
        sophos_detection = "Troj/Ransom-HMV"
    strings:
        $a = "FileEncryptor20" ascii wide
        $b = "Global\\WinSingle" ascii wide
        $c = "WindowsUpgrade" ascii wide
        $d = ".sorry" ascii wide
        $e = ".tmpab" ascii wide
    condition:
        filesize < 20MB and ($a and 1 of ($b, $c, $d, $e) or ($b and $d and $e))
}

rule Weaxor_Ransom_Note_Or_Config
{
    meta:
        description = "Weaxor (Mallox/TargetCompany lineage) note or encryptor config strings published for the NemesIIS-linked build (v2.1.1, .rox)."
        reference1 = "https://www.threatray.com/blog/inside-the-malware-deployed-through-nemesiis"
        reference2 = "https://www.sophos.com/en-us/blog/nemesiis-leads-to-multiple-strains-of-ransomware"
    strings:
        $mail = "datahelper@cyberfear.com" ascii wide nocase
        $note = "RECOVERY INFORMATION" ascii wide
        $ext = ".rox" ascii wide
        $boot = "bootmgr" ascii wide nocase
    condition:
        filesize < 10MB and ($mail or ($note and $ext and $boot))
}

rule TDGate_Backdoor_Strings
{
    meta:
        description = "TDGate Rust backdoor delivered via NemesIIS (nw.exe): mutex and build tag."
        reference1 = "https://www.threatray.com/blog/inside-the-malware-deployed-through-nemesiis"
    strings:
        $mutex = "Global\\TdAgentSingleInstance" ascii wide
        $tag = "bootpool-v7-memrun" ascii wide
        $svc = "winnetcachesvc" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule NemesIIS_Published_SHA256
{
    meta:
        description = "Exact-match on SHA-256 values published by Sophos, Huntress, Infrawatch, SOCRadar and Rapid7 for NemesIIS-related tooling (see detections/iocs/nemesiis_iocs_curated.csv for context). Hash rules are brittle; behavior rules last longer."
    condition:
        filesize < 64MB and (
               hash.sha256(0, filesize) == "b97191ad4bdd5a681304d037e1d09870dca0a82a7c35f98cdc69b3b53c770410"
            or hash.sha256(0, filesize) == "cbbead3b9a7ca5f38ef307b5d42a08cf5344b64f0a149d629b33a9be7fb484a1"
            or hash.sha256(0, filesize) == "49802358d111c1e28a9919f50cc3e42f146381ec27bf3135c32035866ff3f377"
            or hash.sha256(0, filesize) == "614d9655e4b4b5378a071b05249325c0458f56c2619e591073320fbbe4570903"
            or hash.sha256(0, filesize) == "ff831846e0d711dd62e52d67d5c227eba485ce13a2ca2e7df43a1afc39830fee"
            or hash.sha256(0, filesize) == "283ef4e594e3734351c9a194282f0fde0d33f5858d6fb0c540c96a30fa61af9a"
            or hash.sha256(0, filesize) == "06976b61abf2984b2640788c1c97b719aa61cd9db54c8d483356d68d39c82511"
            or hash.sha256(0, filesize) == "8e096c05848226d78dd348d8a8697ac424314fe5428233576eb0cd1a9cb87304"
            or hash.sha256(0, filesize) == "0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3"
            or hash.sha256(0, filesize) == "1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0"
            or hash.sha256(0, filesize) == "1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96"
            or hash.sha256(0, filesize) == "29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa"
            or hash.sha256(0, filesize) == "30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2"
            or hash.sha256(0, filesize) == "3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb"
            or hash.sha256(0, filesize) == "5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257"
            or hash.sha256(0, filesize) == "65fd3e98119cdbbc9d47e6c521e35f3f382fadad31a3053bc019bdbf57ad687a"
            or hash.sha256(0, filesize) == "7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe"
            or hash.sha256(0, filesize) == "802d0178d4577b71094561bf590cb682c0fb4fcb8d5797e6ad4c2ade4f23edb9"
            or hash.sha256(0, filesize) == "904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9"
            or hash.sha256(0, filesize) == "90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64"
            or hash.sha256(0, filesize) == "92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd"
            or hash.sha256(0, filesize) == "99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820"
            or hash.sha256(0, filesize) == "9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28"
            or hash.sha256(0, filesize) == "9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b"
            or hash.sha256(0, filesize) == "a07b4c8cb8c9703ea2a93e02f8e37c18b2c1ded8a01c35061abc8aafd6749636"
            or hash.sha256(0, filesize) == "a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0"
            or hash.sha256(0, filesize) == "f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41"
            or hash.sha256(0, filesize) == "ce86b976ff582588a6f1e87b7f12c250b8952bb1954309a252cb1c1f0dc41d3b"
            or hash.sha256(0, filesize) == "651c19579d6448c72974c71e595fd5053e633a4fbd2cf03d8f6eb1814c51cc08"
            or hash.sha256(0, filesize) == "32265dba6092b3a07215cf747b4b74b5102c71121dbc517b536d1c8a2dc6e067"
            or hash.sha256(0, filesize) == "1db82169abee385db44f332d5307ddc63a2f00dcc7cd6faeedfc9165daa0e93e"
            or hash.sha256(0, filesize) == "2aaa6cc9984ccb8c67847a985a37d8f76ddb5d77591fe21e94350296bac10519"
            or hash.sha256(0, filesize) == "5291c6505d50e3d5797084929f250adddcc36f926bbe1bcf56af46c3bdae513c"
            or hash.sha256(0, filesize) == "ff8e50436785427fef9aff7c348a7293cbc820a13714d901e057bd7398b555af"
            or hash.sha256(0, filesize) == "8524fbc0d73e711e69d60c64f1f1b7bef35c986705880643dd4d5e17779e586d"
            or hash.sha256(0, filesize) == "86c594cadd28bae02a1e24e70b1de54e0858cd0cdc6f54047fba80a5924ed60b"
            or hash.sha256(0, filesize) == "be02ad3f4d5a213a1e081ed5760cc0f062dc1cd60d259c45cde1b02f3d934bf4"
            or hash.sha256(0, filesize) == "e899643cefefa49c8f330231789a5372e4a0df767f4d080d00b6fdbe2df5a85f"
            or hash.sha256(0, filesize) == "95b115038debcff42c6fe6cf1a89e4072b3e03f360ef62460cffcf7f5f4bdda7"
            or hash.sha256(0, filesize) == "162e733b7faacddeb01319ad7a35c05aca5954a2832e1b23aad39ec49f6138b2"
            or hash.sha256(0, filesize) == "00f186ee65275a66cd079f4e887f557bedee2898cc7efc5840c62f7bd077557c"
            or hash.sha256(0, filesize) == "feddb10673b1a06b53de61fd871c66f13b199244ad3a58686a4d834674837838"
            or hash.sha256(0, filesize) == "b6d9d835f6ea5310e6c4d6766cead7645f87d07ea65050ac0e2ba9f5817321e7"
            or hash.sha256(0, filesize) == "2b7b145985ecffb2c57b965d5fb3efc2fa5f96f2246bdd6226921cf132812117"
        )
}
