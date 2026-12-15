/*
  NemesIIS Autohunt worm - YARA rules.
  Strings are taken only from ESET Research's published screenshots and IoC list (Dec 14, 2026):
  https://x.com/ESETresearch/status/2132531261348487376 (images in posts 1/10 and 2/10).
  Note: these are string rules. They also match documents that quote the strings, such as ESET write-ups, blog posts,
  threat reports and this kit's own indicator and rule files. Treat a match in a document or text file as a quotation
  until a binary or memory match confirms it.
*/
rule NemesIIS_Autohunt_Strings
{
    meta:
        description = "Strings shown in ESET Research's screenshots of the NemesIIS Autohunt binary: console title, mode strings, dir/check-file names."
        reference = "https://x.com/ESETresearch/status/2132531261348487376"
    strings:
        $title = "NemesIIS Autohunt" ascii wide
        $dir   = "NemesIIS Autohunt  dir=" ascii wide
        $mode1 = "[mode] random country loop" ascii wide
        $mode2 = "[mode] check.txt" ascii wide
        $pi    = "txt.pi" ascii wide
        $chk   = "\\check.txt" ascii wide
    condition:
        filesize < 20MB and ($title and 2 of ($dir, $mode1, $mode2, $pi, $chk) or 3 of them)
}

rule NemesIIS_Autohunt_C2_Strings
{
    meta:
        description = "C2 hosts and paths published by ESET Research for NemesIIS Autohunt, as literals in a binary, script or memory."
        reference = "https://x.com/ESETresearch/status/2132531270437507371"
    strings:
        $d1 = "jiancai008.com" ascii wide nocase
        $d2 = "zhzy999.net" ascii wide nocase
        $d3 = "trustx.cc" ascii wide nocase
        $p1 = "/sys/iis.exe" ascii wide nocase
        $p2 = "iispost.php" ascii wide nocase
    condition:
        filesize < 20MB and (1 of ($d*) and 1 of ($p*) or 2 of ($d*))
}
