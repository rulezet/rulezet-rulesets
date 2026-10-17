rule APT_HeadMare_PhantomCore {
    meta:
        description = "Detects PhantomCore backdoor delivered via TrueConf client tampering"
        author = "Kaspersky ICS CERT / Dragon-ThreatResearchHQ"
        reference = "https://securelist.com/tr/head-mare-targets-trueconf-server-with-phantomcore/120988/"
        threat_actor = "Head Mare"
        malware_family = "PhantomCore"
        date = "2026-08-02"
        hash = "c5a460e4e68a088f6e51b2c6474642ec"
    strings:
        $a1 = "lying.dll" ascii
        $a2 = { 2D 7F 95 4C 2D F4 51 58 }
        $a3 = { 4F 81 67 F7 7E 7B 05 14 }
        $clsid = "{0340F119-A598-4ed9-B0AC-6F6A12D3E755}" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (all of ($a*) or $clsid)
}