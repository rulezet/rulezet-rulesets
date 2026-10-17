rule APT_FamousSparrow_SparroWocky_Payload_Header {
    meta:
        description = "Detects SparroWocky encrypted DAT payload file using custom 0x11328712 magic header"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://www.welivesecurity.com/en/eset-research/beware-sparrowock-backdoor-bites-commands-catch/"
        threat_actor = "FamousSparrow"
        malware_family = "SparroWocky"
        date = "2026-09-24"
    strings:
                $magic = { 12 87 32 11 }
    condition:
        $magic at 0 and filesize > 10KB
}