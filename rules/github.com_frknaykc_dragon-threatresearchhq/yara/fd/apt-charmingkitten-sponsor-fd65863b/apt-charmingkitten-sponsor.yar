rule APT_CharmingKitten_Sponsor {
    meta:
        description = "Detects Charming Kitten Sponsor backdoor binary"
        author = "Dragon-ThreatResearchHQ"
        date = "2024-04-18"
        last_modified = "2026-03-01"
        reference = "https://www.sentinelone.com/labs/charming-kitten-sponsor-backdoor/"
        severity = "Critical"
        mitre_technique = "T1053.005"

    strings:
                $s1 = "sponsor.exe" ascii nocase
        $s2 = "MicrosoftEdgeUpdateTaskMachineCore" ascii wide
        $s3 = "Content-Type: application/x-www-form-urlencoded" ascii
        $s4 = "data=" ascii

                $d1 = "GetAdaptersInfo" ascii
        $d2 = "CreateProcessW" ascii

    condition:
        uint16(0) == 0x5A4D and
        (
            ($s1 or $s2) or
            (all of ($s3, $s4) and all of ($d*))
        )
}