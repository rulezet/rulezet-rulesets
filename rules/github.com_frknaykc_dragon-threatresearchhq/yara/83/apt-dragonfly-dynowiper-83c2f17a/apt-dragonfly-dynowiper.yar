rule APT_Dragonfly_DynoWiper {
    meta:
        description = "Detects Dragonfly DynoWiper targeting HMI and SCADA systems"
        author = "Dragon-ThreatResearchHQ"
        date = "2025-12-15"
        last_modified = "2026-03-01"
        reference = "https://www.truesec.com/hub/blog/dynowiper-analysis"
        severity = "Critical"
        mitre_technique = "T1485"

    strings:
                $ext1 = ".scada" ascii wide nocase
        $ext2 = ".hmi" ascii wide nocase
        $ext3 = ".pro" ascii wide nocase
        $ext4 = ".acd" ascii wide nocase

                $dev1 = "\\\\.\\PhysicalDrive" ascii wide
        $dev2 = "\\\\.\\Volume" ascii wide

                $mt1 = { 67 45 23 01 }         $mt2 = { EF CD AB 89 }

    condition:
        uint16(0) == 0x5A4D and
        (
            (2 of ($ext*) and 1 of ($dev*)) or
            (1 of ($dev*) and all of ($mt*))
        )
}