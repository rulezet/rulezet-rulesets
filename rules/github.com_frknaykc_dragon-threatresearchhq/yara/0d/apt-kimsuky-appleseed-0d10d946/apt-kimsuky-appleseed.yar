rule APT_Kimsuky_AppleSeed {
    meta:
        description = "Detects Kimsuky AppleSeed persistent C++ backdoor"
        author = "Dragon-ThreatResearchHQ"
        date = "2024-03-18"
        last_modified = "2026-03-01"
        severity = "Critical"
        mitre_technique = "T1547.001"

    strings:
        $s1 = "AppleSeed" ascii nocase
        $s2 = "cmd.exe /c " ascii wide
        $s3 = "GetClipboardData" ascii
        $s4 = "CreateCompatibleBitmap" ascii
        $s5 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            $s1 or
            (all of ($s2, $s3, $s4) and $s5)
        )
}