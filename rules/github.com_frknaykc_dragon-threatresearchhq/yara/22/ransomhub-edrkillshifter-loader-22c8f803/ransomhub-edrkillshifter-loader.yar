rule RansomHub_EDRKillShifter_Loader {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects EDRKillShifter BYOVD loader utilized by RansomHub affiliates"
        date = "2026-03-24"
        threat_level = "High"
    strings:
        $s1 = "\\Device\\PhysicalMemory" wide
        $s2 = "ZwLoadDriver" ascii
        $s3 = "SeLoadDriverPrivilege" ascii
        $s4 = "procexp.sys" ascii wide nocase
        $s5 = "rentdrv2.sys" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and filesize < 5MB and
        ($s1 or $s2) and $s3 and (1 of ($s4, $s5))
}