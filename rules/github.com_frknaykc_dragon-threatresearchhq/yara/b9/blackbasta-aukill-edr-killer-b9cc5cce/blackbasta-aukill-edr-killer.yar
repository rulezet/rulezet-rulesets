rule BlackBasta_AuKill_EDR_Killer {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects AuKill BYOVD driver-based EDR killer component"
        date = "2026-03-24"
        reference = "https://news.sophos.com/en-us/2023/04/19/aukill-edr-killer-malware-abuses-process-explorer-driver/"
        threat_level = "Critical"
    strings:
        $s1 = "procexp.sys" ascii wide nocase
        $s2 = "\\\\.\\PROCEXP" wide
        $s3 = "OpenProcess" ascii
        $s4 = "TerminateProcess" ascii
        $proc1 = "CSFalconService.exe" wide nocase
        $proc2 = "MsMpEng.exe" wide nocase
        $proc3 = "SentinelAgent.exe" wide nocase
    condition:
        uint16(0) == 0x5A4D and filesize < 4MB and
        ($s1 or $s2) and ($s3 and $s4) and
        (1 of ($proc*))
}