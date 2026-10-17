rule APT_HeadMare_PhantomGraph {
    meta:
        description = "Detects PhantomGraph C2 modules SysExcSvc and SysReadSvc abusing OneDrive"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://securelist.com/tr/head-mare-targets-trueconf-server-with-phantomcore/120988/"
        threat_actor = "Head Mare"
        malware_family = "PhantomGraph"
        date = "2026-09-24"
        hash1 = "489f43be558b2679284ceabed7adc4f3"
        hash2 = "dd1fd2b459b97b7d59375cb8383cd19a"
    strings:
        $s1 = "SysExcSvc.dll" ascii wide nocase
        $s2 = "SysReadSvc.dll" ascii wide nocase
        $s3 = "graphi-refresh.dat" ascii wide nocase
        $s4 = "cmd_cmd_" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of them)
}