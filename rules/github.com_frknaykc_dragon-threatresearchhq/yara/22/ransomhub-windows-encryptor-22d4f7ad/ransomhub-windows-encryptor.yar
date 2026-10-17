rule RansomHub_Windows_Encryptor {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects RansomHub Windows PE encryptor and CLI parameter handling"
        date = "2026-03-24"
        reference = "https://www.cisa.gov/news-events/cybersecurity-advisories"
        threat_level = "Critical"
    strings:
                $flag1 = "-p " ascii
        $flag2 = "-path" ascii
        $flag3 = "-safe" ascii
        $flag4 = "-network" ascii
        $flag5 = "-silent" ascii
        
                $str1 = "README_TO_RESTORE_" ascii
        $str2 = "Your files are encrypted" ascii wide
        $str3 = "safeboot network" ascii wide
        
                $c1 = "expand 32-byte k" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 10MB and
        (3 of ($flag*)) and
        (2 of ($str*)) and
        $c1
}