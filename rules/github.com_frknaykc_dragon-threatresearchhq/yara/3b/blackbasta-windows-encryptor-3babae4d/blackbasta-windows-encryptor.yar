rule BlackBasta_Windows_Encryptor {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects Black Basta Windows PE ransomware payload"
        date = "2026-03-24"
        reference = "https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-131a"
        threat_level = "Critical"
    strings:
                $wp = "fkdjsartywq.jpg" ascii wide nocase
        $note = "readme.txt" ascii wide
        $onion = "aazsbsgya565buqq2snlo4bbmywg5fl.onion" ascii
        
                $cmd1 = "vssadmin.exe delete shadows /all /quiet" ascii wide nocase
        $cmd2 = "bootstatuspolicy ignoreallfailures" ascii wide nocase
        
                $c1 = "expand 32-byte k" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 10MB and
        ($wp or $onion) and
        ($note or (1 of ($cmd*))) and
        $c1
}