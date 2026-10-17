rule Pikabot_Core_DLL {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects Pikabot core injected DLL payload and JSON C2 routines"
        date = "2026-03-24"
        reference = "https://malpedia.caad.fkie.fraunhofer.de/details/win.pikabot"
        threat_level = "Critical"
    strings:
                $target1 = "WerFault.exe" ascii wide nocase
        $target2 = "wermgr.exe" ascii wide nocase
        $target3 = "SearchProtocolHost.exe" ascii wide nocase
        
                $j1 = "\"bot_id\"" ascii
        $j2 = "\"os\"" ascii
        $j3 = "\"arch\"" ascii
        
                $crc_hash = { 8A 04 0E 30 04 0F 48 FF C1 }
    condition:
        uint16(0) == 0x5A4D and filesize < 5MB and
        (1 of ($target*)) and
        (2 of ($j*)) and
        $crc_hash
}