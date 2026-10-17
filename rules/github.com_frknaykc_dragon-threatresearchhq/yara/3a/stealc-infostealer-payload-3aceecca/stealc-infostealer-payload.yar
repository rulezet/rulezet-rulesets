rule Stealc_Infostealer_Payload {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects Stealc infostealer PE payload and C2 communication routines"
        date = "2026-03-24"
        reference = "https://malpedia.caad.fkie.fraunhofer.de/details/win.stealc"
        threat_level = "Critical"
    strings:
                $dll1 = "sqlite3.dll" ascii nocase
        $dll2 = "freebl3.dll" ascii nocase
        $dll3 = "nss3.dll" ascii nocase
        
                $p1 = "\\Google\\Chrome\\User Data" wide
        $p2 = "\\Microsoft\\Edge\\User Data" wide
        $p3 = "\\tdata" ascii
        $p4 = "\\Exodus\\exodus.wallet" ascii
        
                $cmd = "cmd.exe /c timeout /t" ascii nocase
        
                $crc = { 20 83 B8 ED 2D }
    condition:
        uint16(0) == 0x5A4D and filesize < 3MB and
        (2 of ($dll*)) and
        (2 of ($p*)) and
        ($cmd or $crc)
}