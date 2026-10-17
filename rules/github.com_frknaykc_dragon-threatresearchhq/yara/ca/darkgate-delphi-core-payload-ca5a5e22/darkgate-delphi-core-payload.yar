rule DarkGate_Delphi_Core_Payload {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects DarkGate Delphi-compiled core backdoor payload"
        date = "2026-03-24"
        reference = "https://malpedia.caad.fkie.fraunhofer.de/details/win.darkgate"
        threat_level = "Critical"
    strings:
                $delphi = "Borland\\Delphi" ascii
        $s1 = "DarkGate" ascii wide nocase
        $s2 = "CreateDesktopA" ascii
        $s3 = "SetWindowsHookExA" ascii
        $s4 = "sbiedll.dll" ascii
        
                $subst = "zomkQYRtA7F0G1H3I4J5K6L8M9NOPuSvwxTUVWXyZabcdefghijklBnpCDE2+/" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 8MB and
        ($delphi or $subst) and
        (3 of ($s*))
}