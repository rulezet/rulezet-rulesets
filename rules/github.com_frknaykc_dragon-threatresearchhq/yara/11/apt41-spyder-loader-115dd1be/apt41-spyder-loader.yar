rule APT41_Spyder_Loader {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects APT41 Spyder Loader DLL side-loading component"
        actor = "APT41 / Barium"
        date = "2026-03-24"
        threat_level = "High"
    strings:
        $d1 = "payload.dat" ascii wide
        $d2 = "config.dat" ascii wide
        $f1 = "VirtualAlloc" ascii
        $f2 = "CreateThread" ascii
        $f3 = "RtlMoveMemory" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and
        (1 of ($d*)) and
        (2 of ($f*))
}