rule Lazarus_FudModule_BYOVD_Rootkit {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects Lazarus FudModule BYOVD rootkit disabling kernel callbacks"
        actor = "Lazarus Group / Diamond Sleet"
        date = "2026-03-24"
        threat_level = "Critical"
    strings:
                $dev1 = "\\\\.\\dbutil_2_3" wide
        $dev2 = "\\\\.\\Apposite" wide
        $dev3 = "\\Device\\PhysicalMemory" wide
        
                $unhook = { 48 89 01 48 83 C1 08 49 FF C8 75 F4 }
    condition:
        uint16(0) == 0x5A4D and filesize < 4MB and (1 of ($dev*)) and $unhook
}