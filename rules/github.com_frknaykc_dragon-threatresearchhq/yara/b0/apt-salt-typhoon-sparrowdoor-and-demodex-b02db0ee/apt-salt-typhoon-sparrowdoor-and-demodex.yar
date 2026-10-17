rule apt_salt_typhoon_sparrowdoor_and_demodex {
    meta:
        description = "Detects Salt Typhoon SparrowDoor backdoor and Demodex kernel rootkit components"
        author = "Dragon Threat Research HQ"
        reference = "https://securelist.com/ghostemperor-chinese-speaking-apt/104523/"
        date = "2021-10-06"
        modified = "2026-09-24"
        version = "1.0"
        tlp = "TLP:WHITE"
        mitre_att = "T1014, T1071.001"
        threat_actor = "Salt Typhoon"

    strings:
                $sparrow1 = "SparrowDoor" ascii wide
        $sparrow2 = "cmd.exe /c \"%s\"" ascii
        $sparrow3 = "SYSTEM\\CurrentControlSet\\Services\\Sparrow" ascii wide

                $demodex1 = "Demodex" ascii wide nocase
        $demodex2 = "\\Device\\DemodexDevice" wide
        $demodex3 = "\\DosDevices\\DemodexDevice" wide

                $net1 = "HidePort" ascii
        $net2 = "HideProcess" ascii

    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and
        (
            2 of ($sparrow*) or
            2 of ($demodex*) or
            (1 of ($demodex*) and 1 of ($net*))
        )
}