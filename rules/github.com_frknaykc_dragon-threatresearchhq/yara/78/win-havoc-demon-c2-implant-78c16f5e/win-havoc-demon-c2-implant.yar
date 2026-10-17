rule win_havoc_demon_c2_implant {
    meta:
        description = "Detects Havoc C2 Demon agent PE binaries and shellcode payloads"
        author = "Dragon Threat Research HQ"
        reference = "https://github.com/HavocFramework/Havoc"
        date = "2023-01-15"
        modified = "2026-09-24"
        version = "1.0"
        tlp = "TLP:WHITE"
        mitre_att = "T1055, T1071.001"
        malware_family = "Havoc"

    strings:
                $str1 = "Demon" ascii wide
        $str2 = "Coffee" ascii wide
        $str3 = "Ekko" ascii wide
        $str4 = "Foliage" ascii wide

                $func1 = "DemonRoutine" ascii
        $func2 = "PackageInit" ascii
        $func3 = "BeaconDataParse" ascii
        $func4 = "InstanceConfig" ascii

                $api_ekko = "SystemFunction032" ascii wide

    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and
        (
            (2 of ($str*) and 1 of ($func*)) or
            ($api_ekko and 2 of ($func*)) or
            (3 of ($func*))
        )
}