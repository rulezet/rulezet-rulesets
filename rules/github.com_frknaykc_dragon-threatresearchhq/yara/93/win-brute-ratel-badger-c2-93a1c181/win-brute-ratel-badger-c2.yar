rule win_brute_ratel_badger_c2 {
    meta:
        description = "Detects Brute Ratel C4 Badger implants, reflective loaders, and named pipe signatures"
        author = "Dragon Threat Research HQ"
        reference = "https://unit42.paloaltonetworks.com/brute-ratel-c4-tool/"
        date = "2022-07-05"
        modified = "2026-09-24"
        version = "1.0"
        tlp = "TLP:WHITE"
        mitre_att = "T1055, T1071.001, T1071.004"
        malware_family = "Brute Ratel"

    strings:
                $pipe = "\\\\.\\pipe\\b-pipe" ascii wide

                $str1 = "b-x64.dll" ascii
        $str2 = "Badger" ascii wide
        $str3 = "b-stage" ascii

                $syscall_stub = { 49 89 CA B8 ?? ?? ?? ?? 0F 05 C3 }

    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and
        (
            $pipe or
            (2 of ($str*)) or
            ($syscall_stub and 1 of ($str*))
        )
}