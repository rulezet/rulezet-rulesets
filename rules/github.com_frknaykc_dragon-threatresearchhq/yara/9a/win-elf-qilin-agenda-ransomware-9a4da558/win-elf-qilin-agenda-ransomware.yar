rule win_elf_qilin_agenda_ransomware {
    meta:
        description = "Detects Qilin (Agenda) ransomware Windows PE and Linux ESXi ELF Rust payloads"
        author = "Dragon Threat Research HQ"
        reference = "https://www.trendmicro.com/en_us/research.html"
        date = "2024-06-10"
        modified = "2026-09-24"
        version = "1.0"
        tlp = "TLP:WHITE"
        mitre_att = "T1486, T1562.009"
        malware_family = "Qilin"

    strings:
                $note1 = "README-RECOVER" ascii wide
        $note2 = "qilinlognjkjz33z3" ascii
        $note3 = "Your network has been breached" ascii wide
        $note4 = "All your important files have been encrypted" ascii wide

                $safe1 = "bcdedit /set {current} safeboot" ascii nocase
        $safe2 = "shutdown -r -f -t 0" ascii nocase

                $esxi = "esxcli vm process kill --type=force" ascii

                $rust1 = "cargo/registry/src" ascii
        $rust2 = "aes-ctr" ascii nocase

    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and
        (
            ($note1 and 1 of ($safe*)) or
            ($note1 and $esxi) or
            (2 of ($note*) and 1 of ($rust*)) or
            ($note2 and 1 of ($note*))
        )
}