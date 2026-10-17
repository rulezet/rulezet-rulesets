rule APT41_KeyPlug_Backdoor {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects KeyPlug cross-platform backdoor used by APT41"
        actor = "APT41 / Brass Typhoon"
        date = "2026-03-24"
        reference = "https://www.mandiant.com/resources/blog/apt41-initiates-massive-global-cyber-espionage-campaign"
        threat_level = "Critical"
    strings:
                $cmd1 = "CMD_SHELL" ascii
        $cmd2 = "FILE_OP" ascii
        $cmd3 = "PROXY_SOCKS" ascii
        $s1 = "SESSION_ID=" ascii
        $s2 = "/images/logo.png" ascii
        $rc4_loop = { 8A 04 0B 32 04 0A 88 04 0B 48 FF C1 }
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and filesize < 8MB and
        (2 of ($cmd*)) and
        ($s1 or $s2 or $rc4_loop)
}