rule APT_Tortoiseshell_Reverse_SSH_Tunnel_Dll {
    meta:
        description = "Detects Tortoiseshell reverse SSH tunneling utility compiled as wtsapi32.dll"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://www.group-ib.com/blog/tortoiseshell-apt-toolset-infrastructure/"
        threat_actor = "Tortoiseshell / Imperial Kitten / TA456"
        date = "2026-09-24"
        hash1 = "d23c1b7b917f53e4e5a608e9870e574f7461eead277726249c4acf4a2b0bef4b"
        hash2 = "07dd28b748656e9e1a870c538d6df68c"
    strings:
        $ssh_cmd = "openssh\\ssh.exe" ascii wide
        $ssh_flag1 = "StrictHostKeyChecking=no" ascii wide
        $ssh_flag2 = "UserKnownHostsFile=/dev/null" ascii wide
        $ssh_flag3 = "-R 1081" ascii wide
        $export1 = "WTSOpenServerA" ascii
        $export2 = "WTSCloseServer" ascii
        $export3 = "WTSEnumerateSessionsA" ascii
    condition:
        uint16(0) == 0x5A4D and (
            ($ssh_cmd and 2 of ($ssh_flag*)) or
            (all of ($ssh_flag*) and 2 of ($export*))
        )
}