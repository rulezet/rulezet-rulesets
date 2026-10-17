rule APT_CharmingKitten_BellaCiao {
    meta:
        description = "Detects Charming Kitten BellaCiao tailored web shell implant"
        author = "Dragon-ThreatResearchHQ"
        date = "2024-03-15"
        last_modified = "2026-03-01"
        reference = "https://www.microsoft.com/en-us/security/blog/2023/04/27/nation-state-actor-mint-sandstorm-refines-tradecraft-to-target-high-profile-individuals/"
        severity = "Critical"
        mitre_technique = "T1505.003"

    strings:
        $net = "_CorExeMain" ascii
        $dns1 = "DnsQuery" ascii
        $dns2 = "System.Net.Dns" ascii

                $cmd1 = "cmd.exe /c " ascii wide
        $cmd2 = "powershell -enc" ascii wide
        $sh1 = "BellaCiao" ascii nocase wide
        $sh2 = "X-Bella-Response" ascii nocase

    condition:
        uint16(0) == 0x5A4D and
        $net and
        (
            (1 of ($sh*) and (1 of ($dns*) or 1 of ($cmd*))) or
            (all of ($dns*) and all of ($cmd*))
        )
}