rule C2_Mythic_Apollo_Agent {
    meta:
        description = "Detects Mythic Apollo .NET agent binary"
        author = "Dragon-ThreatResearchHQ"
        date = "2024-03-20"
        last_modified = "2026-03-01"
        reference = "https://github.com/MythicAgents/apollo"
        severity = "High"
        mitre_technique = "T1059.001"

    strings:
        $net = "_CorExeMain" ascii
        $net_dll = "_CorDllMain" ascii

                $cmd1 = "execute_assembly" ascii wide
        $cmd2 = "execute_pe" ascii wide
        $cmd3 = "unmanaged_powershell" ascii wide
        $cmd4 = "injection_technique" ascii wide

                $pipe = "apollo_smb" ascii wide
        $mythic = "Mythic" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        ($net or $net_dll) and
        (
            $pipe or
            (3 of ($cmd*)) or
            ($mythic and 2 of ($cmd*))
        )
}