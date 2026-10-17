rule C2_Mythic_Poseidon_Agent {
    meta:
        description = "Detects Mythic Poseidon Golang agent for Linux / macOS"
        author = "Dragon-ThreatResearchHQ"
        date = "2024-04-15"
        last_modified = "2026-03-01"
        reference = "https://github.com/MythicAgents/poseidon"
        severity = "High"
        mitre_technique = "T1059.002"

    strings:
                $go1 = "runtime.main" ascii
        $go2 = "go.buildid" ascii

                $p1 = "poseidon/pkg/profiles" ascii
        $p2 = "poseidon/pkg/tasks" ascii
        $p3 = "ExecuteJXA" ascii
        $p4 = "GetTCC" ascii
        $p5 = "Keylogger" ascii

    condition:
        (
            uint32(0) == 0x464C457F or             uint32(0) == 0xFEEDFACE or             uint32(0) == 0xFEEDFACF or             uint32(0) == 0xCEFAEDFE or
            uint32(0) == 0xCFFAEDFE
        ) and
        (1 of ($go*)) and
        (2 of ($p*))
}