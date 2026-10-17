rule Tool_PAYLOAD_Process_Killer {
    meta:
        description = "Detects process terminator utilities deployed in PAYLOAD GPO campaign"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://securelist.com/tr/payload-ransomware-via-group-policy/121335/"
        date = "2026-09-24"
        hash1 = "0108656a3e1ade6ca4f21b084f5e1208"
        hash2 = "bea5e267f24d7da59f6821bffdbff293"
    strings:
        $s1 = "killer.exe" ascii wide nocase
        $s2 = "kill.exe" ascii wide nocase
        $s3 = "TerminateProcess" ascii
    condition:
        uint16(0) == 0x5A4D and ($s3 and ($s1 or $s2))
}