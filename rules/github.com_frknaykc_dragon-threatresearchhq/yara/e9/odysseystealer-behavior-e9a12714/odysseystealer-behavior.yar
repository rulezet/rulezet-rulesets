rule OdysseyStealer_Behavior
{
    meta:
        description = "Detects OdysseyStealer behavior"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://example.com"
        threat_actor = "Unknown"
        malware_family = "OdysseyStealer"
        date = "2023-10-01"
        hash = "1111111111111111111111111111111111111111111111111111111111111111"
    strings:
        $s1 = "stealer" ascii
    condition:
        uint16(0) == 0x5A4D and $s1
}