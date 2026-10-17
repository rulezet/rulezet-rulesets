rule DragonForce_Ransomware
{
    meta:
        description = "Detects DragonForce ransomware"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://example.com"
        threat_actor = "DragonForce"
        malware_family = "DragonForce"
        date = "2023-10-01"
        hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    strings:
        $s1 = "DragonForce" ascii
    condition:
        uint16(0) == 0x5A4D and $s1
}