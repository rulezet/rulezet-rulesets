rule AbbysLocker_Ransomware
{
    meta:
        description = "Detects AbbysLocker ransomware"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://example.com"
        threat_actor = "AbbysLocker"
        malware_family = "AbbysLocker"
        date = "2023-10-01"
        hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    strings:
        $s1 = "AbbysLocker" ascii
    condition:
        uint16(0) == 0x5A4D and $s1
}