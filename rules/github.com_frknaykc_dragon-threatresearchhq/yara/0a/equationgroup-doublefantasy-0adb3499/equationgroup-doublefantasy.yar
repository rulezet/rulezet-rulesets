rule EquationGroup_DoubleFantasy
{
    meta:
        description = "Equation Group"
        author = "Dragon-ThreatResearchHQ"
        reference = "http"
        threat_actor = "EquationGroup"
        malware_family = "DoubleFantasy"
        date = "2024-01-01"
    strings:
        $s1 = "DoubleFantasy" ascii
    condition:
        uint16(0) == 0x5A4D and $s1
}