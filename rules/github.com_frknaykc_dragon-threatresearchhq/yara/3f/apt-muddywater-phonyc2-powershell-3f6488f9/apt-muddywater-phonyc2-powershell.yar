rule APT_MuddyWater_PhonyC2_PowerShell {
    meta:
        description = "Detects MuddyWater PhonyC2 obfuscated PowerShell stager"
        author = "Dragon-ThreatResearchHQ"
        date = "2024-03-10"
        last_modified = "2026-03-01"
        reference = "https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-055a"
        severity = "High"
        mitre_technique = "T1059.001"

    strings:
        $ps1 = "Net.WebClient" ascii nocase
        $ps2 = "DownloadString" ascii nocase
        $ps3 = "FromBase64String" ascii nocase
        $ps4 = "Invoke-Expression" ascii nocase
        $ps5 = "IEX" ascii nocase

                $hdr1 = "X-Pass" ascii nocase
        $hdr2 = "X-Session" ascii nocase

    condition:
        (all of ($ps1, $ps2, $ps3) and ($ps4 or $ps5)) or
        (1 of ($hdr*) and 2 of ($ps*))
}