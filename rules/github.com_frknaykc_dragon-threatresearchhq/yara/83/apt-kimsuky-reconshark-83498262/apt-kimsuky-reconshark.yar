rule APT_Kimsuky_ReconShark {
    meta:
        description = "Detects Kimsuky ReconShark reconnaissance macro / script"
        author = "Dragon-ThreatResearchHQ"
        date = "2024-04-12"
        last_modified = "2026-03-01"
        reference = "https://www.sentinelone.com/labs/reconshark-novel-kimsuky-surveillance-tooling-targets-north-korea-watchers/"
        severity = "Critical"
        mitre_technique = "T1059.005"

    strings:
                $wmi1 = "winmgmts:\\\\.\\root\\SecurityCenter2" ascii nocase
        $wmi2 = "Select * from AntiVirusProduct" ascii nocase
        $wmi3 = "Win32_OperatingSystem" ascii nocase

                $str1 = "MACAddress" ascii
        $str2 = "IPAddress" ascii
        $str3 = "ComputerName" ascii

    condition:
        (1 of ($wmi*)) and (2 of ($str*))
}