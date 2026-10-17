rule APT_MuddyWater_DHCSpy_Android {
    meta:
        description = "Detects MuddyWater DHCSpy Android APK package artifacts"
        author = "Dragon-ThreatResearchHQ"
        date = "2024-04-05"
        last_modified = "2026-03-01"
        severity = "High"
        mitre_technique = "T1036.005"

    strings:
        $pkg1 = "com.earth.earth_vpn" ascii
        $db1 = "dsbc.db" ascii
        $db2 = "vsbc.db" ascii
        $apk = "Catalog.apk" ascii

    condition:
        $pkg1 or
        (all of ($db*) and $apk)
}