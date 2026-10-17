rule FIN7_POWERPLANT_PowerShell_Runner {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects FIN7 POWERPLANT modular PowerShell runner"
        actor = "FIN7"
        date = "2026-03-24"
        threat_level = "High"
    strings:
        $ps1 = "[System.Convert]::FromBase64String" ascii nocase
        $ps2 = "[System.IO.Compression.GzipStream]" ascii nocase
        $ps3 = "Net.WebClient" ascii nocase
        $beacon = "$stage" ascii nocase
        $hdr = "X-Session-Token" ascii nocase
        $task = "Register-ScheduledTask" ascii nocase
    condition:
        filesize < 1MB and ($ps1 and $ps2 and $ps3) and ($beacon or $hdr or $task)
}