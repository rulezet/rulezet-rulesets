rule CyberStrikeAI_Console
{
    meta:
        description = "CyberStrikeAI console binary or source, or a fork that keeps its strings"
        author = "ThreatDefence"
        date = "2026-11-21"
        reference = "https://github.com/AIPentest/CyberStrikeAI"
        confidence = "high"
    strings:
        $s1 = "CyberStrikeAI-WebShell/1.0" ascii
        $s2 = ":OSPROBE_%OS%:END" ascii
        $s3 = "beacon.go.tmpl" ascii
        $s4 = "CyberStrikeAI/1.7" ascii
        $s5 = "X-Implant-Token" ascii
        $s6 = "tcpBeaconMagic" ascii
        $s7 = "disguisedReject" ascii
    condition:
        filesize < 200MB and 2 of them
}