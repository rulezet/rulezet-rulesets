rule CyberStrikeAI_Curl_Beacon_Script
{
    meta:
        description = "CyberStrikeAI curl_beacon one-liner saved to a script, shell history or cron file"
        author = "ThreatDefence"
        date = "2026-11-21"
        reference = "https://github.com/AIPentest/CyberStrikeAI"
        confidence = "high"
    strings:
        $h = "X-Implant-Token: " ascii
        $c = "/check_in" ascii
        $t = "/tasks?session_id=" ascii
        $r = "od -An -N32 -tx1 /dev/urandom" ascii
    condition:
        filesize < 1MB and $h and $c and ($t or $r)
}