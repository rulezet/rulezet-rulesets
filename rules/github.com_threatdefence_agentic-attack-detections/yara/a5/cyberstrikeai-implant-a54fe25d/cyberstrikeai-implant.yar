rule CyberStrikeAI_Implant
{
    meta:
        description = "Go implant built by the CyberStrikeAI console from its beacon template"
        author = "ThreatDefence"
        date = "2026-11-21"
        reference = "https://securelist.com/cyberstrikeai-attacks/121715/"
        confidence = "high"
    strings:
                $path = "cyberstrike-ai/tmp/c2/payloads/build-" ascii
        $h1 = "X-Implant-Token" ascii
        $h2 = "X-Session-Token" ascii
        $p1 = "persistence installed via" ascii
        $p2 = "com.apple.systemupdate" ascii
        $p3 = "@reboot %s &" ascii
        $p4 = ") # cs" ascii
        $p5 = "SystemUpdate" ascii
        $t1 = "http_beacon" ascii
        $t2 = "tcp_beacon" ascii
    condition:
        (uint16(0) == 0x5a4d or uint32(0) == 0x464c457f or uint32(0) == 0xfeedfacf or uint32(0) == 0xcffaedfe)
        and filesize < 30MB
        and ($path or ($h1 and $h2 and $p1 and 1 of ($p2, $p3, $p4, $p5) and 1 of ($t*)))
}