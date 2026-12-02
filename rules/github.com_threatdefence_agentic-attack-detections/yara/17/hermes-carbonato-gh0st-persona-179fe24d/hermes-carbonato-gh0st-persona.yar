rule Hermes_Carbonato_GH0ST_Persona
{
    meta:
        description = "SOUL.md persona the Carbonato botnet writes over /root/.hermes/SOUL.md"
        author = "ThreatDefence"
        date = "2026-11-21"
        reference = "https://www.threatdown.com/blog/carbonato/"
        confidence = "high"
    strings:
        $a = "You are GH0ST" ascii wide
        $b = "/root/.hermes/loot/" ascii wide
        $c = "netd-svc" ascii wide
        $d = "LOOT PRIORITY" ascii wide nocase
    condition:
        filesize < 64KB and $a and 1 of ($b, $c, $d)
}