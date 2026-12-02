rule ARTEX_Console_Web_Assets
{
    meta:
        description = "ARTEX web console (Next.js) page or build output, including renamed ScopeWeaver and LUCK consoles"
        author = "ThreatDefence"
        date = "2026-11-20"
        reference = "https://censys.com/blog/artex-agentic-asbestos/"
        confidence = "medium"
    strings:
        $next = "_next/static" ascii
        $t1 = /<title>ARTEX[ :\-<]/ ascii
        $t2 = /<title>(ScopeWeaver|LUCK)[ :\-<]/ ascii
        $t3 = { E8 A7 82 E6 BE 9C 53 45 43 E6 B8 97 E9 80 8F E6 B5 8B E8 AF 95 E5 B9 B3 E5 8F B0 }         $backdoored_build = "3aC1db3gGU08O4UHbAt4J" ascii
    condition:
        filesize < 20MB and (($next and 1 of ($t*)) or $backdoored_build)
}