rule APT29_EnvyScout_HTML_Smuggling {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects EnvyScout HTML smuggling templates delivering malicious ISO/ZIP archives"
        actor = "APT29 / Midnight Blizzard"
        date = "2026-03-24"
        reference = "https://www.mandiant.com/resources/blog/apt29-continues-targeting-diplomatic-entities"
        threat_level = "High"
    strings:
        $s1 = "window.atob" ascii nocase
        $s2 = "new Blob([" ascii nocase
        $s3 = "application/octet-stream" ascii nocase
        $s4 = "window.navigator.msSaveOrOpenBlob" ascii nocase
        $s5 = "download" ascii nocase
        $tag1 = "<script>" ascii nocase
        $tag2 = "</script>" ascii nocase
        $b1 = "TVqQAAMAAAAEAAAA" ascii wide         $b2 = "UEsDBBQAAAAIA" ascii wide       condition:
        filesize < 2MB and ($tag1 and $tag2) and ($s1 and $s2 and $s3) and ($s4 or $s5) and ($b1 or $b2)
}