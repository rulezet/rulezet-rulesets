rule APT29_GraphicalProton_Backdoor {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects GraphicalProton backdoor leveraging OneDrive/Graph/Notion API dead drops"
        actor = "APT29 / Midnight Blizzard"
        date = "2026-03-24"
        reference = "https://www.mandiant.com"
        threat_level = "Critical"
    strings:
        $api1 = "graph.microsoft.com/v1.0" ascii wide
        $api2 = "api.notion.com/v1" ascii wide
        $str1 = "Authorization: Bearer" ascii wide
        $str2 = "X-Target-Host" ascii wide
        $enc1 = { 8A 04 0A 32 04 0B 88 04 0A 41 3B CA 72 F0 }     condition:
        uint16(0) == 0x5A4D and filesize < 5MB and ($api1 or $api2) and ($str1 and ($str2 or $enc1))
}