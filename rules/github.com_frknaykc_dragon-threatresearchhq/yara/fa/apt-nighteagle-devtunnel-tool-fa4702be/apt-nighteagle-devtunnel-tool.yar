rule APT_NightEagle_DevTunnel_Tool {
    meta:
        description = "Detects NightEagle masqueraded tunneling utilities exposing RDP via devtunnels"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/"
        threat_actor = "NightEagle / APT-Q-95"
        date = "2026-09-24"
        hash1 = "1f3034b706c78b35d8e34044e68c693a"
        hash2 = "1dcafb7f8448683281106b06dd22409a"
        hash3 = "4aa9fb1bf9223dfcdac920759bc7a3c7"
    strings:
        $devtunnels = "devtunnels.ms" ascii wide nocase
        $rdp_port = "3389" ascii wide
        $gh_ref1 = "mirror-js" ascii wide
        $gh_ref2 = "browserthemes" ascii wide
    condition:
        uint16(0) == 0x5A4D and (
            ($devtunnels and $rdp_port) or
            ($gh_ref1 or $gh_ref2)
        )
}