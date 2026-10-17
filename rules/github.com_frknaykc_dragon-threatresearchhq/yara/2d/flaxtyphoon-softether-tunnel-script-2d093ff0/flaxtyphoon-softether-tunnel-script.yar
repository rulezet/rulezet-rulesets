rule FlaxTyphoon_SoftEther_Tunnel_Script {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects scripted deployment of SoftEther VPN client for Flax Typhoon persistence"
        actor = "Flax Typhoon"
        date = "2026-03-24"
        threat_level = "High"
    strings:
        $s1 = "vpncmd.exe" ascii nocase
        $s2 = "/CLIENT" ascii nocase
        $s3 = "AccountCreate" ascii nocase
        $s4 = "AccountPasswordSet" ascii nocase
        $s5 = "AccountConnect" ascii nocase
    condition:
        filesize < 200KB and 4 of ($s*)
}