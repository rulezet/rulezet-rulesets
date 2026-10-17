rule apt_volt_typhoon_frp_and_webshell {
    meta:
        description = "Detects Fast Reverse Proxy (FRP) configurations and custom webshells associated with Volt Typhoon intrusions"
        author = "Dragon Threat Research HQ"
        reference = "https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a"
        date = "2024-02-07"
        modified = "2026-09-24"
        version = "1.0"
        tlp = "TLP:WHITE"
        mitre_att = "T1090.001, T1505.003"
        threat_actor = "Volt Typhoon"

    strings:
                $frp1 = "[common]" ascii
        $frp2 = "server_addr" ascii
        $frp3 = "server_port" ascii
        $frp4 = "privilege_token" ascii
        $frp5 = "plugin = socks5" ascii

                $cmd1 = "ntdsutil" ascii nocase
        $cmd2 = "portproxy" ascii nocase
        $cmd3 = "v4tov4" ascii nocase
        $cmd4 = "wevtutil cl" ascii nocase

    condition:
        (3 of ($frp*)) or
        (3 of ($cmd*))
}