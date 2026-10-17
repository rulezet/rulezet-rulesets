rule APT_Tortoiseshell_TWOSTROKE_Backdoor {
    meta:
        description = "Detects Tortoiseshell TWOSTROKE C++ modular backdoor masquerading as wtsapi32.dll"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://www.group-ib.com/blog/tortoiseshell-apt-toolset-infrastructure/"
        threat_actor = "Tortoiseshell / Imperial Kitten / TA456"
        malware_family = "TWOSTROKE"
        date = "2026-09-24"
        hash1 = "597c40e0b23f38f30a3c85be0510b14985b2948895819c899e3f3c8f200aa437"
        hash2 = "db58adc4a6c192520ed509b20a928279"
    strings:
                $cmd_delim = "@##@" ascii wide

                $c2_1 = "neexportfolio.com" ascii wide
        $c2_2 = "neexportfolio.azurewebsites.net" ascii wide
        $c2_3 = "neexportfolio.eastus.cloudapp.azure.com" ascii wide

                $xor_key = "Pn" ascii
        $winhttp1 = "WinHttpOpen" ascii
        $winhttp2 = "WinHttpConnect" ascii
        $winhttp3 = "WinHttpSendRequest" ascii
        $winhttp4 = "WinHttpReceiveResponse" ascii
    condition:
        uint16(0) == 0x5A4D and (
            $cmd_delim or
            any of ($c2_*) or
            (3 of ($winhttp*) and $xor_key)
        )
}