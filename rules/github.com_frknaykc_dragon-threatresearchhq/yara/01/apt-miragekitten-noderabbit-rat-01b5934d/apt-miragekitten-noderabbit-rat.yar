rule APT_MirageKitten_NodeRabbit_RAT {
    meta:
        description = "Detects Mirage Kitten NodeRabbit RAT executed via poisoned npm packages"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://securelist.com/mirage-kitten-new-backdoors-noderabbit-pollcat/121244/"
        threat_actor = "Mirage Kitten / UNC1549"
        malware_family = "NodeRabbit"
        date = "2026-09-24"
    strings:
                $pkg1 = "colorized_terminal" ascii wide
        $pkg2 = "pretty-log" ascii wide
        $cache_path = ".cache/.320697f1" ascii wide

                $c2_1 = "naturalapplication.azurewebsites.net" ascii wide
        $c2_2 = "tubitak.azurewebsites.net" ascii wide
        $c2_3 = "wslwebui.azurewebsites.net" ascii wide
        $c2_4 = "rgbteller.azurewebsites.net" ascii wide
    condition:
        $cache_path or
        ($pkg1 and any of ($c2_*)) or
        ($pkg2 and any of ($c2_*)) or
        2 of ($c2_*)
}