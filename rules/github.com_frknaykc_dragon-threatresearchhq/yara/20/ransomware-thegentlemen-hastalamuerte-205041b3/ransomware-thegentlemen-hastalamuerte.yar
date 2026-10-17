rule Ransomware_TheGentlemen_HastaLaMuerte {
    meta:
        description = "Detects The Gentlemen HastaLaMuerte ransomware payload and artifacts"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://www.group-ib.com/blog/hastalamuerte-gentlemen-raas-ttps/"
        threat_actor = "The Gentlemen"
        malware_family = "HastaLaMuerte"
        date = "2026-09-24"
        hash1 = "51b9f246d6da85631131fcd1fabf0a67937d4bdde33625a44f7ee6a3a7baebd2"
        hash2 = "3ab9575225e00a83a4ac2b534da5a710bdcf6eb72884944c437b5fbe5c5c9235"
    strings:
        $str_hastala1 = "hastalamuerte" ascii wide nocase
        $str_gentlemen = "The Gentlemen" ascii wide
        $str_rclone_masq = "avastrclone.exe" ascii wide nocase
        $str_vcenter = "VCENTER.ps1" ascii wide nocase
    condition:
        $str_hastala1 or ($str_gentlemen and ($str_rclone_masq or $str_vcenter)) or ($str_rclone_masq and $str_vcenter)
}