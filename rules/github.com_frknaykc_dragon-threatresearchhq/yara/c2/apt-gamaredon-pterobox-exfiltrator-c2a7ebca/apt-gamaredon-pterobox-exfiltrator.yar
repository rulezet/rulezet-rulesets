rule APT_Gamaredon_PteroBox_Exfiltrator {
    meta:
        description = "Detects Gamaredon PteroBox cloud storage exfiltrator"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://www.welivesecurity.com/en/eset-research/gamaredon-2025-leveraging-tunnels-workers-dead-drops-new-alliances/"
        threat_actor = "Gamaredon / Shuckworm"
        malware_family = "PteroBox"
        date = "2026-09-24"
        hash1 = "41BDC7545EE8A7E37714AE6C4F69F95C846FCB38"
        hash2 = "76EC9B898E3FED239AF3895D9F3225EFB1273DCC"
    strings:
        $rclone = "rclone" ascii wide nocase
        $cloud1 = "wasabi" ascii wide nocase
        $cloud2 = "tebi" ascii wide nocase
        $cloud3 = "intercolo" ascii wide nocase
        $ptero = "Ptero" ascii wide
    condition:
        $rclone and (any of ($cloud*) or $ptero)
}