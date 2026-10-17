rule Android_RemControl_Banking_Trojan {
    meta:
        description = "Detects RemControl Android banking trojan payload and droppers"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://www.group-ib.com/blog/remcontrol-android-banking-trojan/"
        malware_family = "RemControl"
        date = "2026-09-24"
        hash1 = "af2decf5c5cbff0c0460ab09ad3cff497c765e3cf61e6c45f4e3b5c6a103312c"
        hash2 = "76392303f28a7e6f1463a5fa04a19faf40d51d7be6619943a914482b0f3c7f0b"
    strings:
                $dead_drop1 = "ftestera" ascii wide
        $c2_proxy = "bnbnhura.top" ascii wide
        $panel = "definatelynoone.com" ascii wide
                $media_proj = "MediaProjection" ascii
        $acc_service = "AccessibilityService" ascii
    condition:
        uint32(0) == 0x04034B50 and ($dead_drop1 or $c2_proxy or $panel or ($media_proj and $acc_service))
}