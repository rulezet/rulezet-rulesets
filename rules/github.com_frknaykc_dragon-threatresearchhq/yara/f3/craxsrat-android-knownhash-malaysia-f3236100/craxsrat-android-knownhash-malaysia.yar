rule CraxsRAT_Android_KnownHash_Malaysia
{
    meta:
        description = "Detects specific CraxsRAT APK samples from Malaysia 2024 campaign by embedded strings"
        author = "Dragon-ThreatResearchHQ"
        reference = "https://www.group-ib.com/blog/craxs-rat-malaysia/"
        threat_actor = "Unknown"
        malware_family = "CraxsRAT"
        platform = "Android"
        date = "2024-07-31"
        hash1 = "610e5002a8f2b13a7be41b04b81e75b280fcfc5d"
        hash2 = "9629fa835ca107a83853b8d42b9a19c334b0f8d1"
        hash3 = "c8cdee8157cf77ffe017aac9f6c0837b93a5220e"

    strings:
                $s1 = "android.permission.SYSTEM_ALERT_WINDOW" ascii
        $s2 = "android.permission.BIND_ACCESSIBILITY_SERVICE" ascii
        $s3 = "android.accessibilityservice.AccessibilityService" ascii

                $r1 = "getDeviceId" ascii wide
        $r2 = "getSubscriberId" ascii wide
        $r3 = "getSimSerialNumber" ascii wide
        $r4 = "getNetworkOperatorName" ascii wide

                $b1 = "ACCESSIBILITY_EVENT_TYPE_WINDOW_CONTENT_CHANGED" ascii
        $b2 = "onAccessibilityEvent" ascii wide

    condition:
        uint32(0) == 0x04034B50 and
        (all of ($s*)) and
        (2 of ($r*)) and
        (1 of ($b*))
}