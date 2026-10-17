rule Stealc_Infostealer_Memory_Strings {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects unpacked Stealc memory strings and configuration markers"
        date = "2026-03-24"
        threat_level = "High"
    strings:
        $s1 = "Content-Disposition: form-data; name=\"file\"; filename=\"" ascii
        $s2 = "GetUserDefaultUILanguage" ascii
        $s3 = "GetKeyboardLayoutList" ascii
        $s4 = "SELECT origin_url, username_value, password_value FROM logins" ascii
    condition:
        3 of ($s*) and filesize < 5MB
}