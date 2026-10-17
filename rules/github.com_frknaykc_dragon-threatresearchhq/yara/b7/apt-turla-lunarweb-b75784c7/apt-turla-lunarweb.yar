rule APT_Turla_LunarWeb {
    meta:
        description = "Detects Turla LunarWeb IIS backdoor module"
        author = "Dragon-ThreatResearchHQ"
        date = "2024-05-20"
        last_modified = "2026-03-01"
        reference = "https://www.welivesecurity.com/en/eset-research/lunar-toolset-turla-targets-diplomatic-missions/"
        severity = "Critical"
        mitre_technique = "T1505.004"

    strings:
                $mod1 = "IHttpModule" ascii wide
        $mod2 = "HttpApplication" ascii wide
        $mod3 = "BeginRequest" ascii wide

                $pdb = "LunarWeb.pdb" ascii nocase
        $str1 = "X-Forwarded-Client-Id" ascii nocase
        $str2 = "cmd.exe /c " ascii wide
        $str3 = "AESManaged" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            $pdb or
            (all of ($mod*) and ($str1 or $str2)) or
            (2 of ($str*) and 2 of ($mod*))
        )
}