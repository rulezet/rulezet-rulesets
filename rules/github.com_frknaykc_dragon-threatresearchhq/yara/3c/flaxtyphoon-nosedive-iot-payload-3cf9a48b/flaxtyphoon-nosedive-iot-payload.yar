rule FlaxTyphoon_Nosedive_IoT_Payload {
    meta:
        author = "Dragon Threat Intelligence"
        description = "Detects Nosedive Linux/MIPS/ARM relay proxy implant used in Raptor Train botnet"
        actor = "Flax Typhoon / Storm-0940"
        date = "2026-03-24"
        reference = "https://blog.lumen.com/raptor-train-threat-actors-target-soho-routers-with-nosedive-malware/"
        threat_level = "Critical"
    strings:
                        $proc1 = "[kworker/0:1]" ascii
        $proc2 = "[telnetd]" ascii
        $proc3 = "[nvram]" ascii
        
                $str1 = "/bin/busybox" ascii
        $str2 = "PRC_PROXY_RELAY" ascii
        $str3 = "/tmp/nosedive" ascii
        
                $code_unlink = { 24 02 0F A2 00 00 00 0C }     condition:
        uint32(0) == 0x464C457F and filesize < 2MB and
        (1 of ($proc*)) and
        (1 of ($str*) or $code_unlink)
}