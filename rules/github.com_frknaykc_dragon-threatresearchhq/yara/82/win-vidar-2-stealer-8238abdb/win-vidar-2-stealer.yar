rule win_vidar_2_stealer {
    meta:
        description = "Detects Vidar 2.0 Pure C InfoStealer payloads and AppBound decryption routines"
        author = "Dragon Threat Research HQ"
        reference = "https://www.trendmicro.com/en_us/research.html"
        date = "2025-10-25"
        modified = "2026-09-24"
        version = "2.0"
        tlp = "TLP:WHITE"
        mitre_att = "T1555.003, T1539, T1102"
        malware_family = "Vidar"

    strings:
                $str_wallet1 = "\\wallets\\" ascii wide nocase
        $str_wallet2 = "Metamask" ascii wide nocase
        $str_wallet3 = "Phantom" ascii wide nocase
        $str_wallet4 = "Exodus" ascii wide nocase

                $db1 = "Login Data" ascii wide
        $db2 = "Cookies" ascii wide
        $db3 = "Web Data" ascii wide
        $db4 = "logins.json" ascii wide

                $rep1 = "passwords.txt" ascii wide
        $rep2 = "cookies.txt" ascii wide
        $rep3 = "information.txt" ascii wide

                $del = "cmd.exe /c timeout /t 5 & del /f /q" ascii nocase

    condition:
        uint16(0) == 0x5A4D and         (
            (all of ($rep*) and 2 of ($db*)) or
            ($del and 2 of ($rep*)) or
            (3 of ($str_wallet*) and 2 of ($db*))
        )
}