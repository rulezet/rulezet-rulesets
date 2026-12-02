rule mal_metasploit_shellcode_windows_shell_bind_tcp: RELEASED MALWARE BACKDOOR TA0011 T1095 {
    meta:
        id = "4uKthQU886pm3rYwVJD705"
        fingerprint = "335fd73453b337e1c1b818c6df849657bde8bb552bddbe170ae07cfc842eb559"
        version = "1.0"
        creation_date = "2021-09-02"
        first_imported = "2023-02-23"
        last_modified = "2023-02-23"
        status = "RELEASED"
        sharing = "TLP:WHITE"
        source = "THIEBAUT.DEV"
        author = "Maxime THIEBAUT (@0xThiebaut)"
        description = "Detects Metasploit import-hashes from the windows/shell_bind_tcp payload"
        category = "MALWARE"
        malware = "BACKDOOR"
        mitre_att = "T1095"
        reference = "https://blog.nviso.eu/2021/09/02/anatomy-and-disruption-of-metasploit-shellcode/"
        hash = "826232cee9ccd0ee22c82685d7841e09c4fd17e2101736f43d8c6f1621e2fcb3"

    strings:
        $import_full    = "ws2_32"                          $import_part    = {33 32 [03] 77 73 32 5F}          $imphashes      = {
                            4c 77 26 07                             [10-30]
                            29 80 6b 00                             [10-30]
                            ea 0f df e0                             [02-20]
                            02 00                                   [05-25]
                            c2 db 37 67                             [02-10]
                            b7 e9 38 ff                             [02-10]
                            74 ec 3b e1                             [02-20]
                            75 6e 4d 61                             [35-55]
                            79 cc 3f 86                             [05-25]
                            08 87 1d 60                             [00-10]
                            f0 b5 a2 56                             [00-10]
                            a6 95 bd 9d                             [10-30]
                            47 13 72 6f                           }
    condition:
        any of ($import_*) and $imphashes
}