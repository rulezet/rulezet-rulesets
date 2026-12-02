rule mal_metasploit_shellcode_windows_pingback_reverse_tcp: RELEASED MALWARE BACKDOOR TA0011 T1095 {
    meta:
        id = "5G85R2pF2ch4aUwWEzqu5t"
        fingerprint = "870b0365c881e045049deb6ce71af19204fb713536e6fcb7466e26ab37970e15"
        version = "1.0"
        creation_date = "2021-09-02"
        first_imported = "2023-02-23"
        last_modified = "2023-02-23"
        status = "RELEASED"
        sharing = "TLP:WHITE"
        source = "THIEBAUT.DEV"
        author = "Maxime THIEBAUT (@0xThiebaut)"
        description = "Detects Metasploit import-hashes from the windows/pingback_reverse_tcp payload"
        category = "MALWARE"
        malware = "BACKDOOR"
        mitre_att = "T1095"
        reference = "https://blog.nviso.eu/2021/09/02/anatomy-and-disruption-of-metasploit-shellcode/"
        hash = "6675cdf56a8dbde5b5d745145ad41c7a717000d7dd03ac4baa88c8647733d0ab"

    strings:
        $import_full    = "ws2_32"                          $import_part    = {33 32 [03] 77 73 32 5F}          $imphashes      = {
                            4c 77 26 07                             [10-30]
                            29 80 6b 00                             [10-30]
                            02 00                                   [10-30]
                            ea 0f df e0                             [05-25]
                            99 a5 74 61                             [45-65]
                            75 6e 4d 61                             [15-35]
                            f0 b5 a2 56                           }
    condition:
        any of ($import_*) and $imphashes
}