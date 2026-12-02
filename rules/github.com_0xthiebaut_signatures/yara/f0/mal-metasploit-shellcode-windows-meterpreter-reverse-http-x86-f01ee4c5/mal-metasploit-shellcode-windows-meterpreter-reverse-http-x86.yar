rule mal_metasploit_shellcode_windows_meterpreter_reverse_http_x86: RELEASED MALWARE BACKDOOR TA0011 T1095 {
    meta:
        id = "70MTcX1QJqCy2yCgyLIa00"
        fingerprint = "acd46b57de80a4bbb074d11a7f7b5d2c5ee4f15a6f25080ddf63c976f813cb3d"
        version = "1.0"
        creation_date = "2023-03-01"
        first_imported = "2023-03-01"
        last_modified = "2023-03-01"
        status = "RELEASED"
        sharing = "TLP:WHITE"
        source = "THIEBAUT.DEV"
        author = "Maxime THIEBAUT (@0xThiebaut)"
        description = "Detects Metasploit import-hashes from the windows/meterpreter/reverse_http payload"
        category = "MALWARE"
        malware = "BACKDOOR"
        mitre_att = "T1071"
        reference = "https://blog.nviso.eu/2021/09/02/anatomy-and-disruption-of-metasploit-shellcode/"
        hash = "6675cdf56a8dbde5b5d745145ad41c7a717000d7dd03ac4baa88c8647733d0ab"

    strings:
        $LoadLibraryA   = {
                            6E 65 74 00                             [01-03]
                            77 69 6E 69                             [01-05]
                            4C 77 26 07                         }
        $InternetOpenA  = { 3a 56 79 a7 }         $imphashes      = {
                            57 89 9f c6                             [15-25]
                            eb 55 2e 3b                             [05-15]
                            2d 06 18 7b                             [05-15]
                            44 f0 35 e0                             [20-30]
                            58 a4 53 e5                             [10-20]
                            12 96 89 e2                             [30-50]
                            f0 b5 a2 56                           }
    condition:
        all of them
}