rule mal_metasploit_shellcode_windows_meterpreter_reverse_http_x64: RELEASED MALWARE BACKDOOR TA0011 T1095 {
    meta:
        id = "4jQXv3cD0UvsQfhgndgWy8"
        fingerprint = "77a24b255c5ef6068896176dd36b5b8ae9ce75d7d8affa3292be66f042f07f8a"
        version = "1.0"
        creation_date = "2023-03-01"
        first_imported = "2023-03-01"
        last_modified = "2023-03-01"
        status = "RELEASED"
        sharing = "TLP:WHITE"
        source = "THIEBAUT.DEV"
        author = "Maxime THIEBAUT (@0xThiebaut)"
        description = "Detects Metasploit import-hashes from the windows/x64/meterpreter/reverse_http payload"
        category = "MALWARE"
        malware = "BACKDOOR"
        mitre_att = "T1071"
        reference = "https://blog.nviso.eu/2021/09/02/anatomy-and-disruption-of-metasploit-shellcode/"
        hash = "2c4c41f21a5b8681a23b2a500b844dc7c4ad5d3ec6c92c841a23f6068567326a"

    strings:
        $import         = "wininet" fullword
        $imphashes_1    = {
                            4c 77 26 07                             [15-25]
                            3a 56 79 a7                             [40-60]
                            57 89 9f c6                           }
        $imphashes_2    = {
                            eb 55 2e 3b                             [20-30]
                            2d 06 18 7b                             [10-20]
                            44 f0 35 e0                             [25-40]
                            58 a4 53 e5                             [20-35]
                            12 96 89 e2                           }
    condition:
        all of them
}