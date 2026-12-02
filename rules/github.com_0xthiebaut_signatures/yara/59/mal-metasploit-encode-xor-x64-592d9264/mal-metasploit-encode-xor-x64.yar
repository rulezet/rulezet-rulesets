rule mal_metasploit_encode_xor_x64 : RELEASED MALWARE BACKDOOR TA0005 T1027 T1027_002 {
    meta:
        id = "zGjRO3lps1ui10W9jN19C"
        fingerprint = "bed08d8cf7527fd89c91dfbc076f05abf7eca6e2d28e9a973e598d0cbf38780b"
        version = "1.1"
        creation_date = "2023-02-28"
        first_imported = "2023-02-28"
        last_modified = "2023-02-28"
        status = "RELEASED"
        sharing = "TLP:WHITE"
        source = "THIEBAUT.DEV"
        author = "Maxime THIEBAUT (@0xThiebaut)"
        description = "Detects XOR-encoded Metasploit shellcode"
        category = "MALWARE"
        malware = "OBFUSCATOR"
        mitre_att = "T1027"
        reference = "https://github.com/rapid7/metasploit-framework/blob/b8178397a9aba19dc7a80ee1346d8685674cc0ff/modules/encoders/x64/xor.rb#L36-L42"
        hash = "37cf2f4a421ff8feb097f62eefcca647bc50acc571f7f620885d10741a2d09a5"

    strings:
        $encryption = {
            48 31 c9                                    48 81 e9 ?? ?? ?? ??                        48 8d 05 ef ff ff ff                        48 bb ?? ?? ?? ?? ?? ?? ?? ??               48 31 58 27                                 48 2d f8 ff ff ff                           e2 f4                                   }
    condition:
                $encryption and
                for any i in (1..#encryption) : (
            uint8(@encryption[i] + 0x27) == 0xfc or                                         uint8(@encryption[i] + 0x13) ^ uint8(@encryption[i] + 0x27) == 0xfc         )
}